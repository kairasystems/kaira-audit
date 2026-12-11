import fs from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { writeFileAtomic } from './fs/atomic.mjs';
import { compileExcludePatterns, matchesExcludePattern } from './fs/exclude.mjs';
import {
  ARTIFACT_JSON_LIMITS,
  CONFIG_JSON_LIMITS,
  escapeDiagnosticText,
  readJsonFileSafe,
} from './json-safety.mjs';
import { assertSecretSafePayload, isSecretFinding } from './redaction.mjs';

export const DEFAULT_BASELINE_FILE = '.kaira-audit.baseline.json';
export const DEFAULT_WAIVERS_FILE = '.kaira-audit.waivers.json';

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const LEVEL_RANK = Object.assign(Object.create(null), { error: 3, warning: 2, note: 1, none: 99 });
const MAX_WAIVERS = 1000;
const MAX_WAIVER_URI_LEN = 512;

export class BaselineConfigError extends Error {
  constructor(message) {
    super(escapeDiagnosticText(message));
    this.name = 'BaselineConfigError';
    this.exitCode = 2;
  }
}

function isValidIsoDate(str) {
  if (typeof str !== 'string' || !ISO_DATE_RE.test(str)) return false;
  const d = new Date(`${str}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === str;
}

export async function loadBaseline(repoRoot, options = {}) {
  if (options.noBaseline) return null;
  const explicit = Boolean(options.baselinePath);
  const filePath = explicit
    ? resolve(repoRoot, options.baselinePath)
    : join(repoRoot, DEFAULT_BASELINE_FILE);

  if (!fs.existsSync(filePath)) {
    if (explicit) {
      throw new BaselineConfigError(`Explicit baseline file not found: ${filePath}`);
    }
    return null;
  }

  let parsed;
  try {
    parsed = await readJsonFileSafe(filePath, {
      ...ARTIFACT_JSON_LIMITS,
      label: 'baseline',
    });
  } catch (err) {
    throw new BaselineConfigError(`Corrupt baseline JSON (${filePath}): ${err.message}`);
  }

  const fingerprints = new Set();
  if (parsed && Array.isArray(parsed.entries)) {
    for (const entry of parsed.entries) {
      if (entry && typeof entry.fingerprint === 'string' && entry.fingerprint) {
        fingerprints.add(entry.fingerprint);
      }
    }
    return { path: filePath, kind: 'baseline', entries: parsed.entries, fingerprints };
  }

  // Also accept prior findings.sarif.json per ADR 0003
  if (parsed && parsed.version === '2.1.0' && Array.isArray(parsed.runs)) {
    const entries = [];
    for (const run of parsed.runs) {
      const toolId = run?.tool?.driver?.properties?.kaira?.adapterId || run?.tool?.driver?.name || 'unknown';
      for (const res of run?.results || []) {
        const fp = res?.partialFingerprints?.['kaira/v1'];
        if (typeof fp === 'string' && fp) {
          fingerprints.add(fp);
          entries.push({
            fingerprint: fp,
            toolId,
            ruleId: res.ruleId || 'unknown',
            uri: res?.locations?.[0]?.physicalLocation?.artifactLocation?.uri || '',
            level: res.level || 'warning',
          });
        }
      }
    }
    return { path: filePath, kind: 'sarif', entries, fingerprints };
  }

  throw new BaselineConfigError(`Unsupported baseline schema in ${filePath}`);
}

export async function loadWaivers(repoRoot, options = {}) {
  const explicit = Boolean(options.waiversPath);
  const filePath = explicit
    ? resolve(repoRoot, options.waiversPath)
    : join(repoRoot, DEFAULT_WAIVERS_FILE);

  if (!fs.existsSync(filePath)) {
    if (explicit) {
      throw new BaselineConfigError(`Explicit waivers file not found: ${filePath}`);
    }
    return { path: filePath, exists: false, waivers: [] };
  }

  let parsed;
  try {
    parsed = await readJsonFileSafe(filePath, {
      ...CONFIG_JSON_LIMITS,
      label: 'waivers',
    });
  } catch (err) {
    throw new BaselineConfigError(`Corrupt waivers JSON (${filePath}): ${err.message}`);
  }

  if (!parsed || !Array.isArray(parsed.waivers)) {
    throw new BaselineConfigError(`Invalid waivers schema in ${filePath}: expected { waivers: [] }`);
  }
  if (parsed.waivers.length > MAX_WAIVERS) {
    throw new BaselineConfigError(`Too many waivers in ${filePath} (max ${MAX_WAIVERS})`);
  }

  for (let i = 0; i < parsed.waivers.length; i++) {
    const w = parsed.waivers[i];
    if (!w || typeof w !== 'object') {
      throw new BaselineConfigError(`Invalid waiver at index ${i} in ${filePath}`);
    }
    if (typeof w.reason !== 'string' || !w.reason.trim()) {
      throw new BaselineConfigError(`Waiver at index ${i} missing non-empty reason`);
    }
    if (typeof w.owner !== 'string' || !w.owner.trim()) {
      throw new BaselineConfigError(`Waiver at index ${i} missing non-empty owner`);
    }
    if (!isValidIsoDate(w.expires)) {
      throw new BaselineConfigError(`Waiver at index ${i} missing valid ISO YYYY-MM-DD expires date`);
    }
    if (w.fingerprint !== undefined && (typeof w.fingerprint !== 'string' || !w.fingerprint.trim())) {
      throw new BaselineConfigError(`Waiver at index ${i} has invalid fingerprint`);
    }
    if (w.ruleId !== undefined && (typeof w.ruleId !== 'string' || !w.ruleId.trim())) {
      throw new BaselineConfigError(`Waiver at index ${i} has invalid ruleId`);
    }
    if (w.uri !== undefined) {
      if (typeof w.uri !== 'string' || !w.uri.trim() || w.uri.length > MAX_WAIVER_URI_LEN) {
        throw new BaselineConfigError(`Waiver at index ${i} has invalid uri`);
      }
      w._compiledUri = compileExcludePatterns(w.uri);
    }
    if (!w.fingerprint && !w.ruleId) {
      throw new BaselineConfigError(`Waiver at index ${i} must specify fingerprint or ruleId`);
    }
  }

  return { path: filePath, exists: true, waivers: parsed.waivers };
}

function waiverMatchesFinding(waiver, finding) {
  const secret = isSecretFinding(finding);
  if (secret) {
    return typeof waiver.fingerprint === 'string' && waiver.fingerprint.length > 0 && waiver.fingerprint === finding.fingerprint;
  }
  if (typeof waiver.fingerprint === 'string' && waiver.fingerprint.length > 0 && waiver.fingerprint === finding.fingerprint) {
    return true;
  }
  if (typeof waiver.ruleId === 'string' && waiver.ruleId.length > 0 && waiver.ruleId === finding.ruleId) {
    if (waiver.uri === undefined) return true;
    const compiled = waiver._compiledUri || compileExcludePatterns(waiver.uri);
    const uri = String(finding.path || '').replace(/\\/g, '/');
    return matchesExcludePattern(compiled, uri, uri.split('/').pop());
  }
  return false;
}

export function applyBaselineAndWaivers(findings, options = {}) {
  const baseline = options.baseline || null;
  const waivers = options.waivers?.waivers || [];
  const todayUtc = options.todayUtc || new Date().toISOString().slice(0, 10);
  const expiredWaivers = [];

  const annotated = (findings || []).map((finding) => {
    const baselineState = baseline
      ? baseline.fingerprints.has(finding.fingerprint)
        ? 'unchanged'
        : 'new'
      : undefined;

    const matching = waivers.filter((w) => waiverMatchesFinding(w, finding));
    const active = matching.find((w) => w.expires >= todayUtc);
    const expired = matching.filter((w) => w.expires < todayUtc);

    if (!active && expired.length > 0) {
      for (const w of expired) {
        expiredWaivers.push({ waiver: w, finding });
      }
    }

    const suppressions = active
      ? [
          {
            kind: 'external',
            status: 'accepted',
            justification: active.reason,
            properties: {
              kaira: {
                owner: active.owner,
                expires: active.expires,
              },
            },
          },
        ]
      : [];

    const expiredWaiver =
      !active && expired.length > 0
        ? {
            owner: expired[0].owner,
            expires: expired[0].expires,
            reason: expired[0].reason,
          }
        : null;

    return {
      ...finding,
      baselineState,
      suppressed: Boolean(active),
      suppressions,
      ...(expiredWaiver ? { expiredWaiver } : {}),
    };
  });

  return { findings: annotated, expiredWaivers };
}

export function evaluatePolicy(findings, options = {}) {
  const failOn = String(options.failOn || 'error').toLowerCase();
  const failOnConfirmedLlm = Boolean(options.failOnConfirmedLlm);
  const threshold = LEVEL_RANK[failOn] !== undefined ? LEVEL_RANK[failOn] : LEVEL_RANK.error;
  const expiredWaivers = (options.expiredWaivers || []).filter(
    (entry) => !(entry && entry.finding && entry.finding.advisory === true)
  );
  const reasons = [];

  const unwaivedInHeadSecrets = [];
  const blockingFindings = [];
  const confirmedLlmFindings = [];

  for (const f of findings || []) {
    if (f.advisory === true) {
      if (failOnConfirmedLlm && !f.suppressed && f.verdict === 'confirmed') {
        confirmedLlmFindings.push(f);
      }
      continue;
    }
    if (isSecretFinding(f) && f.in_head !== false && !f.suppressed) {
      unwaivedInHeadSecrets.push(f);
      continue;
    }
    if (f.suppressed) continue;
    if (f.baselineState === 'unchanged') continue;
    const rank = LEVEL_RANK[f.level || 'warning'] ?? LEVEL_RANK.warning;
    if (rank >= threshold) {
      blockingFindings.push(f);
    }
  }

  if (unwaivedInHeadSecrets.length > 0) {
    reasons.push(`${unwaivedInHeadSecrets.length} unwaived live in_head secret(s) detected`);
  }
  if (expiredWaivers.length > 0) {
    reasons.push(`${expiredWaivers.length} expired waiver(s) reactivated`);
  }
  if (blockingFindings.length > 0) {
    reasons.push(`${blockingFindings.length} new/active finding(s) at or above --fail-on ${failOn}`);
  }
  if (confirmedLlmFindings.length > 0) {
    reasons.push(`${confirmedLlmFindings.length} unsuppressed confirmed LLM finding(s) (--fail-on-confirmed-llm)`);
  }

  return {
    exitCode: reasons.length > 0 ? 1 : 0,
    reasons,
    blockingFindings,
    unwaivedInHeadSecrets,
    expiredWaivers,
    confirmedLlmFindings,
  };
}

export function buildBaselineDocument(findings, options = {}) {
  const generatedAt = options.generatedAt || new Date().toISOString();
  const seen = new Set();
  const entries = [];

  for (const f of findings || []) {
    if (!f || !f.fingerprint) continue;
    if (f.advisory === true) continue;
    if (isSecretFinding(f) && f.in_head !== false && !f.suppressed) continue;
    if (seen.has(f.fingerprint)) continue;
    seen.add(f.fingerprint);
    entries.push({
      fingerprint: f.fingerprint,
      toolId: f.adapterId || 'kaira-audit',
      ruleId: f.ruleId || 'unknown',
      uri: String(f.path || '').replace(/\\/g, '/'),
      level: f.level || 'warning',
    });
  }

  entries.sort((a, b) =>
    a.toolId.localeCompare(b.toolId) ||
    a.ruleId.localeCompare(b.ruleId) ||
    a.uri.localeCompare(b.uri) ||
    a.fingerprint.localeCompare(b.fingerprint)
  );

  return {
    schemaVersion: 1,
    generatedAt,
    entries,
  };
}

export async function writeBaselineFile(filePath, doc) {
  assertSecretSafePayload(doc, 'baseline');
  return writeFileAtomic(filePath, JSON.stringify(doc, null, 2) + '\n');
}

export async function getBaselineStatus(repoRoot, options = {}) {
  const todayUtc = options.todayUtc || new Date().toISOString().slice(0, 10);
  const baseline = await loadBaseline(repoRoot, options);
  const waivers = await loadWaivers(repoRoot, options);
  const activeWaivers = waivers.waivers.filter((w) => w.expires >= todayUtc);
  const expiredWaivers = waivers.waivers.filter((w) => w.expires < todayUtc);

  return {
    baselineExists: Boolean(baseline),
    baselinePath: baseline ? baseline.path : join(repoRoot, DEFAULT_BASELINE_FILE),
    baselineEntryCount: baseline ? baseline.entries.length : 0,
    waiversExists: waivers.exists,
    waiversPath: waivers.path,
    activeWaiverCount: activeWaivers.length,
    expiredWaiverCount: expiredWaivers.length,
    expiredWaivers,
    exitCode: expiredWaivers.length > 0 ? 1 : 0,
  };
}
