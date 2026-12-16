import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import fs from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathIsInsideRoot } from './fs/atomic.mjs';
import { scrubPiiString } from './adapters/hygiene-compliance.mjs';
import {
  ATTACK_PACKS,
  CLIENT_PATH_RE,
  CLOUD_PATH_RE,
  LOCAL_IPC_PATH_RE,
  WEB_PATH_RE,
  selectApplicableAttackPacks,
} from './attack-packs/catalog.mjs';
import { isTestFile } from './graph/parsers.mjs';
import { isWindowsReservedDeviceName } from './json-safety.mjs';
import { LEDGER_SCHEMA_VERSION, assertValidCoverageLedger } from './ledger-validator.mjs';
import { scrubString } from './redaction.mjs';

const MAX_STARTING_PATHS = 25;
const SHA256_HEX_RE = /^[a-f0-9]{32,64}$/;

const SUPPLY_FILE_RE = /(?:^|\/)(?:package(?:-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|Cargo\.(?:toml|lock)|pyproject\.toml|requirements\.txt|go\.(?:mod|sum)|\.gitmodules)$/i;
const DATA_FILE_RE = /(?:^|\/)(?:db|data|models?|stores?|schemas?|migrations?|storage|secrets?|auth|config|ratchet|redaction)/i;

function normalizePosixPath(p) {
  return String(p || '').replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
}

const PROTO_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);

function isSafeRepoPath(p) {
  if (!p || p.includes('\0') || p.includes('\\') || /^[A-Za-z]:/.test(p)) return false;
  const parts = p.split('/');
  if (parts.some((seg) => !seg || seg === '.' || seg === '..' || PROTO_SEGMENTS.has(seg))) return false;
  return !isWindowsReservedDeviceName(p);
}

/**
 * Computes the SHA-256 hex digest of a file on disk.
 */
export async function hashFileSha256(absPath) {
  const bytes = readFileSync(absPath);
  return createHash('sha256').update(bytes).digest('hex');
}

/**
 * Computes SHA-256 digests for a list of POSIX repo-relative paths that exist as regular files under repoRoot.
 */
export async function computeStartingPathHashes(repoRoot, paths = []) {
  const root = resolve(repoRoot || process.cwd());
  let realRoot;
  try {
    realRoot = await fs.realpath(root);
  } catch (err) {
    void err;
    return {};
  }
  const uniqueSorted = Array.from(
    new Set((paths || []).map(normalizePosixPath).filter(isSafeRepoPath))
  ).sort((a, b) => a.localeCompare(b));

  const out = {};
  for (const relPath of uniqueSorted) {
    const absPath = resolve(root, relPath);
    if (!pathIsInsideRoot(root, absPath)) continue;
    try {
      const realFile = await fs.realpath(absPath);
      if (!pathIsInsideRoot(realRoot, realFile)) continue;
      const st = await fs.stat(realFile);
      if (!st.isFile()) continue;
      Object.defineProperty(out, relPath, {
        value: await hashFileSha256(realFile),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    } catch (err) {
      void err;
    }
  }
  return out;
}

function selectPackStartingPaths(packId, { repoFilePaths, graphFiles, entrypoints, agentSurfaceFiles }) {
  const allNonTest = Array.from(
    new Set(
      [...repoFilePaths, ...graphFiles]
        .map(normalizePosixPath)
        .filter((p) => isSafeRepoPath(p) && !isTestFile(p) && !/(^|\/)fixtures\//.test(p))
    )
  ).sort((a, b) => a.localeCompare(b));
  const entryList = Array.from(entrypoints || [])
    .map(normalizePosixPath)
    .filter(isSafeRepoPath)
    .sort((a, b) => a.localeCompare(b));
  const agentList = (agentSurfaceFiles || [])
    .map(normalizePosixPath)
    .filter(isSafeRepoPath)
    .sort((a, b) => a.localeCompare(b));

  let candidates = [];
  if (packId === 'WEB-PROTOCOL-AND-AUTH') {
    candidates = [...allNonTest.filter((p) => WEB_PATH_RE.test(p)), ...entryList];
  } else if (packId === 'CLIENT-SIDE') {
    candidates = allNonTest.filter((p) => CLIENT_PATH_RE.test(p));
  } else if (packId === 'SUPPLY-CHAIN-AND-RELEASE') {
    candidates = [...allNonTest.filter((p) => SUPPLY_FILE_RE.test(p)), ...agentList];
  } else if (packId === 'AI-AND-LLM') {
    candidates = [
      ...agentList,
      ...allNonTest.filter((p) => /second-opinion|llm-cache|attack-packs/i.test(p)),
    ];
  } else if (packId === 'CLOUD-AND-DEPLOYMENT') {
    candidates = allNonTest.filter((p) => CLOUD_PATH_RE.test(p));
  } else if (packId === 'DATA-ISOLATION-AND-LIFECYCLE') {
    candidates = allNonTest.filter((p) => DATA_FILE_RE.test(p));
    if (candidates.length === 0) candidates = allNonTest.slice(0, 8);
  } else if (packId === 'RESOURCE-EXHAUSTION-AND-AVAILABILITY') {
    candidates = [
      ...allNonTest.filter((p) => /parser|analyzer|json-safety|collect|server/i.test(p)),
      ...entryList,
    ];
    if (candidates.length === 0) candidates = allNonTest.slice(0, 8);
  } else if (packId === 'DESKTOP-MOBILE-AND-LOCAL-IPC') {
    candidates = [...allNonTest.filter((p) => LOCAL_IPC_PATH_RE.test(p)), ...entryList];
  }

  return Array.from(new Set(candidates)).sort((a, b) => a.localeCompare(b)).slice(0, MAX_STARTING_PATHS);
}

function findingMatchesPack(finding, pack, startingPathSet) {
  const ruleId = String(finding.ruleId || '');
  const adapterId = String(finding.adapterId || '');
  const path = normalizePosixPath(finding.path || finding.file || '');

  if (finding.attackClass === pack.id) {
    return true;
  }

  const ruleMatch = pack.staticRulePrefixes.some((prefix) => ruleId.startsWith(prefix));
  if (ruleMatch) {
    if (pack.id === 'SUPPLY-CHAIN-AND-RELEASE' && ruleId.startsWith('unicode-smuggle/')) {
      return startingPathSet.size === 0 || startingPathSet.has(path) || SUPPLY_FILE_RE.test(path);
    }
    return true;
  }

  if (path && startingPathSet.has(path) && (pack.staticAdapters.includes(adapterId) || adapterId === 'second-opinion')) {
    return true;
  }
  if (Array.isArray(finding.trace)) {
    for (const step of finding.trace) {
      const stepPath = normalizePosixPath(step && step.file);
      if (stepPath && startingPathSet.has(stepPath)) return true;
    }
  }
  return false;
}

function itemMatchesPackForLlm(item, pack, startingPathSet) {
  if (!item || typeof item !== 'object') return false;
  if (item.attackClass) return item.attackClass === pack.id;
  const itemPath = normalizePosixPath(item.path || item.file || '');
  if (itemPath && startingPathSet.has(itemPath)) return true;
  if (Array.isArray(item.trace)) {
    for (const step of item.trace) {
      const stepPath = normalizePosixPath(step && step.file);
      if (stepPath && startingPathSet.has(stepPath)) return true;
    }
  }
  return false;
}

function hashesMatchPrior(startingPaths, startingPathHashes, priorUnit) {
  if (!Array.isArray(startingPaths) || startingPaths.length === 0) {
    return false;
  }
  if (!priorUnit || !Array.isArray(priorUnit.startingPaths) || !priorUnit.startingPathHashes) {
    return false;
  }
  const prevPaths = [...priorUnit.startingPaths].sort((a, b) => a.localeCompare(b));
  if (prevPaths.length !== startingPaths.length) return false;
  for (let i = 0; i < startingPaths.length; i += 1) {
    const p = startingPaths[i];
    if (prevPaths[i] !== p) return false;
    if (priorUnit.startingPathHashes[p] !== startingPathHashes[p]) return false;
  }
  return true;
}

function applyCarryForward(unit, priorUnit) {
  if (!priorUnit) {
    return { ...unit, priorStatus: 'new' };
  }

  const sameSource = hashesMatchPrior(unit.startingPaths, unit.startingPathHashes, priorUnit);

  if (priorUnit.status === 'candidate' || priorUnit.status === 'blocked' || priorUnit.status === 'planned') {
    return { ...unit, priorStatus: 'prior_needs_validation' };
  }

  if (priorUnit.status === 'covered') {
    const isConfirmed = priorUnit.evidenceKind === 'llm-verified';
    if (sameSource) {
      return {
        ...unit,
        priorStatus: isConfirmed ? 'prior_confirmed_same_source' : 'prior_covered_same_source',
      };
    }
    if (unit.evidenceKind === 'llm-verified') {
      return {
        ...unit,
        priorStatus: isConfirmed ? 'prior_confirmed_changed_source' : 'prior_covered_changed_source',
        note: 'Source hash changed since prior ledger; current LLM verification retained.',
      };
    }
    const reopenedStatus = unit.findingFingerprints.length > 0 ? 'candidate' : 'planned';
    const reopenedEvidence = reopenedStatus === 'candidate' ? 'static-rules' : 'none';
    return {
      ...unit,
      status: reopenedStatus,
      evidenceKind: reopenedEvidence,
      priorStatus: isConfirmed ? 'prior_confirmed_changed_source' : 'prior_covered_changed_source',
      note: 'Source hash changed since prior ledger; unit reopened for verification.',
    };
  }

  return { ...unit, priorStatus: 'new' };
}

/**
 * Builds and validates a deterministic coverage-ledger.json document for an Audit Run.
 */
export async function buildCoverageLedger(context = {}) {
  const repoRoot = resolve(context.repoRoot || process.cwd());
  const profile = context.profile || 'fast';
  const generatedAt = context.generatedAt || new Date().toISOString();
  const archetypes = Array.isArray(context.graph?.archetypes?.archetypes)
    ? [...context.graph.archetypes.archetypes].sort((a, b) => a.localeCompare(b))
    : Array.isArray(context.archetypes)
      ? [...context.archetypes].sort((a, b) => a.localeCompare(b))
      : [];
  const surfaceCues = Array.from(new Set((context.surfaceCues || []).map(String))).sort((a, b) =>
    a.localeCompare(b)
  );
  const graphFiles = (context.graph?.files || []).map((f) => normalizePosixPath(f.path)).filter(Boolean);
  const repoFilePaths = (context.repoFilePaths || graphFiles).map(normalizePosixPath).filter(Boolean);
  const agentSurfaceFiles = (context.agentSurfaceFiles || []).map(normalizePosixPath).filter(Boolean);
  const executedSet = new Set(context.executedAdapters || []);
  const failedSet = new Set(context.failedAdapters || []);
  const findings = Array.isArray(context.findings) ? context.findings : [];
  const llmResult = context.llmResult && typeof context.llmResult === 'object' ? context.llmResult : null;
  const rejectedCandidates = Array.isArray(llmResult?.rejectedCandidates) ? llmResult.rejectedCandidates : [];

  const priorById = new Map();
  if (context.priorLedger && Array.isArray(context.priorLedger.units)) {
    for (const u of context.priorLedger.units) {
      if (u && u.coverageId) priorById.set(u.coverageId, u);
    }
  }

  const { applicable } = selectApplicableAttackPacks({
    archetypes,
    surfaceCues,
    files: [...repoFilePaths, ...graphFiles],
    agentSurfaceFiles,
  });
  const applicableSet = new Set(applicable.map((p) => p.id));

  const units = [];
  for (const pack of ATTACK_PACKS) {
    const surface = pack.defaultSurface;
    const trustBoundary = pack.defaultBoundary;
    const coverageId = `${surface}::${trustBoundary}::${pack.id}`;
    const isApplicable = applicableSet.has(pack.id);

    if (!isApplicable) {
      units.push({
        coverageId,
        surface,
        trustBoundary,
        attackClass: pack.id,
        startingPaths: [],
        startingPathHashes: {},
        status: 'not_applicable',
        evidenceKind: 'none',
        priorStatus: 'new',
        findingFingerprints: [],
        note: `No matching repository archetype or file surface for ${pack.id}.`,
      });
      continue;
    }

    const candidatePaths = selectPackStartingPaths(pack.id, {
      repoFilePaths,
      graphFiles,
      entrypoints: context.entrypoints,
      agentSurfaceFiles,
    });
    const startingPathHashes = await computeStartingPathHashes(repoRoot, candidatePaths);
    const startingPaths = Object.keys(startingPathHashes).sort((a, b) => a.localeCompare(b));
    const startingPathSet = new Set(startingPaths);

    const matchingFindings = findings.filter((f) => findingMatchesPack(f, pack, startingPathSet));
    const staticMatches = matchingFindings.filter((f) => f.adapterId !== 'second-opinion');
    const llmMatches = matchingFindings.filter(
      (f) => f.adapterId === 'second-opinion' && itemMatchesPackForLlm(f, pack, startingPathSet)
    );
    const llmRejected = rejectedCandidates.filter((rc) => itemMatchesPackForLlm(rc, pack, startingPathSet));

    const matchedFingerprints = Array.from(
      new Set(
        [...staticMatches, ...llmMatches]
          .map((f) => f.fingerprint || (f.partialFingerprints && f.partialFingerprints['kaira/v1']))
          .filter((fp) => typeof fp === 'string' && SHA256_HEX_RE.test(fp))
      )
    ).sort((a, b) => a.localeCompare(b));

    const llmCounts = {
      confirmed: llmMatches.filter((f) => f.verdict === 'confirmed').length,
      needs_validation: llmMatches.filter((f) => f.verdict !== 'confirmed').length,
      rejected: llmRejected.length,
    };
    const hasLlmForUnit = llmCounts.confirmed + llmCounts.needs_validation + llmCounts.rejected > 0;

    const hasExecutedStatic = pack.staticAdapters.some((id) => executedSet.has(id));
    const hasFailedStatic = pack.staticAdapters.some((id) => failedSet.has(id));
    const onlyFallbackFloorGuard =
      Boolean(context.floorGuardFallback) &&
      pack.staticAdapters.includes('floor-guard') &&
      pack.staticAdapters.filter((id) => executedSet.has(id)).every((id) => id === 'floor-guard');

    let status = 'planned';
    let evidenceKind = 'none';
    let note = 'Awaiting deeper audit coverage.';

    if (staticMatches.length > 0 || llmCounts.needs_validation > 0) {
      status = 'candidate';
      evidenceKind = hasLlmForUnit ? 'llm-verified' : 'static-rules';
      note = hasLlmForUnit
        ? `${matchedFingerprints.length} candidate finding(s) (${llmCounts.confirmed} confirmed, ${llmCounts.needs_validation} needs_validation) mapped to ${pack.id}.`
        : `${matchedFingerprints.length} static candidate finding(s) mapped to ${pack.id}.`;
    } else if (llmCounts.confirmed > 0 || llmCounts.rejected > 0) {
      status = 'covered';
      evidenceKind = 'llm-verified';
      note = `LLM verification completed for ${pack.id} (${llmCounts.confirmed} confirmed, ${llmCounts.rejected} rejected).`;
    } else if (hasFailedStatic && !hasExecutedStatic) {
      status = 'blocked';
      evidenceKind = 'none';
      note = `Required static adapter(s) for ${pack.id} failed or were unavailable.`;
    } else if (onlyFallbackFloorGuard) {
      status = 'planned';
      evidenceKind = 'static-rules';
      note = `Degraded minimal floor-guard fallback ran for ${pack.id}; install kaira-kit floor-guard for full coverage.`;
    } else if (hasExecutedStatic) {
      status = 'covered';
      evidenceKind = 'static-rules';
      note = `Deterministic static rules executed for ${pack.id} (${startingPaths.length} starting path(s)).`;
    }

    const baseUnit = {
      coverageId,
      surface,
      trustBoundary,
      attackClass: pack.id,
      startingPaths,
      startingPathHashes,
      status,
      evidenceKind,
      priorStatus: 'new',
      findingFingerprints: matchedFingerprints,
      ...(hasLlmForUnit ? { llmVerdicts: llmCounts } : {}),
      note,
    };

    units.push(applyCarryForward(baseUnit, priorById.get(coverageId)));
  }

  const summary = {
    total: units.length,
    planned: 0,
    covered: 0,
    candidate: 0,
    blocked: 0,
    not_applicable: 0,
    out_of_scope: 0,
  };
  for (const unit of units) {
    summary[unit.status] += 1;
  }

  const isPartial =
    units.length === 0 ||
    units.some(
      (u) =>
        u.status === 'planned' ||
        u.status === 'blocked' ||
        u.status === 'candidate' ||
        u.evidenceKind === 'static-rules'
    );

  const llmMetaVerdicts = llmResult?.llmMeta?.verdicts || null;
  const hasLlmVerdicts = Boolean(llmMetaVerdicts || rejectedCandidates.length > 0);
  const sanitizedRejected = rejectedCandidates
    .map((rc) => {
      const file = normalizePosixPath(rc?.file);
      if (!isSafeRepoPath(file)) return null;
      return {
        ruleId: scrubString(String(rc.ruleId || 'llm/general-advisory')),
        file,
        line: Number.isInteger(rc.line) && rc.line > 0 ? rc.line : 1,
        ...(rc.attackClass ? { attackClass: rc.attackClass } : {}),
        reason: scrubPiiString(scrubString(String(rc.reason || 'Rejected by independent verifier.'))),
      };
    })
    .filter(Boolean);

  const ledger = {
    schemaVersion: LEDGER_SCHEMA_VERSION,
    completeness: isPartial ? 'partial' : 'complete',
    generatedAt,
    profile,
    archetypes,
    surfaceCues,
    summary,
    ...(hasLlmVerdicts
      ? {
          llmVerdicts: {
            confirmed: Number(llmMetaVerdicts?.confirmed || 0),
            needs_validation: Number(llmMetaVerdicts?.needs_validation || 0),
            rejected: Number(llmMetaVerdicts?.rejected ?? sanitizedRejected.length),
            rejectedCandidates: sanitizedRejected,
          },
        }
      : {}),
    units,
  };

  return assertValidCoverageLedger(ledger, 'coverage-ledger.json');
}
