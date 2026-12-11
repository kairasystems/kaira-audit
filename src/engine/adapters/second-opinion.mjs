import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

import { ATTACK_PACK_IDS } from '../attack-packs/catalog.mjs';
import { buildArchetypeAttackChecklist, truncateUtf8Safe } from '../attack-packs/checklists.mjs';
import { compileExcludePatterns, matchesExcludePattern } from '../fs/exclude.mjs';
import { pathIsInsideRoot } from '../fs/atomic.mjs';
import { DEFAULT_IGNORES } from '../fs/collect.mjs';
import { isTestFile } from '../graph/parsers.mjs';
import { CONFIG_JSON_LIMITS, parseJsonSafe } from '../json-safety.mjs';
import { buildScrubbedEnv, findBinaryOnPath, runHardenedGit } from '../process-utils.mjs';
import { scrubPiiString } from './hygiene-compliance.mjs';
import { isBinaryBuffer } from './shared.mjs';
import {
  assertSecretSafePayload,
  scrubString,
  scrubDeep,
} from '../redaction.mjs';
import {
  DEFAULT_CACHE_TTL_DAYS,
  computeLlmCacheKey,
  readLlmCache,
  writeLlmCache,
} from '../llm-cache.mjs';

export const SECOND_OPINION_TOOL_ID = 'second-opinion';
export const MAX_LLM_FINDINGS = 20;
export const DEFAULT_MAX_LLM_CALLS = 3;
export const MAX_LLM_CALLS_CEILING = 5;
export const DEFAULT_HUNTER_PRESET = 'diff';
export const DEFAULT_VERIFIER_PRESET = 'deep';
export const DEFAULT_VERIFIER_BATCH_SIZE = 3;

const MAX_HEADER_BYTES = 4 * 1024;
const CODEX_MAX_BYTES = 64 * 1024;
const CLAUDE_MAX_BYTES = 12 * 1024;
const DEFAULT_TIMEOUT_MS = 120_000;
const DEFAULT_TOP_K = 8;
const DEFAULT_SLICE_RADIUS = 40;

const LLM_PROVIDER_ENV_KEYS = new Set([
  'OPENAI_API_KEY',
  'ANTHROPIC_API_KEY',
  'APPDATA',
  'LOCALAPPDATA',
  'XDG_CONFIG_HOME',
  'XDG_DATA_HOME',
  'XDG_CACHE_HOME',
  'KAIRA_SECOND_OPINION_BIN',
]);

export const LLM_RULE_TAXONOMY = Object.freeze([
  'llm/logic-bug',
  'llm/authz-gap',
  'llm/injection-or-boundary',
  'llm/race-or-state',
  'llm/resource-or-error',
  'llm/contract-violation',
  'llm/coupling-or-complexity',
  'llm/general-advisory',
]);

export const TRACE_STEP_KINDS = Object.freeze(['entrypoint', 'propagation', 'sink']);

export const CONDITION_KINDS = Object.freeze([
  'authentication_level',
  'authorization_role',
  'user_interaction',
  'system_configuration',
  'network_routing',
  'environmental_dependency',
  'data_state',
  'timing_dependency',
  'third_party_dependency',
]);

export const VERIFICATION_VERDICTS = Object.freeze(['confirmed', 'needs_validation', 'rejected']);

const TAXONOMY_SET = new Set(LLM_RULE_TAXONOMY);
const TRACE_KIND_SET = new Set(TRACE_STEP_KINDS);
const CONDITION_KIND_SET = new Set(CONDITION_KINDS);
const VERDICT_SET = new Set(VERIFICATION_VERDICTS);
const ATTACK_PACK_SET = new Set(ATTACK_PACK_IDS);
const CONFIDENCE_RANK = Object.freeze({ low: 1, medium: 2, high: 3 });

const CLAUDE_PRESETS = new Set(['claude', 'claude-fast', 'claude-deep', 'claude-opus']);

const PRESET_MODEL_MAP = Object.freeze({
  diff: 'gpt-6.2-sol',
  fast: 'gpt-6.2-sol',
  codex: 'gpt-6.2-sol',
  deep: 'gpt-6.2-astra',
  triage: 'gpt-6-luna',
  claude: 'claude-sonnet-5-5',
  'claude-fast': 'claude-sonnet-5-5',
  'claude-deep': 'claude-sonnet-5-5',
  'claude-opus': 'claude-opus-5-5',
});

const PRESET_EFFORT_MAP = Object.freeze({
  diff: 'medium',
  fast: 'low',
  codex: 'medium',
  deep: 'high',
  triage: 'low',
  claude: 'medium',
  'claude-fast': 'medium',
  'claude-deep': 'high',
  'claude-opus': 'medium',
});

function resolvePresetModel(preset) {
  return PRESET_MODEL_MAP[String(preset || DEFAULT_HUNTER_PRESET).toLowerCase()] || 'gpt-6.2-sol';
}

function resolvePresetEffort(preset, explicitEffort) {
  if (explicitEffort) return String(explicitEffort).toLowerCase();
  return PRESET_EFFORT_MAP[String(preset || DEFAULT_HUNTER_PRESET).toLowerCase()] || 'medium';
}

export function resolveDefaultVerifierPreset(hunterPreset) {
  const norm = String(hunterPreset || DEFAULT_HUNTER_PRESET).toLowerCase();
  return norm === 'deep' ? 'diff' : DEFAULT_VERIFIER_PRESET;
}

export function resolveVerifierEffort(verifierPreset, explicitEffort) {
  if (explicitEffort) return String(explicitEffort).toLowerCase();
  const norm = String(verifierPreset || DEFAULT_VERIFIER_PRESET).toLowerCase();
  if (norm === 'deep') return 'medium';
  return resolvePresetEffort(norm, null);
}

const DENIED_BASENAMES = new Set([
  '.env',
  '.envrc',
  '.npmrc',
  '.netrc',
  '.pypirc',
  '.pgpass',
  '.htpasswd',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'cargo.lock',
  'poetry.lock',
  'gemfile.lock',
  'composer.lock',
  'go.sum',
]);

const DENIED_EXTS = new Set(['.pem', '.key', '.p12', '.pfx']);

const HUNTER_PROMPT_TEMPLATE_V2 = [
  'You are Stage 1 (Hunter) in a read-only security and architecture review.',
  'Return ONLY valid JSON: {"schemaVersion":2,"findings":[{"ruleId","attackClass","file","line","level","confidence","crossedBoundary","impactedPrincipal","trace":[{"kind","file","line","scope","description"}],"conditions":[{"kind","description"}],"message","rationale","suggestedFix"}]} or NO_MATERIAL_ISSUES.',
  `Allowed ruleId values: ${LLM_RULE_TAXONOMY.join(', ')}.`,
  `Allowed trace[].kind values: ${TRACE_STEP_KINDS.join(', ')}.`,
  `Allowed conditions[].kind values: ${CONDITION_KINDS.join(', ')}.`,
  'Only reference files present in the packet below. Never suggest more than 20 findings.',
].join('\n');

const VERIFIER_PROMPT_TEMPLATE_V2 = [
  'You are Stage 2 (Independent Verifier) in a read-only adversarial security review.',
  'Verify each candidate claim strictly against the scrubbed source slices below without assuming unshown runtime state.',
  'Return ONLY valid JSON: {"schemaVersion":2,"verdicts":[{"candidateId","verdict","confidence","trace":[{"kind","file","line","scope","description"}],"conditions":[{"kind","description"}],"validationBlocker":{"missingFact","verificationPlan"},"remediation","reason"}]}.',
  `Allowed verdict values: ${VERIFICATION_VERDICTS.join(', ')}.`,
  'Use "confirmed" ONLY when entrypoint -> sink and preconditions are proven in the slices; use "needs_validation" with validationBlocker when runtime/config/external state is unseen; use "rejected" when disproven.',
].join('\n');

const HUNTER_PROMPT_TEMPLATE_HASH = crypto
  .createHash('sha256')
  .update(HUNTER_PROMPT_TEMPLATE_V2)
  .digest('hex')
  .slice(0, 16);

const VERIFIER_PROMPT_TEMPLATE_HASH = crypto
  .createHash('sha256')
  .update(VERIFIER_PROMPT_TEMPLATE_V2)
  .digest('hex')
  .slice(0, 16);

export function isPreSendDeniedPath(relPath) {
  if (typeof relPath !== 'string' || relPath.length === 0) return true;
  const normalized = relPath.replace(/\\/g, '/');
  const base = path.posix.basename(normalized).toLowerCase();
  if (DENIED_BASENAMES.has(base)) return true;
  if (base.startsWith('.env.')) return true;
  if (
    base.startsWith('id_rsa') ||
    base.startsWith('id_ed25519') ||
    base.startsWith('id_ecdsa') ||
    base.startsWith('id_dsa')
  ) {
    return true;
  }
  const ext = path.posix.extname(base);
  if (DENIED_EXTS.has(ext)) return true;
  return false;
}

function getPresetMaxBytes(preset) {
  return CLAUDE_PRESETS.has(String(preset || DEFAULT_HUNTER_PRESET).toLowerCase()) ? CLAUDE_MAX_BYTES : CODEX_MAX_BYTES;
}

function isPathExcluded(compiledExcludes, normPath) {
  const segs = normPath.split('/');
  if (segs.some((s) => DEFAULT_IGNORES.has(s.toLowerCase()) || s.startsWith('.git'))) return true;
  const base = segs[segs.length - 1] || '';
  return matchesExcludePattern(compiledExcludes, normPath, base);
}

function resolveRealRepoRoot(repoRoot) {
  let realRepoRoot = path.resolve(repoRoot || '.');
  try {
    realRepoRoot = fs.realpathSync(realRepoRoot);
  } catch (err) {
    void err;
  }
  return realRepoRoot;
}

function isSafeGitRef(ref) {
  return typeof ref === 'string' && ref.length > 0 && !ref.startsWith('-') && !/[\0\s]/.test(ref);
}

function scrubPacketText(text) {
  return scrubPiiString(scrubString(text));
}

function readSafeRepoTextFile(repoRoot, realRepoRoot, relPath) {
  const absPath = path.join(repoRoot, relPath);
  let lst;
  try {
    lst = fs.lstatSync(absPath);
  } catch (err) {
    void err;
    return null;
  }
  if (!lst.isFile() || lst.isSymbolicLink() || lst.size > 2 * 1024 * 1024) return null;
  let realFile;
  try {
    realFile = fs.realpathSync(absPath);
  } catch (err) {
    void err;
    return null;
  }
  if (!pathIsInsideRoot(realRepoRoot, realFile)) return null;
  let rawBuf;
  try {
    rawBuf = fs.readFileSync(realFile);
  } catch (err) {
    void err;
    return null;
  }
  if (isBinaryBuffer(rawBuf)) return null;
  return scrubPacketText(rawBuf.toString('utf8'));
}

async function collectDiffFilesIfAvailable(repoRoot, baseRef) {
  if (baseRef && !isSafeGitRef(baseRef)) return { ok: false, files: [] };
  const args = baseRef
    ? ['diff', '--no-textconv', '--no-ext-diff', '--name-only', '-z', baseRef, '--']
    : ['status', '--porcelain', '-z'];
  const res = await runHardenedGit(args, repoRoot, 10000);
  if (!res) return { ok: false, files: [] };
  if (!res.stdout) return { ok: true, files: [] };
  const out = [];
  const entries = res.stdout.split('\0');
  for (let i = 0; i < entries.length; i++) {
    const raw = entries[i];
    if (!raw) continue;
    let rel;
    if (baseRef) {
      rel = raw;
    } else {
      const status = raw.slice(0, 2);
      rel = raw.slice(3);
      if (status.includes('R') || status.includes('C')) {
        i += 1;
      }
    }
    const norm = rel.replace(/\\/g, '/');
    if (norm && !isPreSendDeniedPath(norm)) out.push(norm);
  }
  return { ok: true, files: Array.from(new Set(out)) };
}

function parseDiffHunksByFile(rawDiffText) {
  const byFile = new Map();
  if (typeof rawDiffText !== 'string' || !rawDiffText.trim()) return byFile;
  const sections = rawDiffText.split(/^diff --git /m);
  for (const sec of sections) {
    if (!sec.trim()) continue;
    const lines = sec.split(/\r?\n/);
    let relPath = null;
    for (const ln of lines) {
      if (ln.startsWith('+++ b/')) {
        relPath = ln.slice(6).trim().replace(/\\/g, '/');
        break;
      }
      if (ln.startsWith('+++ "b/') && ln.endsWith('"')) {
        relPath = ln.slice(7, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\').replace(/\\/g, '/');
        break;
      }
    }
    if (!relPath || relPath === '/dev/null' || isPreSendDeniedPath(relPath)) continue;
    const hunkLines = [];
    let inHunk = false;
    for (const ln of lines) {
      if (ln.startsWith('@@ ')) {
        inHunk = true;
      }
      if (inHunk) hunkLines.push(ln);
    }
    if (hunkLines.length === 0) continue;
    const scrubbed = scrubPacketText(hunkLines.join('\n'));
    byFile.set(relPath, { text: scrubbed });
  }
  return byFile;
}

function extractHunkLineRanges(diffText) {
  const ranges = [];
  if (typeof diffText !== 'string' || !diffText) return ranges;
  const lines = diffText.split(/\r?\n/);
  const headerRe = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/;
  let rangeStart = null;
  let curLine = null;
  const flush = () => {
    if (rangeStart !== null && curLine !== null && curLine > rangeStart) {
      ranges.push([rangeStart, curLine - 1]);
    }
    rangeStart = null;
    curLine = null;
  };
  for (const ln of lines) {
    const m = headerRe.exec(ln);
    if (m) {
      flush();
      const start = Number(m[1]);
      const count = m[2] !== undefined ? Number(m[2]) : 1;
      if (Number.isInteger(start) && start >= 1 && count > 0) {
        rangeStart = start;
        curLine = start;
      }
      continue;
    }
    if (curLine === null) continue;
    if (ln.startsWith('+') || ln.startsWith(' ')) {
      curLine += 1;
    }
  }
  flush();
  return ranges;
}

async function collectDiffHunksByFile(repoRoot, baseRef, diffFiles) {
  if (!Array.isArray(diffFiles) || diffFiles.length === 0) return new Map();
  if (baseRef && !isSafeGitRef(baseRef)) return new Map();
  const args = [
    'diff',
    '--no-textconv',
    '--no-ext-diff',
    '-U3',
    ...(baseRef ? [baseRef] : ['HEAD']),
    '--',
    ...diffFiles,
  ];
  const res = await runHardenedGit(args, repoRoot, 10000);
  if (!res || !res.stdout) return new Map();
  return parseDiffHunksByFile(res.stdout);
}

export function assembleScrubbedContextPacket({
  repoRoot,
  preset = DEFAULT_HUNTER_PRESET,
  topK = DEFAULT_TOP_K,
  files = [],
  diffFiles = [],
  diffHunksByFile = null,
  excludePatterns = [],
  explicitDiffScope = false,
  graphSummary = null,
  archetypes = null,
  surfaceCues = null,
  agentSurfaceFiles = null,
} = {}) {
  const maxBytes = Math.max(
    MAX_HEADER_BYTES + 256,
    getPresetMaxBytes(preset) - Buffer.byteLength(`${HUNTER_PROMPT_TEMPLATE_V2}\n\n`, 'utf8')
  );
  const diffSet = new Set((diffFiles || []).map((f) => String(f).replace(/\\/g, '/')));
  const scopeMode = explicitDiffScope || diffSet.size > 0 ? 'diff' : 'top-k';
  const effectiveTopK = Math.max(1, Number(topK) || DEFAULT_TOP_K);
  const compiledExcludes = compileExcludePatterns(excludePatterns);

  const effectiveArchetypes = archetypes ?? graphSummary?.archetypes ?? [];
  const effectiveSurfaceCues = surfaceCues ?? graphSummary?.surfaceCues ?? [];
  const effectiveAgentFiles = agentSurfaceFiles ?? graphSummary?.agentSurfaceFiles ?? [];
  const checklist = buildArchetypeAttackChecklist({
    archetypes: effectiveArchetypes,
    surfaceCues: effectiveSurfaceCues,
    files,
    agentSurfaceFiles: effectiveAgentFiles,
    maxBytes: 1400,
  });

  const headerObj = {
    preset: String(preset || DEFAULT_HUNTER_PRESET),
    scopeMode,
    attackPacks: checklist.packIds,
    summary: graphSummary ? scrubDeep(graphSummary) : null,
  };
  let headerText = scrubPiiString(`# Structural Summary\n${JSON.stringify(headerObj)}\n`);
  if (checklist.packIds.length > 0 && checklist.promptSection) {
    headerText += `${scrubPacketText(checklist.promptSection)}\n`;
  }
  headerText += '\n';
  if (Buffer.byteLength(headerText, 'utf8') > MAX_HEADER_BYTES) {
    headerText = `${truncateUtf8Safe(headerText, MAX_HEADER_BYTES - 16, '')}\n...[truncated]\n`;
  }

  const fileList = Array.isArray(files) ? [...files] : [];
  if (scopeMode === 'diff') {
    const known = new Set(fileList.map((f) => (f && typeof f.path === 'string' ? f.path.replace(/\\/g, '/') : '')));
    for (const dp of diffSet) {
      if (!known.has(dp) && !isPreSendDeniedPath(dp) && !isPathExcluded(compiledExcludes, dp)) {
        fileList.push({ path: dp, blastScore: 0 });
      }
    }
  }

  const candidates = fileList
    .filter((f) => {
      if (!f || typeof f.path !== 'string' || isPreSendDeniedPath(f.path)) return false;
      const norm = f.path.replace(/\\/g, '/');
      if (isPathExcluded(compiledExcludes, norm)) return false;
      if (scopeMode === 'diff') return diffSet.has(norm);
      return !isTestFile(norm);
    })
    .map((f) => ({
      path: f.path.replace(/\\/g, '/'),
      blastScore: Number(f.blastScore ?? f.riskScore ?? 0),
      inDiff: diffSet.has(f.path.replace(/\\/g, '/')),
    }))
    .sort((a, b) => {
      if (a.inDiff !== b.inDiff) return a.inDiff ? -1 : 1;
      if (b.blastScore !== a.blastScore) return b.blastScore - a.blastScore;
      return a.path.localeCompare(b.path);
    });

  const chunks = [headerText];
  let usedBytes = Buffer.byteLength(headerText, 'utf8');
  const sentFiles = new Map();
  const realRepoRoot = resolveRealRepoRoot(repoRoot);

  for (const item of candidates) {
    if (scopeMode !== 'diff' && sentFiles.size >= effectiveTopK) break;
    const hunkEntry =
      scopeMode === 'diff' && diffHunksByFile instanceof Map ? diffHunksByFile.get(item.path) : null;

    let contentToPack;
    let isDiffHunk = false;
    if (hunkEntry && typeof hunkEntry.text === 'string' && hunkEntry.text.length > 0) {
      contentToPack = hunkEntry.text;
      isDiffHunk = true;
    } else {
      const text = readSafeRepoTextFile(repoRoot, realRepoRoot, item.path);
      if (text === null) continue;
      contentToPack = text;
    }

    const fileHeader = `## FILE: ${item.path} (blastScore=${item.blastScore})${isDiffHunk ? ' [diff]' : ''}\n`;
    const fileFooter = '\n';
    const overhead = Buffer.byteLength(fileHeader + fileFooter, 'utf8');
    if (usedBytes + overhead >= maxBytes) break;

    const remaining = maxBytes - usedBytes - overhead;
    const body = truncateUtf8Safe(contentToPack, remaining, '');
    const block = `${fileHeader}${body}${fileFooter}`;
    chunks.push(block);
    usedBytes += Buffer.byteLength(block, 'utf8');
    if (isDiffHunk) {
      const ranges = extractHunkLineRanges(body);
      const maxEnd = ranges.reduce((acc, [, e]) => Math.max(acc, e), 1);
      sentFiles.set(item.path, { lineCount: maxEnd, ranges, blastScore: item.blastScore });
    } else {
      const includedLineCount = body.split(/\r?\n/).length;
      sentFiles.set(item.path, { lineCount: includedLineCount, blastScore: item.blastScore });
    }
    if (usedBytes >= maxBytes) break;
  }

  const text = chunks.join('');
  assertSecretSafePayload(text, 'second-opinion-pre-send');

  const hash = crypto.createHash('sha256').update(text).digest('hex');
  return {
    text,
    bytes: Buffer.byteLength(text, 'utf8'),
    hash,
    scopeMode,
    sentFiles,
    attackPacks: checklist.packIds,
  };
}

function extractJsonObject(rawStdout) {
  if (typeof rawStdout !== 'string') return null;
  const trimmed = rawStdout.trim();
  if (!trimmed) return null;

  const fenced = /```(?:json)?\s*([\s\S]*?)```/i.exec(trimmed);
  const candidate = fenced ? fenced[1].trim() : trimmed;
  try {
    return parseJsonSafe(candidate, { ...CONFIG_JSON_LIMITS, label: 'second-opinion' });
  } catch (err) {
    void err;
    const start = candidate.indexOf('{');
    const end = candidate.lastIndexOf('}');
    if (start >= 0 && end > start) {
      try {
        return parseJsonSafe(candidate.slice(start, end + 1), {
          ...CONFIG_JSON_LIMITS,
          label: 'second-opinion',
        });
      } catch (innerErr) {
        void innerErr;
        return null;
      }
    }
    return null;
  }
}

function isLineWithinFileMeta(line, fileMeta) {
  if (!Number.isInteger(line) || line < 1 || !fileMeta) return false;
  const hasRanges = Array.isArray(fileMeta.ranges) && fileMeta.ranges.length > 0;
  if (hasRanges) {
    return fileMeta.ranges.some(([s, e]) => line >= s && line <= e);
  }
  return line <= Math.max(1, fileMeta.lineCount || 1);
}

function normalizeGroundedTrace(rawTrace, filesMetaMap) {
  if (!Array.isArray(rawTrace)) return [];
  const out = [];
  for (const step of rawTrace) {
    if (!step || typeof step !== 'object') continue;
    const kind = typeof step.kind === 'string' ? step.kind.trim().toLowerCase() : '';
    if (!TRACE_KIND_SET.has(kind)) continue;
    const relFile = typeof step.file === 'string' ? step.file.replace(/\\/g, '/') : '';
    const fileMeta = filesMetaMap instanceof Map ? filesMetaMap.get(relFile) : null;
    if (!fileMeta) continue;
    const lineNum = Number(step.line);
    if (!isLineWithinFileMeta(lineNum, fileMeta)) continue;
    const scope = typeof step.scope === 'string' && step.scope.trim() ? scrubString(step.scope.trim()) : undefined;
    const description = scrubString(String(step.description || step.scope || kind));
    out.push({
      kind,
      file: relFile,
      line: lineNum,
      ...(scope ? { scope } : {}),
      description,
    });
  }
  return out;
}

function normalizeConditions(rawConditions) {
  if (!Array.isArray(rawConditions)) return [];
  const out = [];
  for (const cond of rawConditions) {
    if (!cond || typeof cond !== 'object') continue;
    const kind = typeof cond.kind === 'string' ? cond.kind.trim().toLowerCase() : '';
    if (!CONDITION_KIND_SET.has(kind)) continue;
    const desc = typeof cond.description === 'string' ? scrubString(cond.description.trim()) : '';
    if (!desc) continue;
    out.push({ kind, description: desc });
  }
  return out;
}

export function parseAndGroundLlmResponse(
  rawStdout,
  sentFiles,
  { minConfidence = 'medium', preset = DEFAULT_HUNTER_PRESET, effort = null, scopeMode = 'top-k', cacheHit = false } = {}
) {
  if (typeof rawStdout === 'string' && rawStdout.trim() === 'NO_MATERIAL_ISSUES') {
    return { ok: true, findings: [] };
  }

  const parsed = extractJsonObject(rawStdout);
  if (!parsed || !Array.isArray(parsed.findings)) {
    return { ok: false, findings: [], reason: 'Invalid JSON or missing findings array' };
  }

  const minRank = CONFIDENCE_RANK[String(minConfidence || 'medium').toLowerCase()] || 2;
  const grounded = [];
  const seenIds = new Set();

  for (const raw of parsed.findings) {
    if (grounded.length >= MAX_LLM_FINDINGS) break;
    if (!raw || typeof raw !== 'object') continue;

    const relFile = typeof raw.file === 'string' ? raw.file.replace(/\\/g, '/') : '';
    const fileMeta = sentFiles instanceof Map ? sentFiles.get(relFile) : null;
    if (!fileMeta) continue;

    const conf = String(raw.confidence || 'medium').toLowerCase();
    const confRank = CONFIDENCE_RANK[conf] || 0;
    if (confRank < minRank) continue;

    const rawRule = typeof raw.ruleId === 'string' ? raw.ruleId.trim() : '';
    const ruleId = TAXONOMY_SET.has(rawRule) ? rawRule : 'llm/general-advisory';

    const rawLine = Number(raw.line);
    const inRange = isLineWithinFileMeta(rawLine, fileMeta);
    const line = inRange ? rawLine : 1;
    const grounding = inRange ? 'line' : 'file-only';

    const rawLevel = String(raw.level || 'warning').toLowerCase();
    let level = rawLevel === 'note' ? 'note' : 'warning';
    if (!inRange) level = 'note';

    let candidateId = '';
    if (typeof raw.candidateId === 'string' && raw.candidateId.trim()) {
      const cleaned = scrubString(raw.candidateId.trim()).slice(0, 64);
      if (cleaned && !seenIds.has(cleaned)) candidateId = cleaned;
    }
    if (!candidateId) {
      let seq = grounded.length + 1;
      while (seenIds.has(`cand-${seq}`)) seq += 1;
      candidateId = `cand-${seq}`;
    }
    seenIds.add(candidateId);

    const rawAttack = typeof raw.attackClass === 'string' ? raw.attackClass.trim() : '';
    const attackClass = ATTACK_PACK_SET.has(rawAttack) ? rawAttack : undefined;
    const crossedBoundary =
      typeof raw.crossedBoundary === 'string' && raw.crossedBoundary.trim()
        ? scrubPacketText(raw.crossedBoundary.trim())
        : undefined;
    const impactedPrincipal =
      typeof raw.impactedPrincipal === 'string' && raw.impactedPrincipal.trim()
        ? scrubPacketText(raw.impactedPrincipal.trim())
        : undefined;
    const trace = normalizeGroundedTrace(raw.trace, sentFiles);
    const conditions = normalizeConditions(raw.conditions);

    grounded.push({
      candidateId,
      tool: SECOND_OPINION_TOOL_ID,
      ruleId,
      ...(attackClass ? { attackClass } : {}),
      category: 'advisory',
      advisory: true,
      file: relFile,
      line,
      level,
      confidence: conf,
      grounding,
      ...(crossedBoundary ? { crossedBoundary } : {}),
      ...(impactedPrincipal ? { impactedPrincipal } : {}),
      ...(trace.length > 0 ? { trace } : {}),
      ...(conditions.length > 0 ? { conditions } : {}),
      message: scrubPacketText(String(raw.message || 'Advisory finding from second-opinion review.')),
      rationale: raw.rationale ? scrubPacketText(String(raw.rationale)) : undefined,
      suggestedFix: raw.suggestedFix ? scrubPacketText(String(raw.suggestedFix)) : undefined,
      blastScore: Number(fileMeta.blastScore || 0),
      llmMeta: {
        preset: String(preset || DEFAULT_HUNTER_PRESET),
        model: resolvePresetModel(preset),
        effort: resolvePresetEffort(preset, effort),
        cacheHit: Boolean(cacheHit),
        scopeMode,
      },
    });
  }

  return { ok: true, findings: grounded };
}

function mergeLineRanges(intervals) {
  if (!intervals.length) return [];
  const sorted = [...intervals].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged = [[sorted[0][0], sorted[0][1]]];
  for (let i = 1; i < sorted.length; i++) {
    const [s, e] = sorted[i];
    const last = merged[merged.length - 1];
    if (s <= last[1] + 1) {
      last[1] = Math.max(last[1], e);
    } else {
      merged.push([s, e]);
    }
  }
  return merged;
}

function extractTransmittedLineRanges(bodyText) {
  const nums = [];
  for (const line of String(bodyText || '').split(/\r?\n/)) {
    const m = /^L(\d+):/.exec(line);
    if (m) nums.push(Number(m[1]));
  }
  if (nums.length === 0) return [];
  const ranges = [];
  let start = nums[0];
  let end = nums[0];
  for (let i = 1; i < nums.length; i += 1) {
    if (nums[i] === end + 1) {
      end = nums[i];
    } else {
      ranges.push([start, end]);
      start = nums[i];
      end = nums[i];
    }
  }
  ranges.push([start, end]);
  return ranges;
}

/**
 * Builds the scrubbed Stage 2 Verifier packet containing ONLY candidate claims/traces
 * (never Hunter rationale) and bounded +/-sliceRadius source slices.
 */
export function buildVerifierPacket({
  repoRoot,
  candidates = [],
  verifierPreset = DEFAULT_VERIFIER_PRESET,
  excludePatterns = [],
  sliceRadius = DEFAULT_SLICE_RADIUS,
} = {}) {
  const maxBytes = Math.max(
    1024,
    getPresetMaxBytes(verifierPreset) - Buffer.byteLength(`${VERIFIER_PROMPT_TEMPLATE_V2}\n\n`, 'utf8')
  );
  const compiledExcludes = compileExcludePatterns(excludePatterns);
  const realRepoRoot = resolveRealRepoRoot(repoRoot);
  const radius = Math.max(5, Number(sliceRadius) || DEFAULT_SLICE_RADIUS);

  const rawClaims = (candidates || []).map((c) => ({
    candidateId: c.candidateId,
    ruleId: c.ruleId,
    ...(c.attackClass ? { attackClass: c.attackClass } : {}),
    file: c.file,
    line: c.line,
    ...(c.crossedBoundary ? { crossedBoundary: c.crossedBoundary } : {}),
    ...(c.impactedPrincipal ? { impactedPrincipal: c.impactedPrincipal } : {}),
    trace: Array.isArray(c.trace) ? c.trace : [],
    conditions: Array.isArray(c.conditions) ? c.conditions : [],
    message: c.message,
    ...(c.suggestedFix ? { suggestedFix: c.suggestedFix } : {}),
  }));

  const formatClaimsBlock = (list) =>
    scrubPiiString(`# Candidate Claims\n${JSON.stringify(scrubDeep(list))}\n\n`);
  const fittedClaims = [];
  let claimsBlock = formatClaimsBlock([]);
  for (const claim of rawClaims) {
    let nextBlock = formatClaimsBlock([...fittedClaims, claim]);
    if (Buffer.byteLength(nextBlock, 'utf8') <= maxBytes) {
      fittedClaims.push(claim);
      claimsBlock = nextBlock;
      continue;
    }
    if (fittedClaims.length === 0) {
      const compactClaim = {
        ...claim,
        message: truncateUtf8Safe(String(claim.message || ''), Math.max(64, Math.floor(maxBytes / 3)), ''),
        ...(claim.suggestedFix ? { suggestedFix: truncateUtf8Safe(String(claim.suggestedFix), 120, '') } : {}),
      };
      nextBlock = formatClaimsBlock([compactClaim]);
      if (Buffer.byteLength(nextBlock, 'utf8') <= maxBytes) {
        fittedClaims.push(compactClaim);
        claimsBlock = nextBlock;
      }
    }
    break;
  }
  const chunks = [claimsBlock];
  let usedBytes = Buffer.byteLength(claimsBlock, 'utf8');

  const linesByFile = new Map();
  for (const c of candidates || []) {
    if (!c || typeof c.file !== 'string') continue;
    const addLine = (fPath, ln) => {
      const norm = String(fPath || '').replace(/\\/g, '/');
      if (!norm || isPreSendDeniedPath(norm) || isPathExcluded(compiledExcludes, norm)) return;
      if (!linesByFile.has(norm)) linesByFile.set(norm, new Set());
      linesByFile.get(norm).add(Math.max(1, Number(ln) || 1));
    };
    addLine(c.file, c.line);
    for (const step of Array.isArray(c.trace) ? c.trace : []) {
      addLine(step.file, step.line);
    }
  }

  const slicedFiles = new Map();
  const sortedPaths = Array.from(linesByFile.keys()).sort((a, b) => a.localeCompare(b));

  for (const relPath of sortedPaths) {
    const content = readSafeRepoTextFile(repoRoot, realRepoRoot, relPath);
    if (content === null) continue;
    const allLines = content.split(/\r?\n/);
    const totalLines = Math.max(1, allLines.length);
    const targetLines = Array.from(linesByFile.get(relPath));
    const windows = mergeLineRanges(
      targetLines.map((ln) => [Math.max(1, ln - radius), Math.min(totalLines, ln + radius)])
    );
    const sliceLines = [];
    for (const [start, end] of windows) {
      sliceLines.push(`@@ lines ${start}-${end} @@`);
      for (let ln = start; ln <= end; ln++) {
        sliceLines.push(`L${ln}: ${allLines[ln - 1] ?? ''}`);
      }
    }
    const bodyRaw = sliceLines.join('\n');
    const fileHeader = `## SLICE: ${relPath}\n`;
    const fileFooter = '\n';
    const overhead = Buffer.byteLength(fileHeader + fileFooter, 'utf8');
    if (usedBytes + overhead >= maxBytes) break;

    const remaining = maxBytes - usedBytes - overhead;
    const fittedLines = [];
    let bodyBytes = 0;
    for (const sl of sliceLines) {
      const addBytes = Buffer.byteLength((fittedLines.length > 0 ? '\n' : '') + sl, 'utf8');
      if (bodyBytes + addBytes > remaining) break;
      fittedLines.push(sl);
      bodyBytes += addBytes;
    }
    const body = fittedLines.join('\n');
    const transmittedRanges = extractTransmittedLineRanges(body);
    if (transmittedRanges.length === 0) continue;
    const block = `${fileHeader}${body}${fileFooter}`;
    chunks.push(block);
    usedBytes += Buffer.byteLength(block, 'utf8');
    slicedFiles.set(relPath, { lineCount: totalLines, ranges: transmittedRanges });
    if (usedBytes >= maxBytes) break;
  }

  const text = chunks.join('');
  assertSecretSafePayload(text, 'second-opinion-verifier-pre-send');
  const hash = crypto.createHash('sha256').update(text).digest('hex');

  return {
    text,
    bytes: Buffer.byteLength(text, 'utf8'),
    hash,
    slicedFiles,
  };
}

export function parseVerifierResponse(rawStdout, slicedFiles) {
  const parsed = extractJsonObject(rawStdout);
  if (!parsed || !Array.isArray(parsed.verdicts)) {
    return { ok: false, verdictsById: new Map(), reason: 'Invalid verifier JSON or missing verdicts array' };
  }

  const verdictsById = new Map();
  for (const raw of parsed.verdicts) {
    if (!raw || typeof raw !== 'object') continue;
    const candidateId = typeof raw.candidateId === 'string' ? scrubPacketText(raw.candidateId.trim()) : '';
    if (!candidateId) continue;

    const rawVerdict = typeof raw.verdict === 'string' ? raw.verdict.trim().toLowerCase() : '';
    const verdict = VERDICT_SET.has(rawVerdict) ? rawVerdict : 'needs_validation';
    const rawConf = typeof raw.confidence === 'string' ? raw.confidence.trim().toLowerCase() : '';
    const confidence = CONFIDENCE_RANK[rawConf] ? rawConf : undefined;
    const trace = normalizeGroundedTrace(raw.trace, slicedFiles);
    const conditions = normalizeConditions(raw.conditions);
    const remediation =
      typeof raw.remediation === 'string' && raw.remediation.trim()
        ? scrubPacketText(raw.remediation.trim())
        : undefined;
    const reason =
      typeof raw.reason === 'string' && raw.reason.trim()
        ? scrubPacketText(raw.reason.trim())
        : undefined;

    let validationBlocker;
    if (raw.validationBlocker && typeof raw.validationBlocker === 'object') {
      const missingFact =
        typeof raw.validationBlocker.missingFact === 'string' && raw.validationBlocker.missingFact.trim()
          ? scrubPacketText(raw.validationBlocker.missingFact.trim())
          : 'unverified_preconditions';
      const verificationPlan =
        typeof raw.validationBlocker.verificationPlan === 'string' && raw.validationBlocker.verificationPlan.trim()
          ? scrubPacketText(raw.validationBlocker.verificationPlan.trim())
          : 'Verify the candidate preconditions and entrypoint-to-sink path locally.';
      validationBlocker = { missingFact, verificationPlan };
    }

    verdictsById.set(candidateId, {
      candidateId,
      verdict,
      ...(confidence ? { confidence } : {}),
      ...(trace.length > 0 ? { trace } : {}),
      ...(conditions.length > 0 ? { conditions } : {}),
      ...(validationBlocker ? { validationBlocker } : {}),
      ...(remediation ? { remediation } : {}),
      ...(reason ? { reason } : {}),
    });
  }

  return { ok: true, verdictsById };
}

export function discoverSecondOpinionBin({ llmBin = null, env = process.env } = {}) {
  const candidates = [];
  if (llmBin && typeof llmBin === 'string') candidates.push(llmBin);
  if (env && env.KAIRA_SECOND_OPINION_BIN) candidates.push(env.KAIRA_SECOND_OPINION_BIN);
  candidates.push(
    path.join(os.homedir(), '.gemini', 'config', 'plugins', 'kaira-kit', 'scripts', 'second-opinion.mjs')
  );
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  return findBinaryOnPath('second-opinion.mjs', {
    pathEnv: env ? env.PATH : undefined,
    pathExt: env ? env.PATHEXT : undefined,
  }) || null;
}

function defaultCommandRunner(cmd, args, { timeoutMs = DEFAULT_TIMEOUT_MS, cwd = null } = {}) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, {
      ...(cwd ? { cwd } : {}),
      shell: false,
      windowsHide: true,
      env: buildScrubbedEnv({}, LLM_PROVIDER_ENV_KEYS),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const MAX_STREAM_BYTES = 10 * 1024 * 1024;
    const outChunks = [];
    const errChunks = [];
    let outBytes = 0;
    let errBytes = 0;
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeoutMs);

    child.stdout.on('data', (d) => {
      if (outBytes + d.length <= MAX_STREAM_BYTES) {
        outChunks.push(d);
        outBytes += d.length;
      } else {
        child.kill('SIGKILL');
      }
    });
    child.stderr.on('data', (d) => {
      if (errBytes + d.length <= MAX_STREAM_BYTES) {
        errChunks.push(d);
        errBytes += d.length;
      }
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({ status: -1, stdout: '', stderr: err.message, timedOut });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({
        status: timedOut ? -1 : code ?? -1,
        stdout: Buffer.concat(outChunks).toString('utf8'),
        stderr: Buffer.concat(errChunks).toString('utf8'),
        timedOut,
      });
    });
  });
}

export async function invokeIsolatedSecondOpinion({
  binPath,
  preset,
  effort = null,
  fullPrompt,
  leakLabel,
  timeoutMs,
  commandRunner,
}) {
  assertSecretSafePayload(fullPrompt, leakLabel);

  const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kaira-llm-iso-'));
  const promptFile = path.join(isolatedDir, 'prompt.txt');

  try {
    fs.writeFileSync(promptFile, fullPrompt, { encoding: 'utf8', mode: 0o600 });
    const resolvedBin = path.isAbsolute(binPath) || !fs.existsSync(binPath) ? binPath : path.resolve(binPath);
    const timeoutSec = Math.max(1, Math.round(timeoutMs / 1000));
    const safeEffort = typeof effort === 'string' && effort.trim() ? effort.trim().toLowerCase() : '';
    const args = [
      resolvedBin,
      '--preset',
      preset,
      ...(safeEffort && safeEffort !== 'ultra' ? ['--effort', safeEffort] : []),
      '--prompt-file',
      promptFile,
      '--cwd',
      isolatedDir,
      '--max-bytes',
      String(getPresetMaxBytes(preset)),
      '--timeout',
      String(timeoutSec),
    ];

    return await commandRunner(process.execPath, args, { timeoutMs, cwd: isolatedDir });
  } finally {
    fs.rmSync(isolatedDir, { recursive: true, force: true });
  }
}

function sortCandidatesForVerification(candidates) {
  return [...candidates].sort((a, b) => {
    const confDiff = (CONFIDENCE_RANK[b.confidence] || 0) - (CONFIDENCE_RANK[a.confidence] || 0);
    if (confDiff !== 0) return confDiff;
    const blastDiff = Number(b.blastScore || 0) - Number(a.blastScore || 0);
    if (blastDiff !== 0) return blastDiff;
    const traceDiff = (Array.isArray(b.trace) && b.trace.length > 0 ? 1 : 0) - (Array.isArray(a.trace) && a.trace.length > 0 ? 1 : 0);
    if (traceDiff !== 0) return traceDiff;
    return (
      String(a.file).localeCompare(String(b.file)) ||
      Number(a.line) - Number(b.line) ||
      String(a.ruleId).localeCompare(String(b.ruleId))
    );
  });
}

function buildNeedsValidationFinding(candidate, validationBlocker, llmMeta) {
  return {
    ...candidate,
    level: 'note',
    advisory: true,
    verdict: 'needs_validation',
    validationBlocker: validationBlocker || {
      missingFact: 'unverified_preconditions',
      verificationPlan: 'Verify candidate preconditions and entrypoint-to-sink path locally.',
    },
    ...(candidate.suggestedFix ? { remediation: candidate.suggestedFix } : {}),
    llmMeta,
  };
}

function applyVerdictToCandidate(candidate, verdictEntry, llmMeta) {
  if (!verdictEntry) {
    return {
      finding: buildNeedsValidationFinding(
        candidate,
        {
          missingFact: 'verifier_omitted_candidate',
          verificationPlan: 'Re-run verification or inspect the candidate trace locally.',
        },
        llmMeta
      ),
      rejected: null,
    };
  }

  const trace = verdictEntry.trace && verdictEntry.trace.length > 0 ? verdictEntry.trace : candidate.trace;
  const conditions =
    verdictEntry.conditions && verdictEntry.conditions.length > 0
      ? verdictEntry.conditions
      : candidate.conditions;
  const confidence = verdictEntry.confidence || candidate.confidence;

  if (verdictEntry.verdict === 'rejected') {
    return {
      finding: null,
      rejected: {
        candidateId: candidate.candidateId,
        ruleId: candidate.ruleId,
        file: candidate.file,
        line: candidate.line,
        ...(candidate.attackClass ? { attackClass: candidate.attackClass } : {}),
        reason: scrubPiiString(scrubString(verdictEntry.reason || 'Rejected by independent verifier.')),
      },
    };
  }

  if (verdictEntry.verdict === 'confirmed') {
    const remediation = verdictEntry.remediation || candidate.suggestedFix;
    return {
      finding: {
        ...candidate,
        level: 'warning',
        advisory: true,
        confidence,
        verdict: 'confirmed',
        ...(trace && trace.length > 0 ? { trace } : {}),
        ...(conditions && conditions.length > 0 ? { conditions } : {}),
        ...(remediation ? { remediation } : {}),
        llmMeta,
      },
      rejected: null,
    };
  }

  return {
    finding: buildNeedsValidationFinding(
      {
        ...candidate,
        confidence,
        ...(trace && trace.length > 0 ? { trace } : {}),
        ...(conditions && conditions.length > 0 ? { conditions } : {}),
      },
      verdictEntry.validationBlocker || {
        missingFact: 'unverified_preconditions',
        verificationPlan: 'Verify the candidate preconditions and entrypoint-to-sink path locally.',
      },
      llmMeta
    ),
    rejected: null,
  };
}

export async function runSecondOpinionAdapter({
  repoRoot,
  files = [],
  diffFiles = null,
  excludePatterns = [],
  baseRef = null,
  graphSummary = null,
  archetypes = null,
  surfaceCues = [],
  agentSurfaceFiles = [],
  preset = DEFAULT_HUNTER_PRESET,
  effort = null,
  verifierPreset = null,
  verifierEffort = null,
  maxCalls = DEFAULT_MAX_LLM_CALLS,
  verifierBatchSize = DEFAULT_VERIFIER_BATCH_SIZE,
  minConfidence = 'medium',
  topK = DEFAULT_TOP_K,
  cacheDir = null,
  cacheTtlDays = DEFAULT_CACHE_TTL_DAYS,
  noCache = false,
  dryRun = false,
  llmBin = null,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  commandRunner = defaultCommandRunner,
} = {}) {
  if (effort && String(effort).toLowerCase() === 'ultra') {
    const err = new Error('second-opinion adapter forbids effort="ultra"');
    err.exitCode = 2;
    throw err;
  }
  if (verifierEffort && String(verifierEffort).toLowerCase() === 'ultra') {
    const err = new Error('second-opinion adapter forbids verifierEffort="ultra"');
    err.exitCode = 2;
    throw err;
  }
  const effectiveMaxCalls = maxCalls === undefined || maxCalls === null ? DEFAULT_MAX_LLM_CALLS : maxCalls;
  if (!Number.isInteger(effectiveMaxCalls) || effectiveMaxCalls < 1 || effectiveMaxCalls > MAX_LLM_CALLS_CEILING) {
    const err = new Error(`second-opinion adapter requires maxCalls in 1..${MAX_LLM_CALLS_CEILING}`);
    err.exitCode = 2;
    throw err;
  }

  const effectivePreset = String(preset || DEFAULT_HUNTER_PRESET).toLowerCase();
  const effectiveModel = resolvePresetModel(effectivePreset);
  const effectiveEffort = resolvePresetEffort(effectivePreset, effort);
  const effectiveVerifierPreset = String(
    verifierPreset || resolveDefaultVerifierPreset(effectivePreset)
  ).toLowerCase();
  const effectiveVerifierModel = resolvePresetModel(effectiveVerifierPreset);
  const effectiveVerifierEffort = resolveVerifierEffort(effectiveVerifierPreset, verifierEffort);
  const effectiveBatchSize = Math.max(1, Number(verifierBatchSize) || DEFAULT_VERIFIER_BATCH_SIZE);

  const explicitDiffScope = Boolean(baseRef);
  let resolvedDiffFiles = [];
  if (Array.isArray(diffFiles)) {
    resolvedDiffFiles = diffFiles;
  } else if (baseRef) {
    const diffLookup = await collectDiffFilesIfAvailable(repoRoot, baseRef);
    if (!diffLookup.ok) {
      return {
        tool: SECOND_OPINION_TOOL_ID,
        status: 'warning',
        dryRun: Boolean(dryRun),
        cached: false,
        findings: [],
        rejectedCandidates: [],
        warnings: [`second-opinion diff lookup failed for --base ${baseRef}`],
        llmMeta: {
          preset: effectivePreset,
          model: effectiveModel,
          effort: effectiveEffort,
          verifierPreset: effectiveVerifierPreset,
          verifierModel: effectiveVerifierModel,
          verifierEffort: effectiveVerifierEffort,
          scopeMode: 'diff',
          cacheHit: false,
          callsUsed: 0,
          maxCalls: effectiveMaxCalls,
        },
      };
    }
    resolvedDiffFiles = diffLookup.files;
  } else {
    const dirtyLookup = await collectDiffFilesIfAvailable(repoRoot, null);
    if (dirtyLookup.ok && dirtyLookup.files.length > 0) {
      resolvedDiffFiles = dirtyLookup.files;
    }
  }

  const diffHunksByFile =
    resolvedDiffFiles.length > 0
      ? await collectDiffHunksByFile(repoRoot, baseRef, resolvedDiffFiles)
      : null;

  const packet = assembleScrubbedContextPacket({
    repoRoot,
    preset: effectivePreset,
    topK,
    files,
    diffFiles: resolvedDiffFiles,
    diffHunksByFile,
    excludePatterns,
    explicitDiffScope,
    graphSummary,
    archetypes,
    surfaceCues,
    agentSurfaceFiles,
  });

  if (packet.sentFiles.size === 0 && !dryRun) {
    return {
      tool: SECOND_OPINION_TOOL_ID,
      status: 'skipped',
      dryRun: false,
      cached: false,
      findings: [],
      rejectedCandidates: [],
      warnings: [
        explicitDiffScope
          ? `second-opinion skipped: no eligible changed files in diff against ${baseRef}`
          : 'second-opinion skipped: no eligible files to review',
      ],
      llmMeta: {
        preset: effectivePreset,
        model: effectiveModel,
        effort: effectiveEffort,
        verifierPreset: effectiveVerifierPreset,
        verifierModel: effectiveVerifierModel,
        verifierEffort: effectiveVerifierEffort,
        scopeMode: packet.scopeMode,
        sentFileCount: 0,
        cacheHit: false,
        callsUsed: 0,
        maxCalls: effectiveMaxCalls,
        attackPacks: packet.attackPacks,
      },
    };
  }

  const hunterCacheKey = computeLlmCacheKey({
    stage: 'hunter',
    preset: effectivePreset,
    model: effectiveModel,
    effort: effectiveEffort,
    minConfidence,
    promptTemplateHash: HUNTER_PROMPT_TEMPLATE_HASH,
    contextPacketHash: packet.hash,
  });

  const effectiveCacheDir =
    cacheDir ||
    path.join(
      process.env.XDG_CACHE_HOME ||
        process.env.LOCALAPPDATA ||
        (os.homedir() ? path.join(os.homedir(), '.cache') : os.tmpdir()),
      'kaira-audit-cache',
      'llm',
      crypto.createHash('sha256').update(path.resolve(repoRoot || '.')).digest('hex').slice(0, 16)
    );

  if (dryRun) {
    const dryCached = !noCache ? readLlmCache(effectiveCacheDir, hunterCacheKey, { ttlDays: cacheTtlDays }) : null;
    return {
      tool: SECOND_OPINION_TOOL_ID,
      status: 'ok',
      dryRun: true,
      cached: Boolean(dryCached),
      findings: [],
      rejectedCandidates: [],
      warnings: [],
      llmMeta: {
        preset: effectivePreset,
        model: effectiveModel,
        effort: effectiveEffort,
        verifierPreset: effectiveVerifierPreset,
        verifierModel: effectiveVerifierModel,
        verifierEffort: effectiveVerifierEffort,
        scopeMode: packet.scopeMode,
        packetBytes: packet.bytes,
        sentFileCount: packet.sentFiles.size,
        cacheKey: hunterCacheKey,
        cacheHit: Boolean(dryCached),
        callsUsed: 0,
        maxCalls: effectiveMaxCalls,
        attackPacks: packet.attackPacks,
        independentContext: true,
      },
    };
  }

  const binPath =
    commandRunner === defaultCommandRunner
      ? discoverSecondOpinionBin({ llmBin })
      : llmBin || 'second-opinion.mjs';
  if (!binPath) {
    return {
      tool: SECOND_OPINION_TOOL_ID,
      status: 'skipped',
      dryRun: false,
      cached: false,
      findings: [],
      rejectedCandidates: [],
      warnings: ['second-opinion binary not found; skipping LLM advisory review'],
      llmMeta: {
        preset: effectivePreset,
        model: effectiveModel,
        effort: effectiveEffort,
        verifierPreset: effectiveVerifierPreset,
        verifierModel: effectiveVerifierModel,
        verifierEffort: effectiveVerifierEffort,
        scopeMode: packet.scopeMode,
        cacheKey: hunterCacheKey,
        cacheHit: false,
        callsUsed: 0,
        maxCalls: effectiveMaxCalls,
        attackPacks: packet.attackPacks,
      },
    };
  }

  let callsUsed = 0;
  let hunterCacheHit = false;
  let hunterFindings = null;
  const warnings = [];

  if (!noCache) {
    const cachedHunter = readLlmCache(effectiveCacheDir, hunterCacheKey, { ttlDays: cacheTtlDays });
    if (cachedHunter && Array.isArray(cachedHunter.findings)) {
      hunterCacheHit = true;
      hunterFindings = cachedHunter.findings;
    }
  }

  if (!hunterFindings) {
    const fullHunterPrompt = `${HUNTER_PROMPT_TEMPLATE_V2}\n\n${packet.text}`;
    const runResult = await invokeIsolatedSecondOpinion({
      binPath,
      preset: effectivePreset,
      effort: effectiveEffort,
      fullPrompt: fullHunterPrompt,
      leakLabel: 'second-opinion-prompt-file',
      timeoutMs,
      commandRunner,
    });
    callsUsed += 1;

    if (!runResult || runResult.status !== 0 || runResult.timedOut) {
      return {
        tool: SECOND_OPINION_TOOL_ID,
        status: 'warning',
        dryRun: false,
        cached: false,
        findings: [],
        rejectedCandidates: [],
        warnings: [
          `second-opinion degraded (status=${runResult ? runResult.status : 'unknown'}): ${scrubString(String((runResult && runResult.stderr) || 'execution failed'))}`,
        ],
        llmMeta: {
          preset: effectivePreset,
          model: effectiveModel,
          effort: effectiveEffort,
          verifierPreset: effectiveVerifierPreset,
          verifierModel: effectiveVerifierModel,
          verifierEffort: effectiveVerifierEffort,
          scopeMode: packet.scopeMode,
          cacheKey: hunterCacheKey,
          cacheHit: false,
          callsUsed,
          maxCalls: effectiveMaxCalls,
          attackPacks: packet.attackPacks,
        },
      };
    }

    const parsedHunter = parseAndGroundLlmResponse(runResult.stdout, packet.sentFiles, {
      minConfidence,
      preset: effectivePreset,
      effort: effectiveEffort,
      scopeMode: packet.scopeMode,
      cacheHit: false,
    });
    if (!parsedHunter.ok) {
      return {
        tool: SECOND_OPINION_TOOL_ID,
        status: 'warning',
        dryRun: false,
        cached: false,
        findings: [],
        rejectedCandidates: [],
        warnings: [`second-opinion parse degraded: ${parsedHunter.reason}`],
        llmMeta: {
          preset: effectivePreset,
          model: effectiveModel,
          effort: effectiveEffort,
          verifierPreset: effectiveVerifierPreset,
          verifierModel: effectiveVerifierModel,
          verifierEffort: effectiveVerifierEffort,
          scopeMode: packet.scopeMode,
          cacheKey: hunterCacheKey,
          cacheHit: false,
          callsUsed,
          maxCalls: effectiveMaxCalls,
          attackPacks: packet.attackPacks,
        },
      };
    }
    hunterFindings = parsedHunter.findings;

    if (!noCache) {
      writeLlmCache(effectiveCacheDir, hunterCacheKey, {
        stage: 'hunter',
        findings: hunterFindings,
      });
    }
  }

  if (hunterFindings.length === 0) {
    const zeroVerdicts = { confirmed: 0, needs_validation: 0, rejected: 0 };
    const llmMeta = {
      preset: effectivePreset,
      model: effectiveModel,
      effort: effectiveEffort,
      verifierPreset: effectiveVerifierPreset,
      verifierModel: effectiveVerifierModel,
      verifierEffort: effectiveVerifierEffort,
      scopeMode: packet.scopeMode,
      packetBytes: packet.bytes,
      sentFileCount: packet.sentFiles.size,
      cacheKey: hunterCacheKey,
      cached: hunterCacheHit,
      cacheHit: hunterCacheHit,
      hunterCacheHit,
      verifierCacheHits: 0,
      callsUsed,
      maxCalls: effectiveMaxCalls,
      attackPacks: packet.attackPacks,
      independentContext: true,
      verdicts: zeroVerdicts,
    };
    return {
      tool: SECOND_OPINION_TOOL_ID,
      status: 'ok',
      dryRun: false,
      cached: hunterCacheHit,
      findings: [],
      rejectedCandidates: [],
      warnings,
      llmMeta,
    };
  }

  const sortedCandidates = sortCandidatesForVerification(hunterFindings);
  const maxVerifierBatches = Math.max(0, effectiveMaxCalls - callsUsed);
  const maxVerifiableCount = maxVerifierBatches * effectiveBatchSize;
  const toVerify = sortedCandidates.slice(0, maxVerifiableCount);
  const overflow = sortedCandidates.slice(maxVerifiableCount);

  let verifierCacheHits = 0;
  const verdictResultsByCandidateId = new Map();

  for (let i = 0; i < toVerify.length; i += effectiveBatchSize) {
    const batch = toVerify.slice(i, i + effectiveBatchSize);
    const verifierPacket = buildVerifierPacket({
      repoRoot,
      candidates: batch,
      verifierPreset: effectiveVerifierPreset,
      excludePatterns,
    });
    const verifierCacheKey = computeLlmCacheKey({
      stage: 'verifier',
      preset: effectiveVerifierPreset,
      model: effectiveVerifierModel,
      effort: effectiveVerifierEffort,
      minConfidence,
      promptTemplateHash: VERIFIER_PROMPT_TEMPLATE_HASH,
      contextPacketHash: verifierPacket.hash,
    });

    let batchVerdictsMap = null;
    if (!noCache) {
      const cachedBatch = readLlmCache(effectiveCacheDir, verifierCacheKey, { ttlDays: cacheTtlDays });
      if (cachedBatch && Array.isArray(cachedBatch.verdicts)) {
        verifierCacheHits += 1;
        batchVerdictsMap = new Map();
        for (const item of cachedBatch.verdicts) {
          if (item && item.candidateId) batchVerdictsMap.set(item.candidateId, item);
        }
      }
    }

    if (!batchVerdictsMap) {
      if (callsUsed >= effectiveMaxCalls) {
        for (const cand of batch) {
          verdictResultsByCandidateId.set(cand.candidateId, {
            candidateId: cand.candidateId,
            verdict: 'needs_validation',
            validationBlocker: {
              missingFact: 'verifier_budget_cap',
              verificationPlan: 'Increase llm.maxCalls (up to 5) or narrow diff scope to verify this candidate.',
            },
          });
        }
        continue;
      }

      const fullVerifierPrompt = `${VERIFIER_PROMPT_TEMPLATE_V2}\n\n${verifierPacket.text}`;
      const verRun = await invokeIsolatedSecondOpinion({
        binPath,
        preset: effectiveVerifierPreset,
        effort: effectiveVerifierEffort,
        fullPrompt: fullVerifierPrompt,
        leakLabel: 'second-opinion-verifier-prompt-file',
        timeoutMs,
        commandRunner,
      });
      callsUsed += 1;

      if (!verRun || verRun.status !== 0 || verRun.timedOut) {
        warnings.push(
          `second-opinion verifier degraded (status=${verRun ? verRun.status : 'unknown'}): ${scrubString(String((verRun && verRun.stderr) || 'execution failed'))}`
        );
        for (const cand of batch) {
          verdictResultsByCandidateId.set(cand.candidateId, {
            candidateId: cand.candidateId,
            verdict: 'needs_validation',
            validationBlocker: {
              missingFact: 'verifier_unavailable',
              verificationPlan: 'Inspect the candidate trace locally or re-run with a reachable independent verifier.',
            },
          });
        }
        continue;
      }

      const parsedVer = parseVerifierResponse(verRun.stdout, verifierPacket.slicedFiles);
      if (!parsedVer.ok) {
        warnings.push(`second-opinion verifier parse degraded: ${parsedVer.reason}`);
        for (const cand of batch) {
          verdictResultsByCandidateId.set(cand.candidateId, {
            candidateId: cand.candidateId,
            verdict: 'needs_validation',
            validationBlocker: {
              missingFact: 'verifier_unavailable',
              verificationPlan: 'Inspect the candidate trace locally or re-run with valid JSON verifier output.',
            },
          });
        }
        continue;
      }

      batchVerdictsMap = parsedVer.verdictsById;
      if (!noCache) {
        writeLlmCache(effectiveCacheDir, verifierCacheKey, {
          stage: 'verifier',
          verdicts: Array.from(batchVerdictsMap.values()),
        });
      }
    }

    for (const cand of batch) {
      verdictResultsByCandidateId.set(cand.candidateId, batchVerdictsMap.get(cand.candidateId) || null);
    }
  }

  for (const cand of overflow) {
    verdictResultsByCandidateId.set(cand.candidateId, {
      candidateId: cand.candidateId,
      verdict: 'needs_validation',
      validationBlocker: {
        missingFact: 'verifier_budget_cap',
        verificationPlan: 'Increase llm.maxCalls (up to 5) or narrow diff scope to verify this candidate.',
      },
    });
  }

  const allCached = callsUsed === 0;
  const baseLlmMeta = {
    preset: effectivePreset,
    model: effectiveModel,
    effort: effectiveEffort,
    verifierPreset: effectiveVerifierPreset,
    verifierModel: effectiveVerifierModel,
    verifierEffort: effectiveVerifierEffort,
    scopeMode: packet.scopeMode,
    packetBytes: packet.bytes,
    sentFileCount: packet.sentFiles.size,
    cacheKey: hunterCacheKey,
    cached: allCached,
    cacheHit: allCached,
    hunterCacheHit,
    verifierCacheHits,
    callsUsed,
    maxCalls: effectiveMaxCalls,
    attackPacks: packet.attackPacks,
    independentContext: true,
  };

  const finalFindings = [];
  const rejectedCandidates = [];
  const verdictCounts = { confirmed: 0, needs_validation: 0, rejected: 0 };

  for (const cand of sortedCandidates) {
    const verdictEntry = verdictResultsByCandidateId.get(cand.candidateId) || null;
    const mapped = applyVerdictToCandidate(cand, verdictEntry, baseLlmMeta);
    if (mapped.rejected) {
      verdictCounts.rejected += 1;
      rejectedCandidates.push(mapped.rejected);
    } else if (mapped.finding) {
      if (mapped.finding.verdict === 'confirmed') verdictCounts.confirmed += 1;
      else verdictCounts.needs_validation += 1;
      finalFindings.push(mapped.finding);
    }
  }

  const llmMeta = {
    ...baseLlmMeta,
    verdicts: verdictCounts,
  };
  for (const f of finalFindings) {
    f.llmMeta = llmMeta;
  }

  return {
    tool: SECOND_OPINION_TOOL_ID,
    status: 'ok',
    dryRun: false,
    cached: allCached,
    findings: finalFindings,
    rejectedCandidates,
    warnings,
    llmMeta,
  };
}
