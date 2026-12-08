import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

import { compileExcludePatterns, matchesExcludePattern } from '../fs/exclude.mjs';
import { DEFAULT_IGNORES } from '../fs/collect.mjs';
import { isTestFile } from '../graph/parsers.mjs';
import { CONFIG_JSON_LIMITS, parseJsonSafe } from '../json-safety.mjs';
import { buildScrubbedEnv, findBinaryOnPath, runHardenedGit } from '../process-utils.mjs';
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
const MAX_HEADER_BYTES = 4 * 1024;
const CODEX_MAX_BYTES = 64 * 1024;
const CLAUDE_MAX_BYTES = 12 * 1024;
const DEFAULT_TIMEOUT_MS = 120_000;
const DEFAULT_TOP_K = 8;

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

const TAXONOMY_SET = new Set(LLM_RULE_TAXONOMY);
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
  return PRESET_MODEL_MAP[String(preset || 'diff').toLowerCase()] || 'gpt-6.2-sol';
}

function resolvePresetEffort(preset, explicitEffort) {
  if (explicitEffort) return String(explicitEffort).toLowerCase();
  return PRESET_EFFORT_MAP[String(preset || 'diff').toLowerCase()] || 'medium';
}

const DENIED_BASENAMES = new Set([
  '.env',
  '.npmrc',
  '.netrc',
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

const PROMPT_TEMPLATE_V1 = [
  'You are a read-only security and architecture reviewer.',
  'Return ONLY valid JSON: {"schemaVersion":1,"findings":[{"ruleId","file","line","level","confidence","message","rationale","suggestedFix"}]} or NO_MATERIAL_ISSUES.',
  `Allowed ruleId values: ${LLM_RULE_TAXONOMY.join(', ')}.`,
  'Only reference files present in the packet below. Never suggest more than 20 findings.',
].join('\n');

const PROMPT_TEMPLATE_HASH = crypto
  .createHash('sha256')
  .update(PROMPT_TEMPLATE_V1)
  .digest('hex')
  .slice(0, 16);

export function isPreSendDeniedPath(relPath) {
  if (typeof relPath !== 'string' || relPath.length === 0) return true;
  const normalized = relPath.replace(/\\/g, '/');
  const base = path.posix.basename(normalized).toLowerCase();
  if (DENIED_BASENAMES.has(base)) return true;
  if (base.startsWith('.env.')) return true;
  if (base.startsWith('id_rsa') || base.startsWith('id_ed25519')) return true;
  const ext = path.posix.extname(base);
  if (DENIED_EXTS.has(ext)) return true;
  return false;
}

function getPresetMaxBytes(preset) {
  return CLAUDE_PRESETS.has(String(preset || 'diff').toLowerCase()) ? CLAUDE_MAX_BYTES : CODEX_MAX_BYTES;
}

function truncateUtf8(str, maxBytes) {
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return str;
  const buf = Buffer.from(str, 'utf8').subarray(0, maxBytes);
  return buf.toString('utf8');
}

async function collectDiffFilesIfAvailable(repoRoot, baseRef) {
  const args = baseRef
    ? ['diff', '--no-textconv', '--no-ext-diff', '--name-only', '-z', baseRef]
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
        i += 1; // skip original path entry in porcelain -z rename/copy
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
    const scrubbed = scrubString(hunkLines.join('\n'));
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
  preset = 'diff',
  topK = DEFAULT_TOP_K,
  files = [],
  diffFiles = [],
  diffHunksByFile = null,
  excludePatterns = [],
  explicitDiffScope = false,
  graphSummary = null,
} = {}) {
  const maxBytes = Math.max(
    MAX_HEADER_BYTES + 256,
    getPresetMaxBytes(preset) - Buffer.byteLength(`${PROMPT_TEMPLATE_V1}\n\n`, 'utf8')
  );
  const diffSet = new Set((diffFiles || []).map((f) => String(f).replace(/\\/g, '/')));
  const scopeMode = explicitDiffScope || diffSet.size > 0 ? 'diff' : 'top-k';
  const effectiveTopK = Math.max(1, Number(topK) || DEFAULT_TOP_K);
  const compiledExcludes = [];
  for (const item of Array.isArray(excludePatterns) ? excludePatterns : []) {
    if (typeof item === 'string') compiledExcludes.push(...compileExcludePatterns([item]));
    else if (item && typeof item === 'object') compiledExcludes.push(item);
  }
  const isExcludedPath = (normPath) => {
    const segs = normPath.split('/');
    if (segs.some((s) => DEFAULT_IGNORES.has(s.toLowerCase()) || s.startsWith('.git'))) return true;
    const base = segs[segs.length - 1] || '';
    return matchesExcludePattern(compiledExcludes, normPath, base);
  };

  const headerObj = {
    preset: String(preset || 'diff'),
    scopeMode,
    summary: graphSummary ? scrubDeep(graphSummary) : null,
  };
  let headerText = `# Structural Summary\n${JSON.stringify(headerObj)}\n\n`;
  if (Buffer.byteLength(headerText, 'utf8') > MAX_HEADER_BYTES) {
    headerText = `${truncateUtf8(headerText, MAX_HEADER_BYTES - 16)}\n...[truncated]\n`;
  }

  const fileList = Array.isArray(files) ? [...files] : [];
  if (scopeMode === 'diff') {
    const known = new Set(fileList.map((f) => (f && typeof f.path === 'string' ? f.path.replace(/\\/g, '/') : '')));
    for (const dp of diffSet) {
      if (!known.has(dp) && !isPreSendDeniedPath(dp) && !isExcludedPath(dp)) {
        fileList.push({ path: dp, blastScore: 0 });
      }
    }
  }

  const candidates = fileList
    .filter((f) => {
      if (!f || typeof f.path !== 'string' || isPreSendDeniedPath(f.path)) return false;
      const norm = f.path.replace(/\\/g, '/');
      if (isExcludedPath(norm)) return false;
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

  let realRepoRoot = path.resolve(repoRoot || '.');
  try {
    realRepoRoot = fs.realpathSync(realRepoRoot);
  } catch (err) {
    void err;
  }

  for (const item of candidates) {
    if (scopeMode !== 'diff' && sentFiles.size >= effectiveTopK) break;
    const absPath = path.join(repoRoot, item.path);
    let lst;
    try {
      lst = fs.lstatSync(absPath);
    } catch (err) {
      void err;
      continue;
    }
    if (!lst.isFile() || lst.isSymbolicLink()) continue;
    let realFile;
    try {
      realFile = fs.realpathSync(absPath);
    } catch (err) {
      void err;
      continue;
    }
    if (realFile !== realRepoRoot && !realFile.startsWith(realRepoRoot + path.sep)) continue;
    const hunkEntry =
      scopeMode === 'diff' && diffHunksByFile instanceof Map ? diffHunksByFile.get(item.path) : null;

    let contentToPack;
    let isDiffHunk = false;
    if (hunkEntry && typeof hunkEntry.text === 'string' && hunkEntry.text.length > 0) {
      contentToPack = hunkEntry.text;
      isDiffHunk = true;
    } else {
      let rawBuf;
      try {
        rawBuf = fs.readFileSync(realFile);
      } catch (err) {
        void err;
        continue;
      }
      if (isBinaryBuffer(rawBuf)) continue;
      contentToPack = scrubString(rawBuf.toString('utf8'));
    }

    const fileHeader = `## FILE: ${item.path} (blastScore=${item.blastScore})${isDiffHunk ? ' [diff]' : ''}\n`;
    const fileFooter = '\n';
    const overhead = Buffer.byteLength(fileHeader + fileFooter, 'utf8');
    if (usedBytes + overhead >= maxBytes) break;

    const remaining = maxBytes - usedBytes - overhead;
    const body = truncateUtf8(contentToPack, remaining);
    const block = `${fileHeader}${body}${fileFooter}`;
    chunks.push(block);
    usedBytes += Buffer.byteLength(block, 'utf8');
    if (isDiffHunk) {
      const ranges = extractHunkLineRanges(body);
      const maxEnd = ranges.reduce((acc, [, e]) => Math.max(acc, e), 1);
      sentFiles.set(item.path, { lineCount: maxEnd, ranges });
    } else {
      const includedLineCount = body.split(/\r?\n/).length;
      sentFiles.set(item.path, { lineCount: includedLineCount });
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

export function parseAndGroundLlmResponse(
  rawStdout,
  sentFiles,
  { minConfidence = 'medium', preset = 'diff', effort = null, scopeMode = 'top-k', cacheHit = false } = {}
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
    const hasRanges = Array.isArray(fileMeta.ranges) && fileMeta.ranges.length > 0;
    const inRange =
      Number.isInteger(rawLine) &&
      (hasRanges
        ? fileMeta.ranges.some(([s, e]) => rawLine >= s && rawLine <= e)
        : rawLine >= 1 && rawLine <= Math.max(1, fileMeta.lineCount));
    const line = inRange ? rawLine : 1;
    const grounding = inRange ? 'line' : 'file-only';

    const rawLevel = String(raw.level || 'warning').toLowerCase();
    let level = rawLevel === 'note' ? 'note' : 'warning';
    if (!inRange) level = 'note';

    grounded.push({
      tool: SECOND_OPINION_TOOL_ID,
      ruleId,
      category: 'advisory',
      advisory: true,
      file: relFile,
      line,
      level,
      confidence: conf,
      grounding,
      message: scrubString(String(raw.message || 'Advisory finding from second-opinion review.')),
      rationale: raw.rationale ? scrubString(String(raw.rationale)) : undefined,
      suggestedFix: raw.suggestedFix ? scrubString(String(raw.suggestedFix)) : undefined,
      llmMeta: {
        preset: String(preset || 'diff'),
        model: resolvePresetModel(preset),
        effort: resolvePresetEffort(preset, effort),
        cacheHit: Boolean(cacheHit),
        scopeMode,
      },
    });
  }

  return { ok: true, findings: grounded };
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
    const outChunks = [];
    const errChunks = [];
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeoutMs);

    child.stdout.on('data', (d) => outChunks.push(d));
    child.stderr.on('data', (d) => errChunks.push(d));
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

export async function runSecondOpinionAdapter({
  repoRoot,
  files = [],
  diffFiles = null,
  excludePatterns = [],
  baseRef = null,
  graphSummary = null,
  preset = 'diff',
  effort = null,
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

  const effectivePreset = String(preset || 'diff').toLowerCase();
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
        warnings: [`second-opinion diff lookup failed for --base ${baseRef}`],
        llmMeta: { preset: effectivePreset, scopeMode: 'diff', cacheHit: false },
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
  });

  if (packet.sentFiles.size === 0 && !dryRun) {
    return {
      tool: SECOND_OPINION_TOOL_ID,
      status: 'skipped',
      dryRun: false,
      cached: false,
      findings: [],
      warnings: [
        explicitDiffScope
          ? `second-opinion skipped: no eligible changed files in diff against ${baseRef}`
          : 'second-opinion skipped: no eligible files to review',
      ],
      llmMeta: { preset: effectivePreset, scopeMode: packet.scopeMode, sentFileCount: 0, cacheHit: false },
    };
  }

  const effectiveModel = resolvePresetModel(effectivePreset);
  const effectiveEffort = resolvePresetEffort(effectivePreset, effort);
  const cacheKey = computeLlmCacheKey({
    preset: effectivePreset,
    model: effectiveModel,
    effort: effectiveEffort,
    minConfidence,
    promptTemplateHash: PROMPT_TEMPLATE_HASH,
    contextPacketHash: packet.hash,
  });

  const effectiveCacheDir = cacheDir || path.join(repoRoot, '.kaira-audit', 'cache', 'llm');

  if (dryRun) {
    const dryCached = !noCache ? readLlmCache(effectiveCacheDir, cacheKey, { ttlDays: cacheTtlDays }) : null;
    return {
      tool: SECOND_OPINION_TOOL_ID,
      status: 'ok',
      dryRun: true,
      cached: Boolean(dryCached),
      findings: [],
      warnings: [],
      llmMeta: {
        preset: effectivePreset,
        model: effectiveModel,
        effort: effectiveEffort,
        scopeMode: packet.scopeMode,
        packetBytes: packet.bytes,
        sentFileCount: packet.sentFiles.size,
        cacheKey,
        cacheHit: Boolean(dryCached),
      },
    };
  }

  if (!noCache) {
    const cached = readLlmCache(effectiveCacheDir, cacheKey, { ttlDays: cacheTtlDays });
    if (cached && Array.isArray(cached.findings)) {
      const cachedMeta = {
        ...(cached.llmMeta || {}),
        preset: effectivePreset,
        model: effectiveModel,
        effort: effectiveEffort,
        scopeMode: packet.scopeMode,
        cached: true,
        cacheHit: true,
        cacheKey,
      };
      return {
        tool: SECOND_OPINION_TOOL_ID,
        status: 'ok',
        dryRun: false,
        cached: true,
        findings: cached.findings.map((f) => ({
          ...f,
          llmMeta: {
            ...(f.llmMeta || {}),
            preset: effectivePreset,
            model: effectiveModel,
            effort: effectiveEffort,
            scopeMode: packet.scopeMode,
            cacheHit: true,
          },
        })),
        warnings: [],
        llmMeta: cachedMeta,
      };
    }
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
      warnings: ['second-opinion binary not found; skipping LLM advisory review'],
      llmMeta: { preset: effectivePreset, scopeMode: packet.scopeMode, cacheKey, cacheHit: false },
    };
  }

  const fullPrompt = `${PROMPT_TEMPLATE_V1}\n\n${packet.text}`;
  assertSecretSafePayload(fullPrompt, 'second-opinion-prompt-file');

  const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kaira-llm-iso-'));
  const promptFile = path.join(isolatedDir, 'prompt.txt');

  try {
    fs.writeFileSync(promptFile, fullPrompt, { encoding: 'utf8', mode: 0o600 });
    const resolvedBin = path.isAbsolute(binPath) || !fs.existsSync(binPath) ? binPath : path.resolve(binPath);
    const timeoutSec = Math.max(1, Math.round(timeoutMs / 1000));
    const args = [
      resolvedBin,
      '--preset',
      effectivePreset,
      '--prompt-file',
      promptFile,
      '--cwd',
      isolatedDir,
      '--max-bytes',
      String(getPresetMaxBytes(effectivePreset)),
      '--timeout',
      String(timeoutSec),
    ];

    const runResult = await commandRunner(process.execPath, args, { timeoutMs, cwd: isolatedDir });
    if (!runResult || runResult.status !== 0 || runResult.timedOut) {
      return {
        tool: SECOND_OPINION_TOOL_ID,
        status: 'warning',
        dryRun: false,
        cached: false,
        findings: [],
        warnings: [
          `second-opinion degraded (status=${runResult ? runResult.status : 'unknown'}): ${scrubString(String((runResult && runResult.stderr) || 'execution failed'))}`,
        ],
        llmMeta: { preset: effectivePreset, scopeMode: packet.scopeMode, cacheKey, cacheHit: false },
      };
    }

    const parsed = parseAndGroundLlmResponse(runResult.stdout, packet.sentFiles, {
      minConfidence,
      preset: effectivePreset,
      effort: effectiveEffort,
      scopeMode: packet.scopeMode,
      cacheHit: false,
    });
    if (!parsed.ok) {
      return {
        tool: SECOND_OPINION_TOOL_ID,
        status: 'warning',
        dryRun: false,
        cached: false,
        findings: [],
        warnings: [`second-opinion parse degraded: ${parsed.reason}`],
        llmMeta: { preset: effectivePreset, model: effectiveModel, effort: effectiveEffort, scopeMode: packet.scopeMode, cacheKey, cacheHit: false },
      };
    }

    const llmMeta = {
      preset: effectivePreset,
      model: effectiveModel,
      effort: effectiveEffort,
      scopeMode: packet.scopeMode,
      packetBytes: packet.bytes,
      sentFileCount: packet.sentFiles.size,
      cacheKey,
      cached: false,
      cacheHit: false,
    };

    if (!noCache) {
      writeLlmCache(effectiveCacheDir, cacheKey, {
        findings: parsed.findings,
        llmMeta,
      });
    }

    return {
      tool: SECOND_OPINION_TOOL_ID,
      status: 'ok',
      dryRun: false,
      cached: false,
      findings: parsed.findings,
      warnings: [],
      llmMeta,
    };
  } finally {
    fs.rmSync(isolatedDir, { recursive: true, force: true });
  }
}
