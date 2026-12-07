import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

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

export const LLM_RULE_TAXONOMY = Object.freeze([
  'llm/auth-bypass-risk',
  'llm/injection-risk',
  'llm/missing-input-validation',
  'llm/race-condition-risk',
  'llm/resource-exhaustion',
  'llm/data-exposure-risk',
  'llm/error-handling-flaw',
  'llm/state-invariant-violation',
  'llm/general-advisory',
]);

const TAXONOMY_SET = new Set(LLM_RULE_TAXONOMY);
const CONFIDENCE_RANK = Object.freeze({ low: 1, medium: 2, high: 3 });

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
  'Return ONLY valid JSON: {"findings":[{"ruleId","file","line","level","confidence","message","rationale","suggestedFix"}]}.',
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
  return String(preset || 'codex').toLowerCase() === 'claude' ? CLAUDE_MAX_BYTES : CODEX_MAX_BYTES;
}

function truncateUtf8(str, maxBytes) {
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return str;
  const buf = Buffer.from(str, 'utf8').subarray(0, maxBytes);
  return buf.toString('utf8');
}

export function assembleScrubbedContextPacket({
  repoRoot,
  preset = 'codex',
  topK = 10,
  files = [],
  diffFiles = [],
  graphSummary = null,
} = {}) {
  const maxBytes = getPresetMaxBytes(preset);
  const diffSet = new Set((diffFiles || []).map((f) => String(f).replace(/\\/g, '/')));

  const headerObj = {
    preset: String(preset || 'codex'),
    summary: graphSummary ? scrubDeep(graphSummary) : null,
  };
  let headerText = `# Structural Summary\n${JSON.stringify(headerObj)}\n\n`;
  if (Buffer.byteLength(headerText, 'utf8') > MAX_HEADER_BYTES) {
    headerText = `${truncateUtf8(headerText, MAX_HEADER_BYTES - 16)}\n...[truncated]\n`;
  }

  const candidates = (files || [])
    .filter((f) => f && typeof f.path === 'string' && !isPreSendDeniedPath(f.path))
    .map((f) => ({
      path: f.path.replace(/\\/g, '/'),
      riskScore: Number(f.riskScore || 0),
      inDiff: diffSet.has(f.path.replace(/\\/g, '/')),
    }))
    .sort((a, b) => {
      if (a.inDiff !== b.inDiff) return a.inDiff ? -1 : 1;
      if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
      return a.path.localeCompare(b.path);
    })
    .slice(0, Math.max(1, Number(topK) || 10));

  const chunks = [headerText];
  let usedBytes = Buffer.byteLength(headerText, 'utf8');
  const sentFiles = new Map();

  for (const item of candidates) {
    const absPath = path.join(repoRoot, item.path);
    if (!fs.existsSync(absPath)) continue;
    let raw;
    try {
      raw = fs.readFileSync(absPath, 'utf8');
    } catch (err) {
      void err;
      continue;
    }
    const scrubbed = scrubString(raw);
    const lines = scrubbed.split(/\r?\n/);
    const fileHeader = `## FILE: ${item.path}\n`;
    const fileFooter = '\n';
    const overhead = Buffer.byteLength(fileHeader + fileFooter, 'utf8');
    if (usedBytes + overhead >= maxBytes) break;

    const remaining = maxBytes - usedBytes - overhead;
    const body = truncateUtf8(scrubbed, remaining);
    const block = `${fileHeader}${body}${fileFooter}`;
    chunks.push(block);
    usedBytes += Buffer.byteLength(block, 'utf8');
    sentFiles.set(item.path, { lineCount: lines.length });
    if (usedBytes >= maxBytes) break;
  }

  const text = chunks.join('');
  assertSecretSafePayload(text, 'second-opinion-pre-send');

  const hash = crypto.createHash('sha256').update(text).digest('hex');
  return {
    text,
    bytes: Buffer.byteLength(text, 'utf8'),
    hash,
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
    return JSON.parse(candidate);
  } catch (err) {
    void err;
    const start = candidate.indexOf('{');
    const end = candidate.lastIndexOf('}');
    if (start >= 0 && end > start) {
      try {
        return JSON.parse(candidate.slice(start, end + 1));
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
  { minConfidence = 'medium', preset = 'codex' } = {}
) {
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
    const inRange =
      Number.isInteger(rawLine) && rawLine >= 1 && rawLine <= Math.max(1, fileMeta.lineCount);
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
        preset: String(preset || 'codex'),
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
  return null;
}

function defaultCommandRunner(cmd, args, { timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, {
      shell: false,
      windowsHide: true,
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
  diffFiles = [],
  graphSummary = null,
  preset = 'codex',
  effort = null,
  minConfidence = 'medium',
  topK = 10,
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

  const effectivePreset = String(preset || 'codex').toLowerCase() === 'claude' ? 'claude' : 'codex';
  const packet = assembleScrubbedContextPacket({
    repoRoot,
    preset: effectivePreset,
    topK,
    files,
    diffFiles,
    graphSummary,
  });

  const cacheKey = computeLlmCacheKey({
    preset: effectivePreset,
    promptTemplateHash: PROMPT_TEMPLATE_HASH,
    contextPacketHash: packet.hash,
  });

  if (dryRun) {
    return {
      tool: SECOND_OPINION_TOOL_ID,
      status: 'ok',
      dryRun: true,
      cached: false,
      findings: [],
      warnings: [],
      llmMeta: {
        preset: effectivePreset,
        packetBytes: packet.bytes,
        sentFileCount: packet.sentFiles.size,
        cacheKey,
      },
    };
  }

  const effectiveCacheDir = cacheDir || path.join(repoRoot, '.kaira-audit', 'cache', 'llm');
  if (!noCache) {
    const cached = readLlmCache(effectiveCacheDir, cacheKey, { ttlDays: cacheTtlDays });
    if (cached && Array.isArray(cached.findings)) {
      return {
        tool: SECOND_OPINION_TOOL_ID,
        status: 'ok',
        dryRun: false,
        cached: true,
        findings: cached.findings,
        warnings: [],
        llmMeta: { ...(cached.llmMeta || {}), cached: true, cacheKey },
      };
    }
  }

  const binPath = commandRunner === defaultCommandRunner ? discoverSecondOpinionBin({ llmBin }) : (llmBin || 'second-opinion.mjs');
  if (!binPath) {
    return {
      tool: SECOND_OPINION_TOOL_ID,
      status: 'skipped',
      dryRun: false,
      cached: false,
      findings: [],
      warnings: ['second-opinion binary not found; skipping LLM advisory review'],
      llmMeta: { preset: effectivePreset, cacheKey },
    };
  }

  const isolatedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kaira-llm-iso-'));
  const promptFile = path.join(isolatedDir, 'prompt.txt');
  const fullPrompt = `${PROMPT_TEMPLATE_V1}\n\n${packet.text}`;
  assertSecretSafePayload(fullPrompt, 'second-opinion-prompt-file');

  try {
    fs.writeFileSync(promptFile, fullPrompt, { encoding: 'utf8', mode: 0o600 });
    const args = [
      binPath,
      '--preset',
      effectivePreset,
      '--prompt-file',
      promptFile,
      '--cwd',
      isolatedDir,
      '--max-bytes',
      String(getPresetMaxBytes(effectivePreset)),
      '--timeout',
      String(timeoutMs),
    ];

    const runResult = await commandRunner(process.execPath, args, { timeoutMs });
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
        llmMeta: { preset: effectivePreset, cacheKey },
      };
    }

    const parsed = parseAndGroundLlmResponse(runResult.stdout, packet.sentFiles, {
      minConfidence,
      preset: effectivePreset,
    });
    if (!parsed.ok) {
      return {
        tool: SECOND_OPINION_TOOL_ID,
        status: 'warning',
        dryRun: false,
        cached: false,
        findings: [],
        warnings: [`second-opinion parse degraded: ${parsed.reason}`],
        llmMeta: { preset: effectivePreset, cacheKey },
      };
    }

    const llmMeta = {
      preset: effectivePreset,
      packetBytes: packet.bytes,
      sentFileCount: packet.sentFiles.size,
      cacheKey,
      cached: false,
    };

    writeLlmCache(effectiveCacheDir, cacheKey, {
      findings: parsed.findings,
      llmMeta,
    });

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
