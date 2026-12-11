import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { writeFileAtomicSync } from './fs/atomic.mjs';
import { CONFIG_JSON_LIMITS, readJsonFileSafeSync } from './json-safety.mjs';
import { assertSecretSafePayload } from './redaction.mjs';

export const LLM_CACHE_SCHEMA_VERSION = 1;
export const DEFAULT_CACHE_TTL_DAYS = 7;

const SAFE_KEY_RE = /^[a-f0-9]{64}$/;
const MS_PER_DAY = 24 * 60 * 60 * 1000;

export function computeLlmCacheKey({
  stage = null,
  preset = 'codex',
  model = null,
  effort = null,
  minConfidence = null,
  promptTemplateHash = '',
  contextPacketHash = '',
  schemaVersion = LLM_CACHE_SCHEMA_VERSION,
} = {}) {
  const input = [
    String(stage || 'default'),
    String(schemaVersion),
    String(preset || 'codex'),
    String(model || ''),
    String(effort || ''),
    String(minConfidence || ''),
    String(promptTemplateHash || ''),
    String(contextPacketHash || ''),
  ].join('\0');
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function resolveDefaultLlmCacheDir(repoRoot) {
  const cacheBase =
    process.env.XDG_CACHE_HOME ||
    process.env.LOCALAPPDATA ||
    (os.homedir() ? path.join(os.homedir(), '.cache') : os.tmpdir());
  const repoHash = crypto
    .createHash('sha256')
    .update(path.resolve(repoRoot || '.'))
    .digest('hex')
    .slice(0, 16);
  return path.join(cacheBase, 'kaira-audit-cache', 'llm', repoHash);
}

function resolveCachePath(cacheDir, cacheKey) {
  if (!cacheDir || typeof cacheDir !== 'string') {
    throw new Error('cacheDir must be a non-empty string');
  }
  if (!SAFE_KEY_RE.test(String(cacheKey || ''))) {
    throw new Error('Invalid LLM cache key format');
  }
  return path.join(cacheDir, `${cacheKey}.json`);
}

function hasSymlinkInChain(targetPath) {
  const abs = path.resolve(targetPath);
  const parsedRoot = path.parse(abs).root;
  const segments = abs.slice(parsedRoot.length).split(path.sep).filter(Boolean);
  let cur = parsedRoot;
  for (const seg of segments) {
    cur = path.join(cur, seg);
    try {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink()) return true;
    } catch (err) {
      if (err && err.code === 'ENOENT') break;
      return true;
    }
  }
  return false;
}

export function readLlmCache(
  cacheDir,
  cacheKey,
  { ttlDays = DEFAULT_CACHE_TTL_DAYS, nowMs = Date.now() } = {}
) {
  if (!cacheDir || !SAFE_KEY_RE.test(String(cacheKey || ''))) return null;
  const targetPath = path.join(cacheDir, `${cacheKey}.json`);
  if (hasSymlinkInChain(targetPath) || !fs.existsSync(targetPath)) return null;

  let parsed;
  try {
    parsed = readJsonFileSafeSync(targetPath, { ...CONFIG_JSON_LIMITS, label: 'llm-cache' });
  } catch (err) {
    void err;
    return null;
  }

  if (!parsed || parsed.schemaVersion !== LLM_CACHE_SCHEMA_VERSION) return null;
  if (parsed.cacheKey !== cacheKey) return null;
  if (typeof parsed.createdAtMs !== 'number' || !Number.isFinite(parsed.createdAtMs)) return null;

  const effectiveTtlDays = Number.isFinite(ttlDays) && ttlDays > 0 ? ttlDays : DEFAULT_CACHE_TTL_DAYS;
  const ageMs = nowMs - parsed.createdAtMs;
  if (ageMs < 0 || ageMs > effectiveTtlDays * MS_PER_DAY) return null;

  return parsed.payload ?? null;
}

export function writeLlmCache(cacheDir, cacheKey, payload, { nowMs = Date.now() } = {}) {
  const targetPath = resolveCachePath(cacheDir, cacheKey);
  if (hasSymlinkInChain(targetPath)) {
    throw new Error('Refusing to write LLM cache through a symlink');
  }
  const envelope = {
    schemaVersion: LLM_CACHE_SCHEMA_VERSION,
    cacheKey,
    createdAtMs: Number.isFinite(nowMs) ? nowMs : Date.now(),
    payload,
  };

  assertSecretSafePayload(envelope, 'llm-cache');

  const serialized = `${JSON.stringify(envelope, null, 2)}\n`;
  return writeFileAtomicSync(targetPath, serialized, { mode: 0o600 });
}
