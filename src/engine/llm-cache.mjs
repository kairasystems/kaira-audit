import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { writeFileAtomicSync } from './fs/atomic.mjs';
import { CONFIG_JSON_LIMITS, readJsonFileSafeSync } from './json-safety.mjs';
import { assertSecretSafePayload } from './redaction.mjs';

export const LLM_CACHE_SCHEMA_VERSION = 1;
export const DEFAULT_CACHE_TTL_DAYS = 7;

const SAFE_KEY_RE = /^[a-f0-9]{64}$/;
const MS_PER_DAY = 24 * 60 * 60 * 1000;

export function computeLlmCacheKey({
  preset = 'codex',
  model = null,
  effort = null,
  minConfidence = null,
  promptTemplateHash = '',
  contextPacketHash = '',
  schemaVersion = LLM_CACHE_SCHEMA_VERSION,
} = {}) {
  const input = JSON.stringify({
    schemaVersion,
    preset: String(preset || 'codex'),
    ...(model ? { model: String(model) } : {}),
    ...(effort ? { effort: String(effort) } : {}),
    ...(minConfidence ? { minConfidence: String(minConfidence) } : {}),
    promptTemplateHash: String(promptTemplateHash || ''),
    contextPacketHash: String(contextPacketHash || ''),
  });
  return crypto.createHash('sha256').update(input).digest('hex');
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

export function readLlmCache(
  cacheDir,
  cacheKey,
  { ttlDays = DEFAULT_CACHE_TTL_DAYS, nowMs = Date.now() } = {}
) {
  if (!cacheDir || !SAFE_KEY_RE.test(String(cacheKey || ''))) return null;
  const targetPath = path.join(cacheDir, `${cacheKey}.json`);
  if (!fs.existsSync(targetPath)) return null;

  let parsed;
  try {
    parsed = readJsonFileSafeSync(targetPath, { ...CONFIG_JSON_LIMITS, label: 'llm-cache' });
  } catch (err) {
    void err;
    return null;
  }

  if (!parsed || parsed.schemaVersion !== LLM_CACHE_SCHEMA_VERSION) return null;
  if (typeof parsed.createdAtMs !== 'number' || !Number.isFinite(parsed.createdAtMs)) return null;

  const effectiveTtlDays = Number.isFinite(ttlDays) && ttlDays > 0 ? ttlDays : DEFAULT_CACHE_TTL_DAYS;
  const ageMs = nowMs - parsed.createdAtMs;
  if (ageMs < 0 || ageMs > effectiveTtlDays * MS_PER_DAY) return null;

  return parsed.payload ?? null;
}

export function writeLlmCache(cacheDir, cacheKey, payload, { nowMs = Date.now() } = {}) {
  const targetPath = resolveCachePath(cacheDir, cacheKey);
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
