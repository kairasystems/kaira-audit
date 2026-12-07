import fs from 'node:fs';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';

export const DEFAULT_CONFIG_FILE = '.kaira-audit.json';

const FORBIDDEN_KEYS = new Set(['plugins', 'hooks', 'scripts', 'exec', 'command', 'shell']);
const VALID_PROFILES = new Set(['fast', 'deep', 'forensics', 'llm']);
const VALID_FAIL_ON = new Set(['error', 'warning', 'note', 'none']);

export class ConfigValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigValidationError';
    this.exitCode = 2;
  }
}

function asStringArray(val, fieldName) {
  if (val === undefined) return [];
  if (!Array.isArray(val) || !val.every((item) => typeof item === 'string')) {
    throw new ConfigValidationError(`Invalid "${fieldName}" in .kaira-audit.json: expected string[]`);
  }
  return val;
}

export async function loadRepoConfig(repoRoot, options = {}) {
  const explicit = Boolean(options.configPath);
  const filePath = explicit
    ? resolve(repoRoot, options.configPath)
    : join(repoRoot, DEFAULT_CONFIG_FILE);

  if (!fs.existsSync(filePath)) {
    if (explicit) {
      throw new ConfigValidationError(`Explicit config file not found: ${filePath}`);
    }
    return {
      exists: false,
      path: filePath,
      profile: undefined,
      archetypes: undefined,
      exclude: [],
      failOn: undefined,
      require: [],
      skip: [],
      with: [],
      adapters: {},
      forensics: {},
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(await readFile(filePath, 'utf8'));
  } catch (err) {
    throw new ConfigValidationError(`Corrupt .kaira-audit.json (${filePath}): ${err.message}`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ConfigValidationError(`Invalid .kaira-audit.json (${filePath}): expected JSON object`);
  }

  for (const key of Object.keys(parsed)) {
    if (FORBIDDEN_KEYS.has(key.toLowerCase())) {
      throw new ConfigValidationError(
        `Forbidden executable key "${key}" in ${filePath}: .kaira-audit.json is strictly declarative`
      );
    }
  }

  if (parsed.profile !== undefined && !VALID_PROFILES.has(parsed.profile)) {
    throw new ConfigValidationError(`Invalid profile "${parsed.profile}" in ${filePath}`);
  }
  if (parsed.failOn !== undefined && !VALID_FAIL_ON.has(parsed.failOn)) {
    throw new ConfigValidationError(`Invalid failOn "${parsed.failOn}" in ${filePath}`);
  }

  const adapters = {};
  if (parsed.adapters !== undefined) {
    if (!parsed.adapters || typeof parsed.adapters !== 'object' || Array.isArray(parsed.adapters)) {
      throw new ConfigValidationError(`Invalid "adapters" in ${filePath}: expected object`);
    }
    for (const [id, entry] of Object.entries(parsed.adapters)) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        throw new ConfigValidationError(`Invalid adapter config for "${id}" in ${filePath}`);
      }
      for (const k of Object.keys(entry)) {
        if (FORBIDDEN_KEYS.has(k.toLowerCase())) {
          throw new ConfigValidationError(`Forbidden key "${k}" in adapters.${id}`);
        }
      }
      if (entry.timeoutMs !== undefined) {
        if (!Number.isInteger(entry.timeoutMs) || entry.timeoutMs <= 0 || entry.timeoutMs > 600000) {
          throw new ConfigValidationError(`Invalid adapters.${id}.timeoutMs in ${filePath}`);
        }
      }
      adapters[id] = {
        enabled: entry.enabled !== undefined ? Boolean(entry.enabled) : undefined,
        timeoutMs: entry.timeoutMs,
        configPath: typeof entry.configPath === 'string' ? entry.configPath : undefined,
      };
    }
  }

  const forensics = {};
  if (parsed.forensics !== undefined) {
    if (!parsed.forensics || typeof parsed.forensics !== 'object' || Array.isArray(parsed.forensics)) {
      throw new ConfigValidationError(`Invalid "forensics" in ${filePath}: expected object`);
    }
    const numKeys = ['maxCommits', 'maxBlobs', 'maxBlobBytes', 'softTimeoutMs', 'bloatWarnBytes', 'bloatErrorBytes', 'packWarnBytes'];
    for (const k of numKeys) {
      if (parsed.forensics[k] !== undefined) {
        if (!Number.isInteger(parsed.forensics[k]) || parsed.forensics[k] < 0) {
          throw new ConfigValidationError(`Invalid forensics.${k} in ${filePath}`);
        }
        forensics[k] = parsed.forensics[k];
      }
    }
    if (parsed.forensics.allRefs !== undefined) {
      forensics.allRefs = Boolean(parsed.forensics.allRefs);
    }
  }

  return {
    exists: true,
    path: filePath,
    profile: parsed.profile,
    archetypes: parsed.archetypes !== undefined ? asStringArray(parsed.archetypes, 'archetypes') : undefined,
    exclude: asStringArray(parsed.exclude, 'exclude'),
    failOn: parsed.failOn,
    require: asStringArray(parsed.require, 'require'),
    skip: asStringArray(parsed['skip'], 'skip'),
    with: asStringArray(parsed.with, 'with'),
    adapters,
    forensics,
  };
}
