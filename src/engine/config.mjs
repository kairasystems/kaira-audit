import fs from 'node:fs';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
import { pathIsInsideRoot } from './fs/atomic.mjs';
import {
  CONFIG_JSON_LIMITS,
  assertSafeIdentifier,
  escapeDiagnosticText,
  readJsonFileSafe,
} from './json-safety.mjs';

export const DEFAULT_CONFIG_FILE = '.kaira-audit.json';
export const KAIRA_CONFIG_FILE = '.kaira.json';
export const KAIRA_IGNORE_FILE = '.kaira/ignore';

const FORBIDDEN_KEYS = new Set(['plugins', 'hooks', 'scripts', 'exec', 'command', 'shell', '__proto__', 'constructor', 'prototype']);
const VALID_PROFILES = new Set(['fast', 'deep', 'forensics', 'llm']);
const VALID_FAIL_ON = new Set(['error', 'warning', 'note', 'none']);
const MAX_EXCLUDE_PATTERNS = 256;
const MAX_EXCLUDE_PATTERN_LEN = 512;
const FORENSICS_BOUNDS = {
  maxCommits: [1, 100000],
  maxBlobs: [1, 500000],
  maxBlobBytes: [1, 52428800],
  softTimeoutMs: [1000, 600000],
  bloatWarnBytes: [1, 524288000],
  bloatErrorBytes: [1, 1073741824],
  packWarnBytes: [1, 2147483648],
};

export class ConfigValidationError extends Error {
  constructor(message) {
    super(escapeDiagnosticText(message));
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

import { assertNoSymlinkEscape } from './fs/atomic.mjs';

export function loadKairaIgnorePatterns(repoRoot) {
  const ignorePath = join(repoRoot, KAIRA_IGNORE_FILE);
  try {
    assertNoSymlinkEscape(repoRoot, ignorePath);
  } catch (err) {
    throw new ConfigValidationError(`Unsafe ${KAIRA_IGNORE_FILE}: ${err.message}`);
  }
  let st;
  try {
    st = fs.lstatSync(ignorePath);
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) return [];
    throw new ConfigValidationError(`Unable to read ${KAIRA_IGNORE_FILE}: ${err.message}`);
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new ConfigValidationError(`Invalid ${KAIRA_IGNORE_FILE}: must be a regular non-symlink file`);
  }
  if (st.size > 64 * 1024) {
    throw new ConfigValidationError(`Invalid ${KAIRA_IGNORE_FILE}: exceeds 64 KiB limit`);
  }
  const patterns = fs
    .readFileSync(ignorePath, 'utf8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));
  if (patterns.length > 256) {
    throw new ConfigValidationError(`Invalid ${KAIRA_IGNORE_FILE}: exceeds 256 pattern limit`);
  }
  for (const pat of patterns) {
    if (pat.length > 512) {
      throw new ConfigValidationError(`Invalid ${KAIRA_IGNORE_FILE}: pattern exceeds 512 characters`);
    }
  }
  return patterns;
}

export async function loadRepoConfig(repoRoot, options = {}) {
  const explicit = Boolean(options.configPath);
  let filePath = explicit
    ? resolve(repoRoot, options.configPath)
    : join(repoRoot, DEFAULT_CONFIG_FILE);
  let configSource = DEFAULT_CONFIG_FILE;
  let parsed;

  if (!fs.existsSync(filePath)) {
    if (explicit) {
      throw new ConfigValidationError(`Explicit config file not found: ${filePath}`);
    }
    const unifiedPath = join(repoRoot, KAIRA_CONFIG_FILE);
    if (fs.existsSync(unifiedPath)) {
      try {
        assertNoSymlinkEscape(repoRoot, unifiedPath);
      } catch (err) {
        throw new ConfigValidationError(`Unsafe ${KAIRA_CONFIG_FILE}: ${err.message}`);
      }
      let unifiedParsed;
      try {
        unifiedParsed = await readJsonFileSafe(unifiedPath, {
          ...CONFIG_JSON_LIMITS,
          label: KAIRA_CONFIG_FILE,
        });
      } catch (err) {
        throw new ConfigValidationError(`Corrupt ${KAIRA_CONFIG_FILE} (${unifiedPath}): ${err.message}`);
      }
      if (!unifiedParsed || typeof unifiedParsed !== 'object' || Array.isArray(unifiedParsed)) {
        throw new ConfigValidationError(`Invalid ${KAIRA_CONFIG_FILE} (${unifiedPath}): expected JSON object`);
      }
      if (unifiedParsed.audit !== undefined) {
        if (!unifiedParsed.audit || typeof unifiedParsed.audit !== 'object' || Array.isArray(unifiedParsed.audit)) {
          throw new ConfigValidationError(`Invalid ${KAIRA_CONFIG_FILE} (${unifiedPath}): "audit" section must be a JSON object`);
        }
        filePath = unifiedPath;
        configSource = KAIRA_CONFIG_FILE;
        parsed = unifiedParsed.audit;
      }
    }

    if (parsed === undefined) {
      return {
        exists: false,
        source: null,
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
        llm: {},
      };
    }
  } else {
    try {
      parsed = await readJsonFileSafe(filePath, {
        ...CONFIG_JSON_LIMITS,
        label: '.kaira-audit.json',
      });
    } catch (err) {
      throw new ConfigValidationError(`Corrupt .kaira-audit.json (${filePath}): ${err.message}`);
    }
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

  const adapters = Object.create(null);
  if (parsed.adapters !== undefined) {
    if (!parsed.adapters || typeof parsed.adapters !== 'object' || Array.isArray(parsed.adapters)) {
      throw new ConfigValidationError(`Invalid "adapters" in ${filePath}: expected object`);
    }
    for (const [id, entry] of Object.entries(parsed.adapters)) {
      if (FORBIDDEN_KEYS.has(id.toLowerCase())) {
        throw new ConfigValidationError(`Forbidden adapter key "${id}" in ${filePath}`);
      }
      try {
        assertSafeIdentifier(id, 'adapter ID');
      } catch (err) {
        throw new ConfigValidationError(err.message);
      }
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
      let validatedConfigPath;
      if (entry.configPath !== undefined) {
        if (typeof entry.configPath !== 'string' || !entry.configPath.trim()) {
          throw new ConfigValidationError(`Invalid adapters.${id}.configPath in ${filePath}: expected non-empty string`);
        }
        const cp = entry.configPath.trim();
        try {
          assertSafeIdentifier(cp, `adapters.${id}.configPath`);
        } catch (err) {
          throw new ConfigValidationError(err.message);
        }
        if (cp.startsWith('-') || isAbsolute(cp)) {
          throw new ConfigValidationError(`Invalid adapters.${id}.configPath "${cp}": must be a safe repo-relative path`);
        }
        const absRoot = resolve(repoRoot);
        const absCfg = resolve(absRoot, cp);
        const relCfg = relative(absRoot, absCfg);
        if (!relCfg || relCfg === '..' || relCfg.startsWith(`..${sep}`) || isAbsolute(relCfg)) {
          throw new ConfigValidationError(`Invalid adapters.${id}.configPath "${cp}": path escapes repository root`);
        }
        if (fs.existsSync(absCfg)) {
          const realRoot = fs.realpathSync(absRoot);
          const realCfg = fs.realpathSync(absCfg);
          if (!pathIsInsideRoot(realRoot, realCfg)) {
            throw new ConfigValidationError(`Invalid adapters.${id}.configPath "${cp}": symlink escapes repository root`);
          }
        }
        validatedConfigPath = cp;
      }
      adapters[id] = {
        enabled: entry.enabled !== undefined ? Boolean(entry.enabled) : undefined,
        timeoutMs: entry.timeoutMs,
        configPath: validatedConfigPath,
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
        const [minV, maxV] = FORENSICS_BOUNDS[k];
        if (!Number.isInteger(parsed.forensics[k]) || parsed.forensics[k] < minV || parsed.forensics[k] > maxV) {
          throw new ConfigValidationError(`Invalid forensics.${k} in ${filePath}: expected integer ${minV}..${maxV}`);
        }
        forensics[k] = parsed.forensics[k];
      }
    }
    if (parsed.forensics.allRefs !== undefined) {
      forensics.allRefs = Boolean(parsed.forensics.allRefs);
    }
  }

  const llm = {};
  if (parsed.llm !== undefined) {
    if (!parsed.llm || typeof parsed.llm !== 'object' || Array.isArray(parsed.llm)) {
      throw new ConfigValidationError(`Invalid "llm" in ${filePath}: expected object`);
    }
    const llmForbidden = new Set([...FORBIDDEN_KEYS, 'bin', 'binary', 'path']);
    for (const k of Object.keys(parsed.llm)) {
      if (llmForbidden.has(k.toLowerCase())) {
        throw new ConfigValidationError(`Forbidden key "${k}" in llm config: binary paths must come from host CLI/env`);
      }
    }
    if (parsed.llm.effort !== undefined && String(parsed.llm.effort).toLowerCase() === 'ultra') {
      throw new ConfigValidationError(`Forbidden llm.effort "ultra" in ${filePath}`);
    }
    if (parsed.llm.verifierEffort !== undefined && String(parsed.llm.verifierEffort).toLowerCase() === 'ultra') {
      throw new ConfigValidationError(`Forbidden llm.verifierEffort "ultra" in ${filePath}`);
    }
    const validPresets = new Set([
      'diff',
      'fast',
      'deep',
      'triage',
      'claude-fast',
      'claude-deep',
      'claude-opus',
      'codex',
      'claude',
    ]);
    if (parsed.llm.preset !== undefined) {
      if (!validPresets.has(String(parsed.llm.preset))) {
        throw new ConfigValidationError(`Invalid llm.preset "${parsed.llm.preset}" in ${filePath}`);
      }
      llm.preset = parsed.llm.preset;
    }
    if (parsed.llm.verifierPreset !== undefined) {
      if (!validPresets.has(String(parsed.llm.verifierPreset))) {
        throw new ConfigValidationError(`Invalid llm.verifierPreset "${parsed.llm.verifierPreset}" in ${filePath}`);
      }
      llm.verifierPreset = parsed.llm.verifierPreset;
    }
    if (parsed.llm.maxCalls !== undefined) {
      if (!Number.isInteger(parsed.llm.maxCalls) || parsed.llm.maxCalls < 1 || parsed.llm.maxCalls > 5) {
        throw new ConfigValidationError(`Invalid llm.maxCalls "${parsed.llm.maxCalls}" in ${filePath}: expected integer 1..5`);
      }
      llm.maxCalls = parsed.llm.maxCalls;
    }
    if (parsed.llm.failOnConfirmed !== undefined) {
      if (typeof parsed.llm.failOnConfirmed !== 'boolean') {
        throw new ConfigValidationError(`Invalid llm.failOnConfirmed in ${filePath}: expected boolean`);
      }
      llm.failOnConfirmed = parsed.llm.failOnConfirmed;
    }
    if (parsed.llm.minConfidence !== undefined) {
      if (!['low', 'medium', 'high'].includes(String(parsed.llm.minConfidence))) {
        throw new ConfigValidationError(`Invalid llm.minConfidence "${parsed.llm.minConfidence}" in ${filePath}`);
      }
      llm.minConfidence = parsed.llm.minConfidence;
    }
    for (const nk of ['topK', 'cacheTtlDays']) {
      if (parsed.llm[nk] !== undefined) {
        if (!Number.isInteger(parsed.llm[nk]) || parsed.llm[nk] <= 0) {
          throw new ConfigValidationError(`Invalid llm.${nk} in ${filePath}`);
        }
        llm[nk] = parsed.llm[nk];
      }
    }
  }

  const exclude = asStringArray(parsed.exclude, 'exclude');
  if (exclude.length > MAX_EXCLUDE_PATTERNS) {
    throw new ConfigValidationError(`Too many exclude patterns in ${filePath} (max ${MAX_EXCLUDE_PATTERNS})`);
  }
  for (const pat of exclude) {
    if (pat.length > MAX_EXCLUDE_PATTERN_LEN) {
      throw new ConfigValidationError(`Exclude pattern exceeds max length (${MAX_EXCLUDE_PATTERN_LEN}) in ${filePath}`);
    }
  }

  return {
    exists: true,
    source: configSource,
    path: filePath,
    profile: parsed.profile,
    archetypes: parsed.archetypes !== undefined ? asStringArray(parsed.archetypes, 'archetypes') : undefined,
    exclude,
    failOn: parsed.failOn,
    require: asStringArray(parsed.require, 'require'),
    skip: asStringArray(parsed['skip'], 'skip'),
    with: asStringArray(parsed.with, 'with'),
    adapters,
    forensics,
    llm,
  };
}
