import { ATTACK_PACK_IDS } from './attack-packs/catalog.mjs';
import {
  ARTIFACT_JSON_LIMITS,
  JsonSafetyError,
  escapeDiagnosticText,
  isWindowsReservedDeviceName,
  parseJsonSafe,
  readJsonFileSafe,
} from './json-safety.mjs';
import { assertSecretSafePayload } from './redaction.mjs';

export const LEDGER_SCHEMA_VERSION = 1;

export const COVERAGE_STATUSES = Object.freeze([
  'planned',
  'covered',
  'candidate',
  'blocked',
  'not_applicable',
  'out_of_scope',
]);

export const EVIDENCE_KINDS = Object.freeze(['static-rules', 'llm-verified', 'none']);

export const PRIOR_STATUSES = Object.freeze([
  'new',
  'prior_covered_same_source',
  'prior_covered_changed_source',
  'prior_confirmed_same_source',
  'prior_confirmed_changed_source',
  'prior_needs_validation',
]);

export const COMPLETENESS_VALUES = Object.freeze(['partial', 'complete']);

const STATUS_SET = new Set(COVERAGE_STATUSES);
const EVIDENCE_SET = new Set(EVIDENCE_KINDS);
const PRIOR_STATUS_SET = new Set(PRIOR_STATUSES);
const COMPLETENESS_SET = new Set(COMPLETENESS_VALUES);
const ATTACK_PACK_SET = new Set(ATTACK_PACK_IDS);
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;
const COVERAGE_SEGMENT_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;

export class LedgerValidationError extends Error {
  constructor(message) {
    super(escapeDiagnosticText(message));
    this.name = 'LedgerValidationError';
    this.exitCode = 2;
  }
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function isValidPosixRepoRelativePath(p) {
  if (typeof p !== 'string' || !p || p.length > 512) return false;
  if (p.includes('\\') || p.includes('\0')) return false;
  if (p.startsWith('/') || /^[A-Za-z]:/.test(p)) return false;
  const segments = p.split('/');
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..') return false;
  }
  if (isWindowsReservedDeviceName(p)) return false;
  return true;
}

function validateUnit(unit, index, seenCoverageIds, counts, errors) {
  const prefix = `units[${index}]`;
  if (!isPlainObject(unit)) {
    errors.push(`${prefix} must be a JSON object`);
    return;
  }

  for (const field of ['surface', 'trustBoundary', 'attackClass', 'coverageId']) {
    if (typeof unit[field] !== 'string' || !unit[field]) {
      errors.push(`${prefix}.${field} must be a non-empty string`);
    }
  }

  if (typeof unit.surface === 'string' && (!COVERAGE_SEGMENT_RE.test(unit.surface) || isWindowsReservedDeviceName(unit.surface))) {
    errors.push(`${prefix}.surface "${unit.surface}" has invalid syntax or reserved device name`);
  }
  if (
    typeof unit.trustBoundary === 'string' &&
    (!COVERAGE_SEGMENT_RE.test(unit.trustBoundary) || isWindowsReservedDeviceName(unit.trustBoundary))
  ) {
    errors.push(`${prefix}.trustBoundary "${unit.trustBoundary}" has invalid syntax or reserved device name`);
  }
  if (typeof unit.attackClass === 'string' && !ATTACK_PACK_SET.has(unit.attackClass)) {
    errors.push(`${prefix}.attackClass "${unit.attackClass}" is not a canonical attack pack`);
  }

  const expectedId =
    typeof unit.surface === 'string' &&
    typeof unit.trustBoundary === 'string' &&
    typeof unit.attackClass === 'string'
      ? `${unit.surface}::${unit.trustBoundary}::${unit.attackClass}`
      : null;

  if (expectedId && unit.coverageId !== expectedId) {
    errors.push(`${prefix}.coverageId "${unit.coverageId}" must equal "${expectedId}"`);
  }
  if (typeof unit.coverageId === 'string') {
    if (seenCoverageIds.has(unit.coverageId)) {
      errors.push(`${prefix}.coverageId "${unit.coverageId}" is duplicated`);
    }
    seenCoverageIds.add(unit.coverageId);
  }

  if (!STATUS_SET.has(unit.status)) {
    errors.push(`${prefix}.status "${unit.status}" must be one of ${COVERAGE_STATUSES.join(', ')}`);
  } else {
    counts[unit.status] += 1;
  }

  if (!EVIDENCE_SET.has(unit.evidenceKind)) {
    errors.push(`${prefix}.evidenceKind "${unit.evidenceKind}" must be one of ${EVIDENCE_KINDS.join(', ')}`);
  } else if (unit.status === 'covered' && unit.evidenceKind === 'none') {
    errors.push(`${prefix} with status="covered" requires evidenceKind !== "none"`);
  } else if (
    (unit.status === 'planned' || unit.status === 'not_applicable' || unit.status === 'out_of_scope') &&
    unit.evidenceKind !== 'none'
  ) {
    errors.push(`${prefix} with status="${unit.status}" requires evidenceKind="none"`);
  }

  if (!PRIOR_STATUS_SET.has(unit.priorStatus)) {
    errors.push(`${prefix}.priorStatus "${unit.priorStatus}" must be one of ${PRIOR_STATUSES.join(', ')}`);
  }

  if (!Array.isArray(unit.startingPaths)) {
    errors.push(`${prefix}.startingPaths must be an array`);
  }
  if (!isPlainObject(unit.startingPathHashes)) {
    errors.push(`${prefix}.startingPathHashes must be an object`);
  }

  if (Array.isArray(unit.startingPaths) && isPlainObject(unit.startingPathHashes)) {
    const seenPaths = new Set();
    for (let j = 0; j < unit.startingPaths.length; j += 1) {
      const p = unit.startingPaths[j];
      if (!isValidPosixRepoRelativePath(p)) {
        errors.push(`${prefix}.startingPaths[${j}] "${p}" must be a safe POSIX repo-relative path`);
        continue;
      }
      if (seenPaths.has(p)) {
        errors.push(`${prefix}.startingPaths[${j}] "${p}" is duplicated`);
      }
      seenPaths.add(p);
      const digest = unit.startingPathHashes[p];
      if (typeof digest !== 'string' || !SHA256_HEX_RE.test(digest)) {
        errors.push(`${prefix}.startingPathHashes["${p}"] must be a 64-char lowercase hex sha256`);
      }
    }
    for (const key of Object.keys(unit.startingPathHashes)) {
      if (!seenPaths.has(key)) {
        errors.push(`${prefix}.startingPathHashes contains key "${key}" absent from startingPaths`);
      }
    }
  }

  if (!Array.isArray(unit.findingFingerprints)) {
    errors.push(`${prefix}.findingFingerprints must be an array`);
  } else {
    const seenFps = new Set();
    for (let j = 0; j < unit.findingFingerprints.length; j += 1) {
      const fp = unit.findingFingerprints[j];
      if (typeof fp !== 'string' || !SHA256_HEX_RE.test(fp)) {
        errors.push(`${prefix}.findingFingerprints[${j}] must be a 64-char lowercase hex sha256`);
        continue;
      }
      if (seenFps.has(fp)) {
        errors.push(`${prefix}.findingFingerprints[${j}] "${fp}" is duplicated`);
      }
      seenFps.add(fp);
    }
  }

  if (unit.note !== undefined && unit.note !== null && typeof unit.note !== 'string') {
    errors.push(`${prefix}.note must be a string or null`);
  }

  if (unit.llmVerdicts !== undefined) {
    validateVerdictCounts(unit.llmVerdicts, `${prefix}.llmVerdicts`, errors);
  }
}

function validateVerdictCounts(obj, label, errors) {
  if (!isPlainObject(obj)) {
    errors.push(`${label} must be an object`);
    return;
  }
  for (const key of ['confirmed', 'needs_validation', 'rejected']) {
    if (!Number.isInteger(obj[key]) || obj[key] < 0) {
      errors.push(`${label}.${key} must be a non-negative integer`);
    }
  }
}

/**
 * Validates a coverage ledger object against the v2 schema and honesty invariants.
 */
export function validateCoverageLedger(ledger) {
  const errors = [];
  if (!isPlainObject(ledger)) {
    return { valid: false, errors: ['coverage-ledger must be a JSON object'] };
  }

  if (ledger.schemaVersion !== LEDGER_SCHEMA_VERSION) {
    errors.push(`schemaVersion must equal ${LEDGER_SCHEMA_VERSION}`);
  }
  if (!COMPLETENESS_SET.has(ledger.completeness)) {
    errors.push(`completeness must be one of ${COMPLETENESS_VALUES.join(', ')}`);
  }
  if (typeof ledger.generatedAt !== 'string' || Number.isNaN(Date.parse(ledger.generatedAt))) {
    errors.push('generatedAt must be a valid ISO-8601 timestamp string');
  }
  if (typeof ledger.profile !== 'string' || !ledger.profile) {
    errors.push('profile must be a non-empty string');
  }
  if (!Array.isArray(ledger.archetypes) || ledger.archetypes.some((a) => typeof a !== 'string')) {
    errors.push('archetypes must be an array of strings');
  }
  if (!Array.isArray(ledger.surfaceCues) || ledger.surfaceCues.some((c) => typeof c !== 'string')) {
    errors.push('surfaceCues must be an array of strings');
  }
  if (!Array.isArray(ledger.units)) {
    errors.push('units must be an array');
  }

  const counts = {
    planned: 0,
    covered: 0,
    candidate: 0,
    blocked: 0,
    not_applicable: 0,
    out_of_scope: 0,
  };

  if (Array.isArray(ledger.units)) {
    const seenIds = new Set();
    for (let i = 0; i < ledger.units.length; i += 1) {
      validateUnit(ledger.units[i], i, seenIds, counts, errors);
    }
    if (ledger.completeness === 'complete') {
      if (ledger.units.length === 0) {
        errors.push('completeness="complete" is forbidden when units is empty');
      }
      const hasIncomplete = ledger.units.some(
        (u) =>
          u &&
          (u.status === 'planned' ||
            u.status === 'blocked' ||
            u.status === 'candidate' ||
            u.evidenceKind === 'static-rules')
      );
      if (hasIncomplete) {
        errors.push(
          'completeness="complete" is forbidden while any unit is planned/blocked/candidate or uses static-rules'
        );
      }
    }
  }

  if (!isPlainObject(ledger.summary)) {
    errors.push('summary must be an object');
  } else if (Array.isArray(ledger.units)) {
    const expectedTotal = ledger.units.length;
    if (ledger.summary.total !== expectedTotal) {
      errors.push(`summary.total (${ledger.summary.total}) must equal units.length (${expectedTotal})`);
    }
    for (const status of COVERAGE_STATUSES) {
      if (ledger.summary[status] !== counts[status]) {
        errors.push(`summary.${status} (${ledger.summary[status]}) must equal ${counts[status]}`);
      }
    }
  }

  if (ledger.llmVerdicts !== undefined) {
    validateVerdictCounts(ledger.llmVerdicts, 'llmVerdicts', errors);
    if (isPlainObject(ledger.llmVerdicts) && ledger.llmVerdicts.rejectedCandidates !== undefined) {
      if (!Array.isArray(ledger.llmVerdicts.rejectedCandidates)) {
        errors.push('llmVerdicts.rejectedCandidates must be an array');
      } else {
        for (let i = 0; i < ledger.llmVerdicts.rejectedCandidates.length; i += 1) {
          const rc = ledger.llmVerdicts.rejectedCandidates[i];
          const rcPrefix = `llmVerdicts.rejectedCandidates[${i}]`;
          if (!isPlainObject(rc)) {
            errors.push(`${rcPrefix} must be an object`);
            continue;
          }
          if (typeof rc.ruleId !== 'string' || !rc.ruleId) {
            errors.push(`${rcPrefix}.ruleId must be a non-empty string`);
          }
          if (!isValidPosixRepoRelativePath(rc.file)) {
            errors.push(`${rcPrefix}.file "${rc.file}" must be a safe POSIX repo-relative path`);
          }
          if (!Number.isInteger(rc.line) || rc.line < 1) {
            errors.push(`${rcPrefix}.line must be a positive integer`);
          }
          if (rc.attackClass !== undefined && !ATTACK_PACK_SET.has(rc.attackClass)) {
            errors.push(`${rcPrefix}.attackClass "${rc.attackClass}" is not a canonical attack pack`);
          }
          if (typeof rc.reason !== 'string') {
            errors.push(`${rcPrefix}.reason must be a string`);
          }
        }
      }
    }
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Enforces secret safety and schema validity on a coverage ledger, failing closed with exitCode 2.
 */
export function assertValidCoverageLedger(ledger, contextLabel = 'coverage-ledger.json') {
  assertSecretSafePayload(ledger, contextLabel);
  const res = validateCoverageLedger(ledger);
  if (!res.valid) {
    throw new LedgerValidationError(`Invalid ${contextLabel}: ${res.errors.join('; ')}`);
  }
  return ledger;
}

/**
 * Safely decodes/parses untrusted JSON bytes or string with json-safety bounds and validates the ledger.
 */
export function parseAndValidateCoverageLedger(rawInput, options = {}) {
  const label = options.label || 'coverage-ledger.json';
  const parsed = parseJsonSafe(rawInput, { ...ARTIFACT_JSON_LIMITS, ...options, label });
  return assertValidCoverageLedger(parsed, label);
}

/**
 * Reads and validates a coverage-ledger.json file using json-safety bounds and secret-safety checks.
 */
export async function readCoverageLedgerFile(filePath, options = {}) {
  const label = options.label || filePath;
  let parsed;
  try {
    parsed = await readJsonFileSafe(filePath, { ...ARTIFACT_JSON_LIMITS, ...options, label });
  } catch (err) {
    if (err instanceof JsonSafetyError) throw err;
    throw new LedgerValidationError(`Could not read ${label}: ${err.message}`);
  }
  return assertValidCoverageLedger(parsed, label);
}
