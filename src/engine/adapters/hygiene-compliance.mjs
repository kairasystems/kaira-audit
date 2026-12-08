import fs from 'node:fs/promises';
import { join } from 'node:path';
import { collectRepoFiles } from '../fs/collect.mjs';
import { isOversized, isTestFile } from '../graph/parsers.mjs';
import { CONFIG_JSON_LIMITS, escapeDiagnosticText, parseJsonSafe } from '../json-safety.mjs';
import { extractAssignmentLhs, isSecretExemptPath, redactFinding } from '../redaction.mjs';
import { isBinaryBuffer } from './shared.mjs';

const EMAIL_RE = /\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})\b/g;
const IBAN_RE = /\b([A-Z]{2}\d{2}[A-Z0-9]{11,30})\b/g;
const SSN_RE = /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g;
const CARD_RE = /\b(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})\b|\b(?:\d{4}[ -]){3}\d{1,7}\b/g;

const PLACEHOLDER_LOCAL_PARTS = new Set([
  'noreply',
  'no-reply',
  'donotreply',
  'do-not-reply',
  'example',
  'placeholder',
  'user',
  'username',
  'test',
  'dummy',
  'fake',
]);

const PLACEHOLDER_DOMAINS = new Set([
  'example.com',
  'example.org',
  'example.net',
  'test.com',
  'test.org',
  'test.net',
  'localhost',
  'domain.com',
  'acme.com',
  'company.com',
  'your-domain.com',
  'users.noreply.github.com',
  'noreply.github.com',
]);

const PLACEHOLDER_TLDS = new Set(['local', 'invalid', 'test', 'example', 'localhost']);

const VALID_SPDX_TOKENS = new Set([
  'MIT',
  'Apache-2.0',
  'ISC',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'GPL-2.0-only',
  'GPL-2.0-or-later',
  'GPL-3.0-only',
  'GPL-3.0-or-later',
  'LGPL-2.1-only',
  'LGPL-3.0-only',
  'MPL-2.0',
  'AGPL-3.0-only',
  'AGPL-3.0-or-later',
  'Unlicense',
  'CC0-1.0',
  'CC-BY-4.0',
  'BlueOak-1.0.0',
  '0BSD',
  'Zlib',
  'BSL-1.0',
  'EPL-2.0',
]);

const LICENSE_FILE_RE = /^(?:LICENSE(?:\.(?:md|txt))?|LICENCE(?:\.(?:md|txt))?|COPYING(?:\.(?:md|txt))?)$/i;
const NOTICE_FILE_RE = /^(?:THIRD_PARTY_NOTICES(?:\.(?:md|txt))?|NOTICE(?:\.(?:md|txt))?)$/i;

const LICENSE_TEXT_SIGNATURES = new Map([
  ['MIT', /permission is hereby granted,\s*free of charge|mit license/i],
  ['Apache-2.0', /apache license,\s*version 2\.0|www\.apache\.org\/licenses\/LICENSE-2\.0/i],
  ['ISC', /isc license|permission to use,\s*copy,\s*modify,\s*and\/or distribute this software for any purpose with or without fee/i],
  ['BSD-2-Clause', /redistribution and use in source and binary forms/i],
  ['BSD-3-Clause', /neither the name of/i],
  ['GPL-3.0-only', /gnu general public license[\s\S]{0,200}version 3/i],
  ['GPL-3.0-or-later', /gnu general public license[\s\S]{0,200}version 3/i],
  ['MPL-2.0', /mozilla public license version 2\.0/i],
  ['Unlicense', /free and unencumbered software released into the public domain/i],
]);

function isIgnoredEmail(localPart, domain) {
  const local = localPart.toLowerCase();
  const dom = domain.toLowerCase();
  if (PLACEHOLDER_LOCAL_PARTS.has(local)) return true;
  if (local.includes('noreply') || local.includes('no-reply') || local.endsWith('+bot')) return true;
  if (PLACEHOLDER_DOMAINS.has(dom) || dom.endsWith('.example.com') || dom.endsWith('.example.org')) return true;
  const tld = dom.split('.').pop();
  if (PLACEHOLDER_TLDS.has(tld)) return true;
  return false;
}

/**
 * Validates an IBAN string using the ISO 13616 mod-97 checksum.
 */
export function isValidIban(candidate) {
  const normalized = String(candidate || '').replace(/[\s-]+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(normalized)) return false;
  const rearranged = normalized.slice(4) + normalized.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55;
      remainder = (remainder * 10 + Math.floor(val / 10)) % 97;
      remainder = (remainder * 10 + (val % 10)) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

/**
 * Validates a payment card digit sequence using the Luhn checksum.
 */
export function isValidLuhn(candidate) {
  const digits = String(candidate || '').replace(/[\s-]+/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let alternate = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

function isValidSpdxExpression(licenseField) {
  if (typeof licenseField !== 'string' || !licenseField.trim()) return false;
  const trimmed = licenseField.trim();
  if (/^SEE LICENSE IN \S+$/i.test(trimmed) || trimmed === 'UNLICENSED') return true;
  const parts = extractSpdxTokens(trimmed);
  if (parts.length === 0) return false;
  return parts.every((token) => VALID_SPDX_TOKENS.has(token));
}

/**
 * Scrubs raw PII values (personal email, IBAN, SSN, Luhn payment card) while preserving placeholder addresses.
 */
export function scrubPiiString(text) {
  if (typeof text !== 'string' || !text) return '';
  let out = text;
  out = out.replace(EMAIL_RE, (full, localPart, domain) =>
    isIgnoredEmail(localPart, domain) ? full : '[REDACTED:pii/personal-email]'
  );
  out = out.replace(IBAN_RE, (full, candidate) =>
    isValidIban(candidate) ? '[REDACTED:pii/iban]' : full
  );
  out = out.replace(SSN_RE, '[REDACTED:pii/ssn]');
  out = out.replace(CARD_RE, (full) => {
    const digits = full.replace(/[\s-]+/g, '');
    return /^(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})$/.test(digits) && isValidLuhn(digits)
      ? '[REDACTED:pii/payment-card]'
      : full;
  });
  return out;
}

function scanPiiInFile(repoPath, content) {
  const findings = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNum = i + 1;
    const lhs = extractAssignmentLhs(line);

    EMAIL_RE.lastIndex = 0;
    let m;
    while ((m = EMAIL_RE.exec(line)) !== null) {
      const [, localPart, domain] = m;
      if (!isIgnoredEmail(localPart, domain)) {
        findings.push(
          redactFinding({
            adapterId: 'hygiene-compliance',
            ruleId: 'pii/personal-email',
            ruleName: 'Personal Email Address',
            category: 'pii',
            level: 'warning',
            path: repoPath,
            line: lineNum,
            column: m.index + 1,
            in_head: true,
            assignmentLhs: lhs,
            snippet: null,
          })
        );
      }
    }
    EMAIL_RE.lastIndex = 0;

    IBAN_RE.lastIndex = 0;
    while ((m = IBAN_RE.exec(line)) !== null) {
      if (isValidIban(m[1])) {
        findings.push(
          redactFinding({
            adapterId: 'hygiene-compliance',
            ruleId: 'pii/iban',
            ruleName: 'IBAN Bank Account Number',
            category: 'pii',
            level: 'warning',
            path: repoPath,
            line: lineNum,
            column: m.index + 1,
            in_head: true,
            assignmentLhs: lhs,
            snippet: null,
          })
        );
      }
    }
    IBAN_RE.lastIndex = 0;

    SSN_RE.lastIndex = 0;
    while ((m = SSN_RE.exec(line)) !== null) {
      findings.push(
        redactFinding({
          adapterId: 'hygiene-compliance',
          ruleId: 'pii/ssn',
          ruleName: 'US Social Security Number',
          category: 'pii',
          level: 'warning',
          path: repoPath,
          line: lineNum,
          column: m.index + 1,
          in_head: true,
          assignmentLhs: lhs,
          snippet: null,
        })
      );
    }
    SSN_RE.lastIndex = 0;

    CARD_RE.lastIndex = 0;
    while ((m = CARD_RE.exec(line)) !== null) {
      const digits = m[0].replace(/[\s-]+/g, '');
      if (/^(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})$/.test(digits) && isValidLuhn(digits)) {
        findings.push(
          redactFinding({
            adapterId: 'hygiene-compliance',
            ruleId: 'pii/payment-card',
            ruleName: 'Payment Card Number',
            category: 'pii',
            level: 'warning',
            path: repoPath,
            line: lineNum,
            column: m.index + 1,
            in_head: true,
            assignmentLhs: lhs,
            snippet: null,
          })
        );
      }
    }
    CARD_RE.lastIndex = 0;
  }

  return findings;
}

function extractSpdxTokens(expr) {
  if (typeof expr !== 'string') return [];
  const trimmed = expr.trim();
  if (!trimmed || trimmed === 'UNLICENSED' || /^SEE LICENSE IN \S+$/i.test(trimmed)) return [];
  return trimmed
    .replace(/[()]/g, ' ')
    .split(/\s+(?:OR|AND)\s+/i)
    .map((s) => s.trim().replace(/\+$/, ''))
    .filter(Boolean);
}

function getTomlSectionLines(content, sectionName) {
  const lines = String(content || '').split(/\r?\n/);
  const out = [];
  let inTarget = false;
  for (const raw of lines) {
    const line = raw.replace(/#.*$/, '').trim();
    const secMatch = /^\[([^\]]+)\]$/.exec(line);
    if (secMatch) {
      inTarget = secMatch[1].trim() === sectionName;
      continue;
    }
    if (inTarget && line) out.push(line);
  }
  return out;
}

function parseTomlLicenseField(sectionLines) {
  for (const line of sectionLines) {
    const strMatch = /^license\s*=\s*["']([^"']*)["']/.exec(line);
    if (strMatch) return { kind: 'spdx', value: strMatch[1].trim() };
    const textMatch = /^license\s*=\s*\{[^}]*\btext\s*=\s*["']([^"']*)["']/.exec(line);
    if (textMatch) return { kind: 'spdx', value: textMatch[1].trim() };
    if (/^license\s*=\s*\{[^}]*\bfile\s*=/.test(line) || /^license-file\s*=/.test(line)) {
      return { kind: 'file-ref', value: '' };
    }
  }
  return null;
}

function checkManifestLicenseConsistency(manifestPath, spdxExpr, licenseContent, findings) {
  if (!licenseContent || !licenseContent.trim()) return;
  const tokens = extractSpdxTokens(spdxExpr);
  const checkable = tokens.filter((t) => LICENSE_TEXT_SIGNATURES.has(t));
  if (checkable.length === 0) return;
  const anyMatches = checkable.some((t) => LICENSE_TEXT_SIGNATURES.get(t).test(licenseContent));
  if (!anyMatches) {
    findings.push({
      adapterId: 'hygiene-compliance',
      ruleId: 'compliance/license-mismatch',
      ruleName: 'Manifest vs LICENSE File Mismatch',
      category: 'compliance',
      level: 'warning',
      path: manifestPath,
      line: 1,
      column: 1,
      message: escapeDiagnosticText(`${manifestPath} declares SPDX license "${spdxExpr}" which does not match root LICENSE text`),
      snippet: null,
    });
  }
}

function checkTomlManifestLicense(byPath, manifestPath, sectionName, findings, declaredManifests) {
  const manifest = byPath.get(manifestPath);
  if (!manifest || typeof manifest.content !== 'string') return false;
  const sectionLines = getTomlSectionLines(manifest.content, sectionName);
  if (sectionLines.length === 0) return true;
  const parsed = parseTomlLicenseField(sectionLines);
  if (!parsed) {
    findings.push({
      adapterId: 'hygiene-compliance',
      ruleId: 'compliance/spdx-license',
      ruleName: 'SPDX License Metadata',
      category: 'compliance',
      level: 'warning',
      path: manifestPath,
      line: 1,
      column: 1,
      message: `${manifestPath} has missing license field`,
      snippet: null,
    });
  } else if (parsed.kind === 'spdx') {
    if (!isValidSpdxExpression(parsed.value)) {
      findings.push({
        adapterId: 'hygiene-compliance',
        ruleId: 'compliance/spdx-license',
        ruleName: 'SPDX License Metadata',
        category: 'compliance',
        level: 'warning',
        path: manifestPath,
        line: 1,
        column: 1,
        message: escapeDiagnosticText(`${manifestPath} has non-SPDX license field (${parsed.value || 'empty'})`),
        snippet: null,
      });
    } else {
      declaredManifests.push({ path: manifestPath, license: parsed.value });
    }
  }
  return true;
}

function checkSpdxAndAttribution(files) {
  const findings = [];
  const byPath = new Map();
  let hasVendorDir = false;
  let firstVendorPath = null;
  let hasLicenseFile = false;
  let licenseFileContent = '';
  let hasNoticesFile = false;

  for (const file of files) {
    if (!file || !file.path) continue;
    const norm = String(file.path).replace(/\\/g, '/');
    byPath.set(norm, file);
    if (norm.startsWith('vendor/')) {
      hasVendorDir = true;
      if (!firstVendorPath) firstVendorPath = norm;
    }
    if (!norm.includes('/') && LICENSE_FILE_RE.test(norm)) {
      hasLicenseFile = true;
      if (!licenseFileContent && typeof file.content === 'string') {
        licenseFileContent = file.content;
      }
    }
    if (!norm.includes('/') && NOTICE_FILE_RE.test(norm)) {
      hasNoticesFile = true;
    }
  }

  const declaredManifests = [];
  const rootPkg = byPath.get('package.json');
  if (rootPkg && typeof rootPkg.content === 'string') {
    let pkg = null;
    let parseFailed = false;
    try {
      pkg = parseJsonSafe(rootPkg.content, { ...CONFIG_JSON_LIMITS, label: 'package.json' });
    } catch (err) {
      parseFailed = true;
      findings.push({
        adapterId: 'hygiene-compliance',
        ruleId: 'compliance/spdx-license',
        ruleName: 'SPDX License Metadata',
        category: 'compliance',
        level: 'warning',
        path: 'package.json',
        line: 1,
        column: 1,
        message: escapeDiagnosticText(`Unable to parse package.json for SPDX license validation: ${err.message}`),
        snippet: null,
      });
    }
    if (!parseFailed && (!pkg || typeof pkg !== 'object' || !isValidSpdxExpression(pkg.license))) {
      const val = pkg && typeof pkg.license === 'string' ? pkg.license : 'missing';
      findings.push({
        adapterId: 'hygiene-compliance',
        ruleId: 'compliance/spdx-license',
        ruleName: 'SPDX License Metadata',
        category: 'compliance',
        level: 'warning',
        path: 'package.json',
        line: 1,
        column: 1,
        message: escapeDiagnosticText(`package.json has missing or non-SPDX license field (${val})`),
        snippet: null,
      });
    } else if (!parseFailed && pkg && typeof pkg.license === 'string') {
      declaredManifests.push({ path: 'package.json', license: pkg.license });
    }
  }

  const hasCargo = checkTomlManifestLicense(byPath, 'Cargo.toml', 'package', findings, declaredManifests);
  const hasPyproject = checkTomlManifestLicense(byPath, 'pyproject.toml', 'project', findings, declaredManifests);

  const hasAnyManifest = Boolean(rootPkg || hasCargo || hasPyproject);
  if (files.length > 0 && (hasAnyManifest || hasVendorDir) && !hasLicenseFile) {
    const targetPath = rootPkg ? 'package.json' : hasCargo ? 'Cargo.toml' : hasPyproject ? 'pyproject.toml' : firstVendorPath || '.';
    findings.push({
      adapterId: 'hygiene-compliance',
      ruleId: 'compliance/missing-license-file',
      ruleName: 'Missing Root LICENSE File',
      category: 'compliance',
      level: 'warning',
      path: targetPath,
      line: 1,
      column: 1,
      message: 'Repository root is missing a LICENSE file.',
      snippet: null,
    });
  }

  if (hasLicenseFile) {
    for (const decl of declaredManifests) {
      checkManifestLicenseConsistency(decl.path, decl.license, licenseFileContent, findings);
    }
  }

  if (hasVendorDir && !hasNoticesFile) {
    findings.push({
      adapterId: 'hygiene-compliance',
      ruleId: 'compliance/missing-third-party-notices',
      ruleName: 'Missing Root THIRD_PARTY_NOTICES File',
      category: 'compliance',
      level: 'warning',
      path: firstVendorPath || 'vendor/',
      line: 1,
      column: 1,
      message: 'Repository bundles vendored assets under vendor/ without a root THIRD_PARTY_NOTICES.md or NOTICE file.',
      snippet: null,
    });
  }

  return findings;
}

/**
 * Scans in-memory repository files for evidence-only PII and SPDX/attribution hygiene issues.
 */
export function scanHygieneCompliance(files = []) {
  const findings = [];
  for (const file of files) {
    if (!file || typeof file.content !== 'string' || !file.content) continue;
    const repoPath = String(file.path || '').replace(/\\/g, '/');
    if (isSecretExemptPath(repoPath) || isTestFile(repoPath)) continue;
    findings.push(...scanPiiInFile(repoPath, file.content));
  }
  findings.push(...checkSpdxAndAttribution(files));
  return findings;
}

export const hygieneComplianceAdapter = {
  id: 'hygiene-compliance',
  kind: 'builtin',
  profiles: ['deep'],
  async run({ repoRoot, excludePatterns = [] } = {}) {
    const entries = collectRepoFiles(repoRoot, { excludePatterns });
    const files = [];
    let hasVendorDir = false;
    for (const entry of entries) {
      const isRootManifest =
        entry.path === 'package.json' ||
        entry.path === 'Cargo.toml' ||
        entry.path === 'pyproject.toml' ||
        LICENSE_FILE_RE.test(entry.path) ||
        NOTICE_FILE_RE.test(entry.path);
      const isVendorEntry = entry.path.startsWith('vendor/');
      if (isVendorEntry) {
        hasVendorDir = true;
        files.push({ path: entry.path, content: '' });
        continue;
      }
      if (isOversized(entry.size) && !isRootManifest) continue;
      let buf;
      try {
        buf = await fs.readFile(entry.fullPath);
      } catch (err) {
        void err;
        continue;
      }
      if (isBinaryBuffer(buf)) continue;
      files.push({
        path: entry.path,
        content: buf.toString('utf8'),
      });
    }
    if (!hasVendorDir) {
      try {
        const vendorStat = await fs.stat(join(repoRoot, 'vendor'));
        if (vendorStat.isDirectory()) {
          files.push({ path: 'vendor/', content: '' });
        }
      } catch (err) {
        void err;
      }
    }
    return {
      findings: scanHygieneCompliance(files),
      notifications: [],
    };
  },
};
