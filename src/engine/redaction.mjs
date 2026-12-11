import { isTestFile } from './graph/parsers.mjs';

export const SAFE_LHS_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;
const MAX_SNIPPET_CHARS = 160;

export class PreWriteLeakGuardError extends Error {
  constructor(message) {
    super(message);
    this.name = 'PreWriteLeakGuardError';
    this.exitCode = 2;
  }
}

export const SECRET_PATTERNS = [
  { id: 'aws-access-key', name: 'AWS Access Key ID', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  {
    id: 'github-token',
    name: 'GitHub Personal Access Token',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
  },
  { id: 'stripe-key', name: 'Stripe API Key', regex: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b/g },
  {
    id: 'private-key',
    name: 'Private Key Block',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
  },
  { id: 'google-api-key', name: 'Google API Key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'slack-token', name: 'Slack Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { id: 'openai-key', name: 'OpenAI API Key', regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/g },
];

const PLACEHOLDER_RE = /(?:example|changeme|placeholder|your[_-]|xxxx|000000|123456|redacted|dummy|fake|test_only)/i;
const SENSITIVE_LHS_RE = /(?:secret|token|api[_-]?key|password|passwd|private[_-]?key|auth[_-]?token|bearer|credential)/i;
const GENERIC_ASSIGN_RE =
  /(?:^|[\s,{])([A-Za-z_][A-Za-z0-9_.-]{0,63})\s*[:=]\s*(['"])([A-Za-z0-9+/=_-]{20,})\2/g;

function shannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function extractAssignmentLhs(line) {
  const m = /(?:^|[\s,{])([A-Za-z_][A-Za-z0-9_.-]{0,63})\s{0,32}[:=]/.exec(line);
  if (m && SAFE_LHS_RE.test(m[1])) return m[1];
  return null;
}

function resolveEnclosingSymbol(functions, lineNumber) {
  if (!Array.isArray(functions) || functions.length === 0) return null;
  let best = null;
  for (const fn of functions) {
    if (!fn || typeof fn.line !== 'number') continue;
    const end = typeof fn.endLine === 'number' ? fn.endLine : fn.line;
    if (lineNumber >= fn.line && lineNumber <= end) {
      best = fn.name || null;
    }
  }
  return best;
}

function isAsciiLetter(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isSchemeChar(code) {
  return (
    isAsciiLetter(code) ||
    (code >= 48 && code <= 57) ||
    code === 43 ||
    code === 45 ||
    code === 46
  );
}

function isUrlWhitespace(code) {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12 || code === 11;
}

function findNextUrlCredential(text, fromIndex = 0) {
  let cursor = fromIndex;
  while (cursor < text.length) {
    const sep = text.indexOf('://', cursor);
    if (sep < 0) return null;
    let schemeStart = sep;
    while (schemeStart > 0 && isSchemeChar(text.charCodeAt(schemeStart - 1))) {
      schemeStart -= 1;
    }
    while (schemeStart < sep && !isAsciiLetter(text.charCodeAt(schemeStart))) {
      schemeStart += 1;
    }
    if (schemeStart >= sep) {
      cursor = sep + 3;
      continue;
    }
    let userEnd = sep + 3;
    while (userEnd < text.length) {
      const c = text.charCodeAt(userEnd);
      if (c === 47 || c === 58 || c === 64 || isUrlWhitespace(c)) break;
      userEnd += 1;
    }
    if (userEnd === sep + 3 || userEnd >= text.length || text.charCodeAt(userEnd) !== 58) {
      cursor = sep + 3;
      continue;
    }
    const passStart = userEnd + 1;
    let passEnd = passStart;
    while (passEnd < text.length) {
      const c = text.charCodeAt(passEnd);
      if (c === 47 || c === 64 || isUrlWhitespace(c)) break;
      passEnd += 1;
    }
    if (passEnd - passStart < 8 || passEnd >= text.length || text.charCodeAt(passEnd) !== 64) {
      cursor = sep + 3;
      continue;
    }
    return {
      schemeStart,
      passStart,
      passEnd,
      end: passEnd + 1,
      password: text.slice(passStart, passEnd),
    };
  }
  return null;
}

export function containsSecretPattern(text) {
  if (typeof text !== 'string' || text.length === 0) return null;
  for (const p of SECRET_PATTERNS) {
    p.regex.lastIndex = 0;
    if (p.regex.test(text)) {
      p.regex.lastIndex = 0;
      return p.id;
    }
  }
  if (/-----END [A-Z0-9 ]*PRIVATE KEY-----/.test(text)) {
    return 'private-key';
  }
  if (/Authorization:\s*Bearer\s+[A-Za-z0-9._~+/-]{16,}=*/i.test(text)) {
    return 'bearer-token';
  }
  let pos = 0;
  while (pos < text.length) {
    const urlCredMatch = findNextUrlCredential(text, pos);
    if (!urlCredMatch) break;
    if (!PLACEHOLDER_RE.test(urlCredMatch.password)) {
      return 'url-credential';
    }
    pos = urlCredMatch.end;
  }
  return null;
}

const PEM_BEGIN_ANY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g;
const PEM_END_ANY_RE = /-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

function redactCompletePemBlocks(text) {
  if (!text.includes('-----BEGIN ') || !text.includes('-----END ')) return text;
  const parts = [];
  let cursor = 0;
  while (cursor < text.length) {
    PEM_BEGIN_ANY_RE.lastIndex = cursor;
    const beginMatch = PEM_BEGIN_ANY_RE.exec(text);
    if (!beginMatch) break;
    PEM_END_ANY_RE.lastIndex = beginMatch.index + beginMatch[0].length;
    const endMatch = PEM_END_ANY_RE.exec(text);
    if (!endMatch) break;
    parts.push(text.slice(cursor, beginMatch.index), '[REDACTED:private-key]');
    cursor = endMatch.index + endMatch[0].length;
  }
  if (parts.length === 0) return text;
  parts.push(text.slice(cursor));
  return parts.join('');
}

const PEM_HEADER_LINE_RE = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/;
const PEM_BODY_LINE_RE = /^(?:[A-Za-z0-9+/=]{16,}|(?:Proc-Type|DEK-Info):[^\r\n]*)$/;

function redactTruncatedPemBlocks(text) {
  if (!text.includes('-----BEGIN ')) return text;
  const lines = text.split(/\r?\n/);
  const out = [];
  let inTruncatedPem = false;
  for (const line of lines) {
    if (inTruncatedPem) {
      if (PEM_BODY_LINE_RE.test(line.trim())) {
        continue;
      }
      inTruncatedPem = false;
    }
    if (PEM_HEADER_LINE_RE.test(line)) {
      out.push(line.replace(PEM_HEADER_LINE_RE, '[REDACTED:private-key]'));
      inTruncatedPem = true;
    } else {
      out.push(line);
    }
  }
  return out.join('\n');
}

function redactUrlCredentials(text) {
  if (!text.includes('://')) return text;
  const parts = [];
  let cursor = 0;
  while (cursor < text.length) {
    const match = findNextUrlCredential(text, cursor);
    if (!match) break;
    parts.push(text.slice(cursor, match.passStart), '[REDACTED:url-credential]@');
    cursor = match.end;
  }
  if (parts.length === 0) return text;
  parts.push(text.slice(cursor));
  return parts.join('');
}

export function scrubString(text) {
  if (typeof text !== 'string' || text.length === 0) return text;
  let out = redactCompletePemBlocks(text);
  out = redactTruncatedPemBlocks(out);
  for (const p of SECRET_PATTERNS) {
    p.regex.lastIndex = 0;
    out = out.replace(p.regex, `[REDACTED:${p.id}]`);
  }
  out = out.replace(/-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED:private-key]');
  out = out.replace(
    /Authorization:\s*Bearer\s+[A-Za-z0-9._~+/-]{16,}=*/gi,
    'Authorization: Bearer [REDACTED:bearer-token]'
  );
  out = redactUrlCredentials(out);
  GENERIC_ASSIGN_RE.lastIndex = 0;
  out = out.replace(GENERIC_ASSIGN_RE, (full, lhs, quote, val) => {
    if (SENSITIVE_LHS_RE.test(lhs) && !PLACEHOLDER_RE.test(val) && shannonEntropy(val) >= 3.3) {
      return full.replace(val, '[REDACTED:high-entropy-secret]');
    }
    return full;
  });
  return out;
}

const PROTO_POLLUTE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function scrubDeep(value) {
  if (typeof value === 'string') return scrubString(value);
  if (Array.isArray(value)) return value.map((item) => scrubDeep(item));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (PROTO_POLLUTE_KEYS.has(k)) continue;
      const safeKey = scrubString(k);
      if (PROTO_POLLUTE_KEYS.has(safeKey)) continue;
      Object.defineProperty(out, safeKey, {
        value: scrubDeep(v),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }
  return value;
}

const SECRET_RULE_RE = /(?:^|\/|-|_)(?:hardcoded[-_]?secret|secret|credential|api[-_]?key|private[-_]?key)(?:$|\/|-|_)/i;
const PII_RULE_RE = /^pii\//i;

export function isSecretFinding(finding) {
  if (!finding || typeof finding !== 'object') return false;
  if (finding.category === 'secret') return true;
  if (finding.properties && finding.properties.kaira && finding.properties.kaira.category === 'secret') return true;
  if (typeof finding.ruleId === 'string' && (finding.ruleId.startsWith('secret/') || SECRET_RULE_RE.test(finding.ruleId))) {
    return true;
  }
  return false;
}

export function isPiiFinding(finding) {
  if (!finding || typeof finding !== 'object') return false;
  if (finding.category === 'pii') return true;
  if (finding.properties && finding.properties.kaira && finding.properties.kaira.category === 'pii') return true;
  if (typeof finding.ruleId === 'string' && PII_RULE_RE.test(finding.ruleId)) {
    return true;
  }
  return false;
}

export function isSecretExemptPath(relPath) {
  const filePath = String(relPath || '').replace(/\\/g, '/');
  return (
    filePath.startsWith('vendor/') ||
    filePath.startsWith('.kaira-audit/') ||
    filePath === '.kaira-audit.baseline.json' ||
    filePath === '.kaira-audit.waivers.json'
  );
}

export function formatRedactedSecretMessage(finding) {
  const ruleName = scrubString(String(finding.ruleName || finding.ruleId || 'secret'));
  const uri = scrubString(String(finding.path || 'unknown'));
  const line = finding.line || 1;
  if (finding.in_head === false && finding.commit_sha) {
    return `Potential ${ruleName} detected in Git history ${uri} (commit ${finding.commit_sha.slice(0, 12)}, content redacted)`;
  }
  return `Potential ${ruleName} detected in ${uri}:${line} (content redacted)`;
}

export function formatRedactedPiiMessage(finding) {
  const ruleName = scrubString(String(finding.ruleName || finding.ruleId || 'PII'));
  const uri = scrubString(String(finding.path || 'unknown'));
  const line = finding.line || 1;
  return `Potential ${ruleName} detected in ${uri}:${line} (content redacted)`;
}

function stripSensitiveFields(clean) {
  delete clean.contextRegion;
  delete clean.codeFlows;
  delete clean.fixes;
  delete clean.relatedLocations;
  delete clean.rawMatch;
  delete clean.trace;
  delete clean.conditions;
  delete clean.validationBlocker;
  delete clean.remediation;
  delete clean.rationale;
  delete clean.suggestedFix;
  delete clean.crossedBoundary;
  delete clean.impactedPrincipal;
  delete clean.llmMeta;
  return clean;
}

export function redactFinding(finding) {
  const secret = isSecretFinding(finding);
  const pii = !secret && isPiiFinding(finding);
  const safeLhs =
    typeof finding.assignmentLhs === 'string' && SAFE_LHS_RE.test(finding.assignmentLhs)
      ? finding.assignmentLhs
      : null;

  if (secret) {
    return stripSensitiveFields({
      ...finding,
      category: 'secret',
      in_head: finding.in_head !== undefined ? Boolean(finding.in_head) : true,
      blob_oid: finding.blob_oid || null,
      commit_sha: finding.commit_sha || null,
      enclosingSymbol: finding.enclosingSymbol || null,
      assignmentLhs: safeLhs,
      message: formatRedactedSecretMessage(finding),
      snippet: null,
    });
  }

  if (pii) {
    return stripSensitiveFields({
      ...finding,
      category: 'pii',
      in_head: finding.in_head !== undefined ? Boolean(finding.in_head) : true,
      blob_oid: null,
      commit_sha: null,
      enclosingSymbol: finding.enclosingSymbol || null,
      assignmentLhs: safeLhs,
      message: formatRedactedPiiMessage(finding),
      snippet: null,
    });
  }

  let snippet = null;
  if (typeof finding.snippet === 'string' && finding.snippet.trim().length > 0) {
    const singleLine = finding.snippet.split(/\r?\n/)[0].trim();
    const scrubbed = scrubString(singleLine);
    snippet = scrubbed.length > MAX_SNIPPET_CHARS ? scrubbed.slice(0, MAX_SNIPPET_CHARS) : scrubbed;
  }

  return {
    ...finding,
    message: scrubString(finding.message || ''),
    snippet,
    ...(Array.isArray(finding.trace) ? { trace: scrubDeep(finding.trace) } : {}),
    ...(Array.isArray(finding.conditions) ? { conditions: scrubDeep(finding.conditions) } : {}),
    ...(finding.validationBlocker ? { validationBlocker: scrubDeep(finding.validationBlocker) } : {}),
    ...(finding.remediation !== undefined ? { remediation: scrubString(String(finding.remediation)) } : {}),
    ...(finding.crossedBoundary !== undefined ? { crossedBoundary: scrubString(String(finding.crossedBoundary)) } : {}),
    ...(finding.impactedPrincipal !== undefined ? { impactedPrincipal: scrubString(String(finding.impactedPrincipal)) } : {}),
  };
}

function hasMixedSecretCharset(val) {
  let classes = 0;
  if (/[a-z]/.test(val)) classes += 1;
  if (/[A-Z]/.test(val)) classes += 1;
  if (/[0-9]/.test(val)) classes += 1;
  if (/[+/=_]/.test(val)) classes += 1;
  return classes >= 2 && !/^[a-z-]+$/.test(val);
}

export function matchSecretPatternsOnLine(line) {
  if (typeof line !== 'string' || line.length === 0) return [];
  const matches = [];
  for (const pattern of SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    let m;
    while ((m = pattern.regex.exec(line)) !== null) {
      if (m[0].length === 0) {
        pattern.regex.lastIndex += 1;
        continue;
      }
      if (pattern.id === 'private-key' && /placeholder\s*[:=]/i.test(line)) {
        continue;
      }
      matches.push({
        ruleId: `secret/${pattern.id}`,
        ruleName: pattern.name,
        value: m[0],
        column: m.index + 1,
      });
    }
    pattern.regex.lastIndex = 0;
  }
  return matches;
}

export function scanWorkingTreeSecrets(files) {
  const findings = [];
  for (const file of files || []) {
    if (!file || typeof file.content !== 'string' || !file.content) continue;
    const filePath = String(file.path || '').replace(/\\/g, '/');
    if (isSecretExemptPath(filePath)) {
      continue;
    }

    const lines = file.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;
      const lhs = extractAssignmentLhs(line);
      const enclosingSymbol = resolveEnclosingSymbol(file.functions, lineNum);
      const lineMatches = matchSecretPatternsOnLine(line);
      const matchedOnLine = lineMatches.length > 0;

      for (const hit of lineMatches) {
        findings.push(
          redactFinding({
            adapterId: 'secrets',
            ruleId: hit.ruleId,
            ruleName: hit.ruleName,
            category: 'secret',
            level: 'error',
            path: filePath,
            line: lineNum,
            column: hit.column,
            in_head: true,
            blob_oid: null,
            commit_sha: null,
            enclosingSymbol,
            assignmentLhs: lhs,
            snippet: null,
          })
        );
      }

      if (!matchedOnLine && !isTestFile(filePath)) {
        GENERIC_ASSIGN_RE.lastIndex = 0;
        let gm;
        while ((gm = GENERIC_ASSIGN_RE.exec(line)) !== null) {
          const [, assignLhs, , val] = gm;
          if (
            SENSITIVE_LHS_RE.test(assignLhs) &&
            !PLACEHOLDER_RE.test(val) &&
            hasMixedSecretCharset(val) &&
            shannonEntropy(val) >= 3.3
          ) {
            findings.push(
              redactFinding({
                adapterId: 'secrets',
                ruleId: 'secret/high-entropy-assignment',
                ruleName: 'High-Entropy Secret Assignment',
                category: 'secret',
                level: 'error',
                path: filePath,
                line: lineNum,
                column: gm.index + 1,
                in_head: true,
                blob_oid: null,
                commit_sha: null,
                enclosingSymbol,
                assignmentLhs: SAFE_LHS_RE.test(assignLhs) ? assignLhs : null,
                snippet: null,
              })
            );
          }
        }
        GENERIC_ASSIGN_RE.lastIndex = 0;
      }
    }
  }
  return findings;
}

function walkAssertNoRawSecrets(value, pathLabel, contextLabel) {
  if (typeof value === 'string') {
    const hit = containsSecretPattern(value);
    if (hit) {
      throw new PreWriteLeakGuardError(
        `Pre-write leak guard aborted ${contextLabel}: unredacted secret pattern (${hit}) detected at ${pathLabel}`
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      walkAssertNoRawSecrets(value[i], `${pathLabel}[${i}]`, contextLabel);
    }
    return;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      const keyHit = containsSecretPattern(k);
      if (keyHit) {
        throw new PreWriteLeakGuardError(
          `Pre-write leak guard aborted ${contextLabel}: unredacted secret pattern (${keyHit}) detected in key at ${pathLabel}`
        );
      }
      walkAssertNoRawSecrets(v, `${pathLabel}.${k}`, contextLabel);
    }
  }
}

export function assertSecretSafePayload(payload, contextLabel = 'artifact') {
  if (payload && Array.isArray(payload.runs)) {
    for (let r = 0; r < payload.runs.length; r++) {
      const results = payload.runs[r]?.results || [];
      for (let i = 0; i < results.length; i++) {
        const res = results[i];
        const evidenceOnly = isSecretFinding(res) || isPiiFinding(res);
        if (!evidenceOnly) continue;
        const kindLabel = isPiiFinding(res) ? 'PII' : 'secret';

        if (Array.isArray(res.fixes) && res.fixes.length > 0) {
          throw new PreWriteLeakGuardError(
            `Pre-write leak guard aborted ${contextLabel}: ${kindLabel} result runs[${r}].results[${i}] contains fixes`
          );
        }
        for (const loc of res.locations || []) {
          const pl = loc?.physicalLocation;
          if (pl?.region?.snippet || pl?.contextRegion) {
            throw new PreWriteLeakGuardError(
              `Pre-write leak guard aborted ${contextLabel}: ${kindLabel} result runs[${r}].results[${i}] retains region snippet or contextRegion`
            );
          }
        }
        for (const loc of res.relatedLocations || []) {
          const pl = loc?.physicalLocation;
          if (pl?.region?.snippet || pl?.contextRegion) {
            throw new PreWriteLeakGuardError(
              `Pre-write leak guard aborted ${contextLabel}: ${kindLabel} result runs[${r}].results[${i}] retains relatedLocations snippet or contextRegion`
            );
          }
        }
        for (const cf of res.codeFlows || []) {
          for (const tf of cf?.threadFlows || []) {
            for (const tfl of tf?.locations || []) {
              const pl = tfl?.location?.physicalLocation;
              if (pl?.region?.snippet || pl?.contextRegion) {
                throw new PreWriteLeakGuardError(
                  `Pre-write leak guard aborted ${contextLabel}: ${kindLabel} result runs[${r}].results[${i}] retains codeFlows snippet or contextRegion`
                );
              }
            }
          }
        }
      }
    }
  }

  walkAssertNoRawSecrets(payload, '$', contextLabel);
}
