import { createHash } from 'node:crypto';
import { SAFE_LHS_RE, isSecretFinding } from './redaction.mjs';

export function normalizeWhitespace(text) {
  return String(text || '').replace(/\s+/g, ' ').trim();
}

function normalizeUri(uri) {
  return String(uri || '').replace(/\\/g, '/').replace(/^\/+/, '');
}

function buildStructuralKeyParts(finding) {
  const toolId = String(finding.adapterId || finding.toolId || 'kaira-audit');
  const ruleId = String(finding.ruleId || 'unknown');
  const uri = normalizeUri(finding.path || finding.uri || '');
  const secret = isSecretFinding(finding);

  if (secret && finding.blob_oid) {
    return {
      mode: 'git-secret',
      parts: [toolId, ruleId, uri, String(finding.blob_oid)],
    };
  }
  if (secret) {
    const scope = finding.enclosingSymbol || '<file>';
    const safeLhs =
      typeof finding.assignmentLhs === 'string' && SAFE_LHS_RE.test(finding.assignmentLhs)
        ? finding.assignmentLhs
        : '';
    return {
      mode: 'working-secret',
      parts: [toolId, ruleId, uri, scope, safeLhs],
    };
  }
  const scope = finding.enclosingSymbol || '<file>';
  const anchor = normalizeWhitespace(finding.anchorLine || finding.snippet || finding.message || '');
  return {
    mode: 'non-secret',
    parts: [toolId, ruleId, uri, scope, anchor],
  };
}

export function computeKairaFingerprint(finding, occurrenceIndex = 0) {
  const { parts } = buildStructuralKeyParts(finding);
  const preimage = [...parts, String(occurrenceIndex)].join('\0');
  return createHash('sha256').update(preimage).digest('hex');
}

export function assignFingerprints(findings) {
  const counters = new Map();
  return (findings || []).map((finding) => {
    const extFp =
      typeof finding.externalFingerprint === 'string' && /^[a-f0-9]{32,64}$/.test(finding.externalFingerprint.trim())
        ? finding.externalFingerprint.trim()
        : null;
    if (extFp) {
      return {
        ...finding,
        occurrenceIndex: 0,
        fingerprint: extFp,
        partialFingerprints: {
          ...(finding.partialFingerprints || {}),
          'kaira/v1': extFp,
        },
      };
    }
    const { parts } = buildStructuralKeyParts(finding);
    const scopeKey = parts.join('\0');
    const occ = counters.get(scopeKey) || 0;
    counters.set(scopeKey, occ + 1);
    const hash = createHash('sha256')
      .update([...parts, String(occ)].join('\0'))
      .digest('hex');
    return {
      ...finding,
      occurrenceIndex: occ,
      fingerprint: hash,
      partialFingerprints: {
        ...(finding.partialFingerprints || {}),
        'kaira/v1': hash,
      },
    };
  });
}
