import { isTestFile } from './graph/parsers.mjs';
import { isSecretFinding } from './redaction.mjs';

export const PRIORITY_MODEL = 'structural-blast-v1';
export const PRIORITY_TRANSPARENCY_LABEL =
  'Structural Blast-Radius Priority (graph fan-in & surface cues — not runtime taint/exploitability)';

const BASE_BAND = Object.assign(Object.create(null), {
  error: 60,
  warning: 35,
  note: 15,
  none: 15,
});

const ENTRYPOINT_PATH_RE = /(?:^|\/)(?:routes?|controllers?|api|endpoints?|handlers?|cli|bin)\//i;
const SENSITIVE_DOMAIN_RE =
  /(?:auth|crypto|session|token|secret|password|permission|rbac|sql|query|db)/i;
const DOC_OR_FIXTURE_RE = /(?:^|\/)(?:fixtures?|docs?|examples?)\/|\.(?:md|markdown|txt)$/i;

const UNMAPPED_BLAST = {
  score: 0,
  tier: 'low',
  directDependents: 0,
  transitiveDependents: 0,
  testDependents: 0,
  relativeFanInPct: 0,
  fnsUsed: 0,
  graphMapped: false,
};

export function detectExposureCues(finding, context = {}) {
  const cues = [];
  const uri = String(finding.path || '').replace(/\\/g, '/');
  const secret = isSecretFinding(finding);
  const inHeadSecret = secret && finding.in_head !== false;
  const isTestOrDoc = !secret && (isTestFile(uri) || DOC_OR_FIXTURE_RE.test(uri));

  if (inHeadSecret) {
    cues.push('in_head_secret');
  }
  const entrypoints = context.entrypoints;
  if (
    ENTRYPOINT_PATH_RE.test(uri) ||
    (entrypoints && typeof entrypoints.has === 'function' && entrypoints.has(uri))
  ) {
    cues.push('entrypoint_surface');
  }
  if (
    SENSITIVE_DOMAIN_RE.test(uri) ||
    (typeof finding.enclosingSymbol === 'string' && SENSITIVE_DOMAIN_RE.test(finding.enclosingSymbol))
  ) {
    cues.push('sensitive_domain');
  }
  if (isTestOrDoc) {
    cues.push('test_or_fixture_dampened');
  }
  if (
    finding.adapterId === 'agent-surface' ||
    (Array.isArray(finding.surfaceCues) && finding.surfaceCues.includes('ai-agent'))
  ) {
    cues.push('ai-agent');
  }

  return { cues, inHeadSecret, isTestOrDoc };
}

export function scoreFinding(finding, blastByFile = {}, context = {}) {
  const uri = String(finding.path || '').replace(/\\/g, '/');
  const rawBlast =
    finding.in_head === false
      ? UNMAPPED_BLAST
      : blastByFile && blastByFile[uri]
        ? blastByFile[uri]
        : UNMAPPED_BLAST;
  const blastRadius = {
    score: Number.isFinite(rawBlast.score) ? rawBlast.score : 0,
    tier: rawBlast.tier || 'low',
    directDependents: rawBlast.directDependents || 0,
    transitiveDependents: rawBlast.transitiveDependents || 0,
    testDependents: rawBlast.testDependents || 0,
    relativeFanInPct: rawBlast.relativeFanInPct || 0,
    fnsUsed: rawBlast.fnsUsed || 0,
    graphMapped: Boolean(rawBlast.graphMapped),
  };

  const { cues, inHeadSecret, isTestOrDoc } = detectExposureCues(finding, context);
  const base = BASE_BAND[finding.level || 'warning'] ?? BASE_BAND.warning;
  const blastLift = isTestOrDoc ? 0 : Math.round(25 * (blastRadius.score / 100));

  let boost = 0;
  if (cues.includes('in_head_secret')) boost += 15;
  if (cues.includes('entrypoint_surface')) boost += 8;
  if (cues.includes('sensitive_domain')) boost += 7;
  const exposureBoost = Math.min(15, boost);
  const dampener = isTestOrDoc ? 10 : 0;

  let priorityScore = base + blastLift + exposureBoost - dampener;
  if (inHeadSecret) {
    priorityScore = Math.max(85, Math.min(100, priorityScore));
  } else if (isTestOrDoc) {
    priorityScore = Math.max(5, Math.min(100, priorityScore));
  } else {
    priorityScore = Math.max(0, Math.min(100, priorityScore));
  }

  let priorityTier = 'low';
  if (priorityScore >= 80) priorityTier = 'critical';
  else if (priorityScore >= 60) priorityTier = 'high';
  else if (priorityScore >= 35) priorityTier = 'medium';

  return {
    rank: priorityScore,
    priorityModel: PRIORITY_MODEL,
    priorityScore,
    priorityTier,
    blastRadius,
    exposureCues: cues,
  };
}
