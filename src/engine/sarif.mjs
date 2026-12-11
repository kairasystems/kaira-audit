import { assertSecretSafePayload, isPiiFinding, isSecretFinding, scrubDeep, scrubString } from './redaction.mjs';
import { PRIORITY_MODEL, PRIORITY_TRANSPARENCY_LABEL } from './scoring.mjs';

export const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';

function buildSarifCodeFlows(trace) {
  return [
    {
      message: { text: trace.map((s) => s.kind).join(' -> ') },
      threadFlows: [
        {
          locations: trace.map((step, i) => ({
            nestingLevel: 0,
            executionOrder: i + 1,
            kinds: [step.kind],
            location: {
              physicalLocation: {
                artifactLocation: { uri: String(step.file || '').replace(/\\/g, '/') },
                region: {
                  startLine: Number.isInteger(step.line) && step.line > 0 ? step.line : 1,
                },
              },
              message: { text: step.description || step.scope || step.kind },
            },
            properties: {
              kaira: {
                kind: step.kind,
                ...(step.scope ? { scope: step.scope } : {}),
              },
            },
          })),
        },
      ],
    },
  ];
}

function buildResult(finding) {
  const evidenceOnly = isSecretFinding(finding) || isPiiFinding(finding);
  const uri = String(finding.path || '').replace(/\\/g, '/');
  const region = {
    startLine: Number.isInteger(finding.line) && finding.line > 0 ? finding.line : 1,
  };
  if (Number.isInteger(finding.column) && finding.column > 0) {
    region.startColumn = finding.column;
  }
  if (!evidenceOnly && typeof finding.snippet === 'string' && finding.snippet.length > 0) {
    region.snippet = { text: finding.snippet };
  }

  const scoring = finding.scoring || {
    rank: 0,
    priorityModel: PRIORITY_MODEL,
    priorityScore: 0,
    priorityTier: 'low',
    blastRadius: {
      score: 0,
      tier: 'low',
      directDependents: 0,
      transitiveDependents: 0,
      testDependents: 0,
      relativeFanInPct: 0,
      fnsUsed: 0,
      graphMapped: false,
    },
    exposureCues: [],
  };

  const result = {
    ruleId: finding.ruleId || 'unknown',
    level: finding.level || 'warning',
    rank: scoring.priorityScore,
    message: {
      text: finding.message || '',
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri },
          region,
        },
      },
    ],
    partialFingerprints: {
      'kaira/v1': finding.fingerprint || '',
    },
    properties: {
      kaira: {
        category: finding.category || 'security',
        in_head: finding.in_head !== undefined ? Boolean(finding.in_head) : true,
        blob_oid: finding.blob_oid || null,
        commit_sha: finding.commit_sha || null,
        ...(finding.occurrencesInHistory !== undefined
          ? { occurrencesInHistory: finding.occurrencesInHistory }
          : {}),
        enclosingSymbol: finding.enclosingSymbol || null,
        assignmentLhs: finding.assignmentLhs || null,
        advisory: Boolean(finding.advisory),
        priorityModel: scoring.priorityModel,
        priorityScore: scoring.priorityScore,
        priorityTier: scoring.priorityTier,
        blastRadius: scoring.blastRadius,
        exposureCues: scoring.exposureCues,
        ...(finding.confidence !== undefined ? { confidence: finding.confidence } : {}),
        ...(finding.grounding !== undefined ? { grounding: finding.grounding } : {}),
        ...(!evidenceOnly && finding.rationale !== undefined ? { rationale: finding.rationale } : {}),
        ...(!evidenceOnly && finding.suggestedFix !== undefined ? { suggestedFix: finding.suggestedFix } : {}),
        ...(finding.verdict !== undefined ? { verdict: finding.verdict } : {}),
        ...(!evidenceOnly && Array.isArray(finding.trace) && finding.trace.length > 0 ? { trace: finding.trace } : {}),
        ...(!evidenceOnly && Array.isArray(finding.conditions) && finding.conditions.length > 0
          ? { conditions: finding.conditions }
          : {}),
        ...(!evidenceOnly && finding.validationBlocker !== undefined ? { validationBlocker: finding.validationBlocker } : {}),
        ...(!evidenceOnly && finding.remediation !== undefined ? { remediation: finding.remediation } : {}),
        ...(!evidenceOnly && finding.crossedBoundary !== undefined ? { crossedBoundary: finding.crossedBoundary } : {}),
        ...(!evidenceOnly && finding.impactedPrincipal !== undefined
          ? { impactedPrincipal: finding.impactedPrincipal }
          : {}),
        ...(!evidenceOnly && finding.llmMeta !== undefined ? { llmMeta: finding.llmMeta } : {}),
        ...(finding.expiredWaiver ? { expiredWaiver: finding.expiredWaiver } : {}),
      },
    },
  };

  if (!evidenceOnly && Array.isArray(finding.trace) && finding.trace.length > 0) {
    result.codeFlows = buildSarifCodeFlows(finding.trace);
  }
  if (finding.baselineState) {
    result.baselineState = finding.baselineState;
  }
  if (Array.isArray(finding.suppressions) && finding.suppressions.length > 0) {
    result.suppressions = finding.suppressions;
  }

  return scrubDeep(result);
}

export function buildSarifLog({ runs = [], toolVersion = '1.0.1' } = {}) {
  const sarifRuns = runs.map((runSpec) => {
    const ruleMap = new Map();
    for (const f of runSpec.findings || []) {
      const safeRuleId = scrubString(String(f.ruleId || ''));
      if (safeRuleId && !ruleMap.has(safeRuleId)) {
        ruleMap.set(safeRuleId, {
          id: safeRuleId,
          name: scrubString(String(f.ruleName || safeRuleId)),
        });
      }
    }

    const notifications = scrubDeep(runSpec.notifications || []).map((n) => ({
      level: n.level || 'note',
      message: { text: n.message || '' },
    }));

    return {
      tool: {
        driver: {
          name: runSpec.toolName || `kaira-audit/${runSpec.adapterId}`,
          version: toolVersion,
          rules: Array.from(ruleMap.values()),
          properties: {
            kaira: {
              adapterId: runSpec.adapterId,
              priorityModel: PRIORITY_MODEL,
              priorityLabel: PRIORITY_TRANSPARENCY_LABEL,
            },
          },
        },
      },
      invocations: [
        {
          executionSuccessful: runSpec.executionSuccessful !== false,
          toolExecutionNotifications: notifications,
        },
      ],
      results: (runSpec.findings || []).map(buildResult),
    };
  });

  const log = {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: sarifRuns,
  };

  assertSecretSafePayload(log, 'findings.sarif.json');
  return log;
}
