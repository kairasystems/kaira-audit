export const ENGINE_VERSION = '1.1.0';

export function getCapabilitiesPayload(version = ENGINE_VERSION) {
  return {
    protocol: 'kaira-spoke/v1',
    tool: 'kaira-audit',
    version,
    ownedCategories: [
      'graph-ast',
      'secrets',
      'unicode-smuggle',
      'agent-surface',
      'pii-hygiene',
      'git-forensics',
      'sast-sca-external',
      'sarif-workbench',
    ],
    formats: ['sarif', 'json', 'markdown', 'junit'],
    subcommands: ['scan', 'view', 'baseline', 'ci', 'doctor'],
  };
}

export { runDoctor, findBinaryOnPath } from './doctor.mjs';
export {
  normalizeExcludePath,
  parseExcludePatterns,
  globMatches,
  compileExcludePatterns,
  matchesExcludePattern,
} from './fs/exclude.mjs';
export { DEFAULT_IGNORES, AGENT_HIDDEN_DIRS, collectRepoFiles } from './fs/collect.mjs';
export {
  CONFIG_JSON_LIMITS,
  ARTIFACT_JSON_LIMITS,
  JsonSafetyError,
  escapeDiagnosticText,
  isWindowsReservedDeviceName,
  assertSafeIdentifier,
  decodeUtf8Fatal,
  preflightJsonText,
  parseJsonSafe,
  readJsonFileSafe,
  readJsonFileSafeSync,
} from './json-safety.mjs';
export {
  initTreeSitter,
  parseFile,
  extractFunctions,
  extractImports,
  buildFunctionNameIndex,
  findCalls,
  stripCommentsAndPreserveLines,
  isTestFile,
  isVBA,
  isCode,
  isIncluded,
  isOversized,
} from './graph/parsers.mjs';
export {
  findStronglyConnectedComponents,
  calcBlast,
  calcHealth,
} from './graph/metrics.mjs';
export { detectArchetypes, resolveFileArchetypes } from './graph/archetypes.mjs';
export { detectSecurity, detectPatterns } from './graph/security-rules.mjs';
export {
  detectLayer,
  detectLayerViolations,
  analyzeFiles,
  analyzeRepository,
} from './graph/analyzer.mjs';
export { graphAstAdapter } from './adapters/graph-ast.mjs';
export { unicodeSmuggleAdapter, scanUnicodeSmuggling } from './adapters/unicode-smuggle.mjs';
export { agentSurfaceAdapter, isAgentSurfacePath, scanAgentSurfaceFiles } from './adapters/agent-surface.mjs';
export {
  SPDX_SNAPSHOT_META,
  hygieneComplianceAdapter,
  isValidIban,
  isValidLuhn,
  scanHygieneCompliance,
} from './adapters/hygiene-compliance.mjs';
export { discoverFloorGuardSpoke, floorGuardAdapter } from './adapters/floor-guard.mjs';
export {
  discoverExternalSarifFiles,
  loadExternalSarifReports,
  mergeExternalSarifIntoBundle,
} from './external-sarif.mjs';
export { gitForensicsAdapter } from './adapters/git-forensics.mjs';
export { gitleaksAdapter, deduplicateGitleaksFindings } from './adapters/gitleaks.mjs';
export { banditAdapter } from './adapters/bandit.mjs';
export {
  LLM_CACHE_SCHEMA_VERSION,
  DEFAULT_CACHE_TTL_DAYS,
  computeLlmCacheKey,
  readLlmCache,
  writeLlmCache,
} from './llm-cache.mjs';
export {
  SECOND_OPINION_TOOL_ID,
  MAX_LLM_FINDINGS,
  DEFAULT_MAX_LLM_CALLS,
  MAX_LLM_CALLS_CEILING,
  DEFAULT_HUNTER_PRESET,
  DEFAULT_VERIFIER_PRESET,
  DEFAULT_VERIFIER_BATCH_SIZE,
  LLM_RULE_TAXONOMY,
  TRACE_STEP_KINDS,
  CONDITION_KINDS,
  VERIFICATION_VERDICTS,
  isPreSendDeniedPath,
  resolveDefaultVerifierPreset,
  resolveVerifierEffort,
  assembleScrubbedContextPacket,
  parseAndGroundLlmResponse,
  buildVerifierPacket,
  parseVerifierResponse,
  invokeIsolatedSecondOpinion,
  discoverSecondOpinionBin,
  runSecondOpinionAdapter,
} from './adapters/second-opinion.mjs';
export {
  PreWriteLeakGuardError,
  SECRET_PATTERNS,
  containsSecretPattern,
  scrubString,
  scrubDeep,
  isSecretFinding,
  isPiiFinding,
  formatRedactedPiiMessage,
  redactFinding,
  scanWorkingTreeSecrets,
  assertSecretSafePayload,
} from './redaction.mjs';
export { computeKairaFingerprint, assignFingerprints, normalizeWhitespace } from './fingerprints.mjs';
export {
  PRIORITY_MODEL,
  PRIORITY_TRANSPARENCY_LABEL,
  detectExposureCues,
  scoreFinding,
} from './scoring.mjs';
export { SARIF_SCHEMA, SARIF_VERSION, buildSarifLog } from './sarif.mjs';
export { renderMarkdownReport, writeMarkdownReport } from './reporters/markdown.mjs';
export { escapeXml, renderJunitReport, writeJunitReport } from './reporters/junit.mjs';
export { CiInitError, detectCiPlatform, renderWorkflowYaml, runCiInit } from './ci-init.mjs';
export { BUNDLE_SCHEMA_VERSION, writeAuditBundle } from './bundle.mjs';
export {
  ATTACK_PACK_IDS,
  ATTACK_PACKS,
  ATTACK_PACK_BY_ID,
  selectApplicableAttackPacks,
} from './attack-packs/catalog.mjs';
export {
  ATTACK_PACK_CHECKLISTS,
  buildArchetypeAttackChecklist,
} from './attack-packs/checklists.mjs';
export {
  LEDGER_SCHEMA_VERSION,
  COVERAGE_STATUSES,
  EVIDENCE_KINDS,
  PRIOR_STATUSES,
  COMPLETENESS_VALUES,
  LedgerValidationError,
  validateCoverageLedger,
  assertValidCoverageLedger,
  parseAndValidateCoverageLedger,
  readCoverageLedgerFile,
} from './ledger-validator.mjs';
export {
  hashFileSha256,
  computeStartingPathHashes,
  buildCoverageLedger,
} from './coverage-ledger.mjs';
export {
  DEFAULT_BASELINE_FILE,
  DEFAULT_WAIVERS_FILE,
  BaselineConfigError,
  loadBaseline,
  loadWaivers,
  applyBaselineAndWaivers,
  evaluatePolicy,
  buildBaselineDocument,
  writeBaselineFile,
  getBaselineStatus,
} from './ratchet.mjs';
export {
  DEFAULT_CONFIG_FILE,
  KAIRA_CONFIG_FILE,
  KAIRA_IGNORE_FILE,
  ConfigValidationError,
  loadKairaIgnorePatterns,
  loadRepoConfig,
} from './config.mjs';
export {
  EXTERNAL_ADAPTERS,
  HARDENED_GIT_PREFIX,
  HARDENED_GIT_ENV,
  buildScrubbedEnv,
  spawnStreamingCommand,
  spawnHardenedGit,
  runExternalCommand,
  selectAdapters,
  runAudit,
} from './runner.mjs';
