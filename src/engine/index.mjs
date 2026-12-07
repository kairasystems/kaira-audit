export const ENGINE_VERSION = '0.1.0';

export { runDoctor, findBinaryOnPath } from './doctor.mjs';
export {
  normalizeExcludePath,
  parseExcludePatterns,
  globMatches,
  compileExcludePatterns,
  matchesExcludePattern,
} from './fs/exclude.mjs';
export { DEFAULT_IGNORES, collectRepoFiles, buildAnalyzed } from './fs/collect.mjs';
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
