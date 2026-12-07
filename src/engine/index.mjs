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
