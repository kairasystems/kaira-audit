import fs from 'node:fs';
import path from 'node:path';
import { compileExcludePatterns, matchesExcludePattern } from './exclude.mjs';

export const AGENT_HIDDEN_DIRS = new Set([
  '.claude',
  '.codex',
  '.gemini',
  '.cursor',
  '.github',
  '.githooks',
  '.husky',
]);

export const DEFAULT_IGNORES = new Set([
  '.git',
  '.kaira-audit',
  'node_modules',
  'vendor',
  '.next',
  '.nuxt',
  'dist',
  'build',
  'out',
  'coverage',
  '.cache',
  '.parcel-cache',
  '.turbo',
  '.vercel',
  '.local',
  '.artifacts',
  '.playwright-cli',
  'playwright-report',
  'test-results',
  '.claude',
  '.codex',
  '.idea',
  '.vscode',
  '.pnpm-store',
  '.yarn',
  'tmp',
  'temp',
  '__pycache__',
  '.venv',
  'venv',
  'target',
  'obj',
]);

function walk(root, current, files, options) {
  let entries;
  try {
    entries = fs.readdirSync(current, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    const lowerName = entry.name.toLowerCase();
    if (options.includeHiddenAgentDirs) {
      if (lowerName === '.git') continue;
      if (DEFAULT_IGNORES.has(lowerName) && !AGENT_HIDDEN_DIRS.has(lowerName)) continue;
    } else {
      if (entry.name.startsWith('.git')) continue;
      if (DEFAULT_IGNORES.has(lowerName)) continue;
    }
    const full = path.join(current, entry.name);
    const repoPath = path.relative(root, full).split(path.sep).join('/');
    if (matchesExcludePattern(options.excludePatterns, repoPath, entry.name)) continue;
    if (entry.isDirectory()) {
      walk(root, full, files, options);
      continue;
    }
    if (!entry.isFile()) continue;
    if (options.isIncluded && !options.isIncluded(entry.name)) continue;
    let size = 0;
    try {
      size = fs.statSync(full).size;
    } catch {
      size = 0;
    }
    files.push({
      fullPath: full,
      path: repoPath,
      name: path.basename(repoPath),
      folder: repoPath.includes('/') ? repoPath.slice(0, repoPath.lastIndexOf('/')) : 'root',
      isCode: options.isCode ? options.isCode(entry.name) : true,
      size,
    });
  }
}

export function collectRepoFiles(repoRoot, options = {}) {
  const rawExcludes = Array.isArray(options.excludePatterns) ? options.excludePatterns : [];
  const compiledExcludes = [];
  for (const item of rawExcludes) {
    if (typeof item === 'string') {
      compiledExcludes.push(...compileExcludePatterns([item]));
    } else if (item && typeof item === 'object') {
      compiledExcludes.push(item);
    }
  }
  const files = [];
  walk(repoRoot, repoRoot, files, {
    excludePatterns: compiledExcludes,
    isIncluded: options.isIncluded || null,
    isCode: options.isCode || null,
    includeHiddenAgentDirs: Boolean(options.includeHiddenAgentDirs),
  });
  files.sort((a, b) => a.path.localeCompare(b.path));
  return files;
}
