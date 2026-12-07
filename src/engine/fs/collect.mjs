import fs from 'node:fs';
import path from 'node:path';
import { matchesExcludePattern } from './exclude.mjs';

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
  'bin',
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
    if (entry.name.startsWith('.git')) continue;
    if (DEFAULT_IGNORES.has(entry.name.toLowerCase())) continue;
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
  const files = [];
  walk(repoRoot, repoRoot, files, {
    excludePatterns: options.excludePatterns || [],
    isIncluded: options.isIncluded || null,
    isCode: options.isCode || null,
  });
  files.sort((a, b) => a.path.localeCompare(b.path));
  return files;
}

export async function buildAnalyzed(repoRoot, parser, excludePatterns) {
  const files = collectRepoFiles(repoRoot, {
    excludePatterns: excludePatterns || [],
    isIncluded: (name) => parser.isIncluded(name),
    isCode: (name) => parser.isCode(name),
  });

  const analyzed = [];
  const allFns = [];
  for (const file of files) {
    const layer = parser.detectLayer(file.path);
    if (parser.isOversized(file.size)) {
      analyzed.push({
        path: file.path,
        name: file.name,
        folder: file.folder,
        content: '',
        functions: [],
        lines: 0,
        layer,
        churn: 0,
        isCode: file.isCode,
        size: file.size,
        analysisSkipped: 'oversized',
        parserProvenance: 'skipped:size-limit',
      });
      continue;
    }
    let content;
    try {
      content = fs.readFileSync(file.fullPath, 'utf8');
    } catch {
      continue;
    }
    const isContainer = parser.isScriptContainer(file.path);
    const actualIsCode =
      file.isCode !== false && (!isContainer || parser.hasEmbeddedCode(content, file.path));
    const functions = actualIsCode ? parser.extract(content, file.path) : [];
    analyzed.push({
      path: file.path,
      name: file.name,
      folder: file.folder,
      content,
      functions,
      lines: content ? content.split('\n').length : 0,
      layer,
      churn: 0,
      isCode: actualIsCode,
    });
    if (actualIsCode) {
      for (const fn of functions) {
        allFns.push(Object.assign({}, fn, { folder: file.folder, layer }));
      }
    }
  }
  return { analyzed, allFns };
}
