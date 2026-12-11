import fs from 'node:fs';
import { basename, posix } from 'node:path';
import { collectRepoFiles } from '../fs/collect.mjs';
import { detectArchetypes } from './archetypes.mjs';
import { buildBlastIndex, calcBlast, calcHealth, findStronglyConnectedComponents } from './metrics.mjs';
import { isCode, isIncluded, isOversized, isTestFile, parseFile } from './parsers.mjs';
import { detectPatterns, detectSecurity } from './security-rules.mjs';

const LAYER_ORDER = Object.assign(Object.create(null), {
  presentation: 0,
  ui: 0,
  component: 0,
  components: 0,
  page: 0,
  view: 0,
  feature: 1,
  service: 2,
  services: 2,
  api: 2,
  data: 3,
  model: 3,
  util: 4,
  utils: 4,
  helper: 4,
  lib: 4,
  core: 4,
  config: 5,
  test: 6,
  modules: 5,
  forms: 0,
  classes: 3,
});

export function detectLayer(filePath) {
  const normalized = String(filePath || '').replace(/\\/g, '/').replace(/^\/+/, '');
  if (isTestFile(normalized)) return 'test';
  const l = '/' + normalized.toLowerCase();
  if (l.includes('/ui/') || l.includes('/views/') || l.includes('/pages/') || l.includes('/templates/') || l.includes('/static/')) return 'ui';
  if (l.includes('/component')) return 'components';
  if (l.includes('/service') || l.includes('/api/') || l.includes('/controller') || l.includes('/endpoint') || l.includes('/router')) return 'services';
  if (l.includes('/middleware') || l.includes('/handler') || l.includes('/signal')) return 'services';
  if (l.includes('/util') || l.includes('/helper') || l.includes('/lib/') || l.includes('/common/')) return 'utils';
  if (l.includes('/data') || l.includes('/model') || l.includes('/store') || l.includes('/schema') || l.includes('/serializer')) return 'data';
  if (l.includes('/migration') || l.includes('/fixtures/')) return 'data';
  if (l.includes('/task') || l.includes('/worker') || l.includes('/celery') || l.includes('/job')) return 'services';
  if (l.includes('/config') || l.includes('/settings') || /settings\.py$/.test(l)) return 'config';
  if (l.includes('/modules/') || l.includes('/bas/')) return 'modules';
  if (l.includes('/forms/') || l.includes('/userforms/')) return 'ui';
  if (l.includes('/classes/')) return 'data';
  if (l.includes('/standard/')) return 'utils';
  return 'unclassified';
}

export function detectLayerViolations(files, connections) {
  const violations = [];
  const fileByPath = new Map();
  for (const f of files || []) {
    if (f && f.path) fileByPath.set(f.path, f);
  }

  for (const c of connections || []) {
    const importedFile = fileByPath.get(c.source);
    const importerFile = fileByPath.get(c.target);
    if (!importedFile || !importerFile) continue;

    const importedLayer = (importedFile.layer || '').toLowerCase();
    const importerLayer = (importerFile.layer || '').toLowerCase();
    if (isTestFile(importerFile.path) || importerLayer === 'test' || importerLayer === 'unclassified' || importedLayer === 'unclassified') {
      continue;
    }

    const importedLevel = LAYER_ORDER[importedLayer];
    const importerLevel = LAYER_ORDER[importerLayer];
    if (
      importedLevel !== undefined &&
      importerLevel !== undefined &&
      importerLevel > importedLevel &&
      importerLevel - importedLevel > 1
    ) {
      violations.push({
        from: importerFile.path,
        fromLayer: importerFile.layer,
        to: importedFile.path,
        toLayer: importedFile.layer,
        fn: c.fn || '*',
        suggestion: `${importerFile.layer} should not import from ${importedFile.layer}. Consider inverting the dependency or using dependency injection.`,
      });
    }
  }
  return violations;
}

function buildPathLookup(filePaths) {
  const exact = new Map();
  const withoutExt = new Map();
  for (const p of filePaths) {
    const lower = p.toLowerCase();
    exact.set(lower, p);
    const stem = lower.replace(/\.(?:js|mjs|cjs|jsx|ts|tsx|mts|cts|py|pyw)$/, '');
    if (!withoutExt.has(stem)) withoutExt.set(stem, p);
  }
  return { exact, withoutExt };
}

function resolveImportSpecifier(fromPath, spec, lookup) {
  if (!spec || typeof spec !== 'string') return null;
  if (spec.startsWith('.')) {
    const fromDir = fromPath.includes('/') ? fromPath.slice(0, fromPath.lastIndexOf('/')) : '';
    let cleaned = spec;
    if (!spec.startsWith('./') && !spec.startsWith('../')) {
      const m = /^(\.+)(.*)$/.exec(spec);
      if (m) {
        const dots = m[1];
        const tail = m[2].replace(/\./g, '/');
        const prefix = dots.length > 1 ? '../'.repeat(dots.length - 1) : './';
        cleaned = `${prefix}${tail}`;
      }
    }
    const resolved = posix.normalize(fromDir ? `${fromDir}/${cleaned}` : cleaned).replace(/^\/+/, '');
    const lower = resolved.toLowerCase();
    if (lookup.exact.has(lower)) return lookup.exact.get(lower);
    if (lookup.withoutExt.has(lower)) return lookup.withoutExt.get(lower);
    if (lookup.withoutExt.has(`${lower}/index`)) return lookup.withoutExt.get(`${lower}/index`);
    if (lookup.withoutExt.has(`${lower}/__init__`)) return lookup.withoutExt.get(`${lower}/__init__`);
  }
  return null;
}

export async function analyzeFiles(rawFiles, options = {}) {
  const parsedFiles = [];
  const allFns = [];

  for (const raw of rawFiles || []) {
    const filePath = String(raw.path || '').replace(/\\/g, '/');
    const name = raw.name || basename(filePath);
    const folder = filePath.includes('/') ? filePath.slice(0, filePath.lastIndexOf('/')) : 'root';
    const content = typeof raw.content === 'string' ? raw.content : '';
    const codeFlag = raw.isCode !== undefined ? raw.isCode : isCode(name);
    const layer = detectLayer(filePath);

    let functions = [];
    let imports = [];
    if (codeFlag && content && !raw.analysisSkipped) {
      const parsed = await parseFile(content, filePath);
      functions = parsed.fns;
      imports = parsed.imports;
    }

    parsedFiles.push({
      path: filePath,
      name,
      folder,
      layer,
      content,
      functions,
      imports,
      lines: content ? content.split('\n').length : 0,
      isCode: codeFlag,
      isTest: isTestFile(filePath),
      analysisSkipped: raw.analysisSkipped || null,
    });
    for (const fn of functions) {
      allFns.push({ ...fn, folder, layer });
    }
  }

  const lookup = buildPathLookup(parsedFiles.map((f) => f.path));
  const connections = [];
  const seenEdges = new Set();

  for (const file of parsedFiles) {
    for (const spec of file.imports) {
      const targetDef = resolveImportSpecifier(file.path, spec, lookup);
      if (!targetDef || targetDef === file.path) continue;
      const edgeKey = `${targetDef}=>${file.path}`;
      if (seenEdges.has(edgeKey)) continue;
      seenEdges.add(edgeKey);
      connections.push({
        source: targetDef,
        target: file.path,
        fn: '*',
        count: 1,
      });
    }
  }

  const cycles = findStronglyConnectedComponents(parsedFiles, connections);
  const layerViolations = detectLayerViolations(parsedFiles, connections);
  const archetypes = detectArchetypes(options.repoRoot || null, parsedFiles, {
    archetypes: options.archetypes,
  });
  const securityIssues = detectSecurity(parsedFiles, archetypes);
  const patterns = detectPatterns(parsedFiles, archetypes);

  const godFiles = parsedFiles.filter((f) => f.isCode && !f.isTest && f.functions.length >= 15);
  const issues = [];
  if (cycles.length > 0) {
    issues.push({
      type: 'critical',
      title: `${cycles.length} Circular Dependencies`,
      items: cycles.map((c) => ({ name: c.join(' -> '), files: c })),
    });
  }
  if (godFiles.length > 0) {
    issues.push({
      type: 'critical',
      title: `${godFiles.length} Large Files`,
      items: godFiles.map((f) => ({ name: `${f.path} (${f.functions.length} fns)`, path: f.path })),
    });
  }

  const blastIndex = buildBlastIndex(connections, parsedFiles);
  const blastByFile = Object.create(null);
  for (const f of parsedFiles) {
    blastByFile[f.path] = calcBlast(f.path, connections, parsedFiles, blastIndex);
  }

  const stats = {
    files: parsedFiles.length,
    codeFiles: parsedFiles.filter((f) => f.isCode).length,
    testFiles: parsedFiles.filter((f) => f.isTest).length,
    functions: allFns.length,
    dead: 0,
    connections: connections.length,
    cycles: cycles.length,
  };
  const health = calcHealth({ stats, issues, securityIssues });

  const graph = {
    files: parsedFiles.map((f) => ({
      path: f.path,
      name: f.name,
      folder: f.folder,
      layer: f.layer,
      lines: f.lines,
      isCode: f.isCode,
      isTest: f.isTest,
      functionCount: f.functions.length,
      blast: blastByFile[f.path],
      content: null,
    })),
    connections,
    cycles,
    stats,
    health,
    archetypes,
  };

  const functionsByPath = new Map();
  for (const f of parsedFiles) {
    if (f && f.path && Array.isArray(f.functions) && f.functions.length > 0) {
      functionsByPath.set(f.path, f.functions);
    }
  }

  return {
    graph,
    connections,
    cycles,
    layerViolations,
    securityIssues,
    patterns,
    archetypes,
    issues,
    stats,
    health,
    blastByFile,
    functionsByPath,
  };
}

export async function analyzeRepository(repoRoot, options = {}) {
  const collected = collectRepoFiles(repoRoot, {
    excludePatterns: options.excludePatterns || [],
    isIncluded,
    isCode,
  });

  const rawFiles = [];
  for (const entry of collected) {
    if (isOversized(entry.size)) {
      rawFiles.push({
        path: entry.path,
        name: entry.name,
        isCode: entry.isCode,
        content: '',
        analysisSkipped: 'oversized',
      });
      continue;
    }
    let content = '';
    try {
      content = fs.readFileSync(entry.fullPath, 'utf8');
    } catch {
      continue;
    }
    rawFiles.push({
      path: entry.path,
      name: entry.name,
      isCode: entry.isCode,
      content,
    });
  }

  return analyzeFiles(rawFiles, { ...options, repoRoot });
}
