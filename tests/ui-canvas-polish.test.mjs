import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import vm from 'node:vm';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');
const html = await readFile(join(repoRoot, 'index.html'), 'utf8');

const startMarker = '// ===== KAIRA_UI_HELPERS_START =====';
const endMarker = '// ===== KAIRA_UI_HELPERS_END =====';
const startIdx = html.indexOf(startMarker);
const endIdx = html.indexOf(endMarker, startIdx);
assert.ok(startIdx >= 0 && endIdx > startIdx, 'KAIRA_UI_HELPERS marker block must exist in index.html');

const ctx = {};
vm.createContext(ctx);
vm.runInContext(
  html.slice(startIdx, endIdx) +
    '\nthis.graphModeCollideRadius = graphModeCollideRadius;' +
    '\nthis.formatGraphNodeLabel = formatGraphNodeLabel;' +
    '\nthis.shouldShowGraphPillLabel = shouldShowGraphPillLabel;' +
    '\nthis.computeFolderFrameBounds = computeFolderFrameBounds;' +
    '\nthis.isLikelyTestPath = isLikelyTestPath;' +
    '\nthis.computeBlastTiers = computeBlastTiers;' +
    '\nthis.countVisibleLinks = countVisibleLinks;',
  ctx
);

const {
  graphModeCollideRadius,
  formatGraphNodeLabel,
  shouldShowGraphPillLabel,
  computeFolderFrameBounds,
  isLikelyTestPath,
  computeBlastTiers,
  countVisibleLinks,
} = ctx;

test('formatGraphNodeLabel preserves short names and cleanly ellipsizes long names', () => {
  assert.equal(formatGraphNodeLabel('floor-guard.mjs', 20), 'floor-guard.mjs');
  assert.equal(formatGraphNodeLabel('README.md', 20), 'README.md');
  assert.equal(formatGraphNodeLabel('very-long-architecture-analyzer-module.mjs', 20), 'very-long-architect…');
  assert.equal(formatGraphNodeLabel('', 20), '');
});

test('graphModeCollideRadius stays >= 48 and scales with function count', () => {
  assert.ok(graphModeCollideRadius({ fnCount: 0 }) >= 48);
  assert.ok(graphModeCollideRadius({ fnCount: 30 }) > graphModeCollideRadius({ fnCount: 1 }));
});

test('shouldShowGraphPillLabel applies semantic zoom and prioritizes selected/blast nodes', () => {
  assert.equal(shouldShowGraphPillLabel(0.2, true, false, 0, 200), true);
  assert.equal(shouldShowGraphPillLabel(0.2, false, true, 0, 200), true);
  assert.equal(shouldShowGraphPillLabel(0.6, false, false, 1, 200), true);
  assert.equal(shouldShowGraphPillLabel(0.3, false, false, 1, 200), false);
  assert.equal(shouldShowGraphPillLabel(0.35, false, false, 5, 200), true);
  assert.equal(shouldShowGraphPillLabel(0.45, false, false, 0, 32), true);
});

test('computeFolderFrameBounds returns padded rect with top-left header space', () => {
  const frame = computeFolderFrameBounds(
    [
      { x: 100, y: 120 },
      { x: 200, y: 180 },
    ],
    44,
    36,
    30
  );
  assert.ok(frame);
  assert.equal(frame.x, 56);
  assert.equal(frame.y, 84);
  assert.equal(frame.width, 188);
  assert.equal(frame.height, 126);
  assert.ok(frame.labelY < 120, 'folder label must sit above topmost node');
  assert.equal(computeFolderFrameBounds([]), null);
});

test('isLikelyTestPath detects standard and test-* filenames without flagging prod scripts', () => {
  assert.equal(isLikelyTestPath('scripts/test-guards.mjs'), true);
  assert.equal(isLikelyTestPath('tests/cli-codeflow.test.mjs'), true);
  assert.equal(isLikelyTestPath('src/__tests__/app.spec.ts'), true);
  assert.equal(isLikelyTestPath('scripts/command-guard.mjs'), false);
  assert.equal(isLikelyTestPath('src/engine/scoring.mjs'), false);
});

test('computeBlastTiers separates SOURCE, H1 prod, H2/H3 prod, and TEST dependents', () => {
  const conns = [
    { source: 'src/core.mjs', target: 'src/service.mjs', count: 2 },
    { source: 'src/service.mjs', target: 'src/api.mjs', count: 1 },
    { source: 'src/core.mjs', target: 'scripts/test-guards.mjs', count: 1 },
  ];
  const tiers = computeBlastTiers('src/core.mjs', null, conns, []);
  assert.equal(tiers.source, 'src/core.mjs');
  assert.deepEqual(Array.from(tiers.directProd), ['src/service.mjs']);
  assert.deepEqual(Array.from(tiers.transitiveProd), ['src/api.mjs']);
  assert.deepEqual(Array.from(tiers.testDeps), ['scripts/test-guards.mjs']);
  assert.ok(tiers.pathSamples.some((chain) => chain.join('->') === 'src/core.mjs->src/service.mjs->src/api.mjs'));
});

test('countVisibleLinks counts only deduplicated non-self edges inside visibleNodeIds', () => {
  const conns = [
    { source: 'a.js', target: 'b.js', count: 1 },
    { source: 'a.js', target: 'b.js', count: 3 },
    { source: 'b.js', target: 'c.js', count: 1 },
    { source: 'a.js', target: 'a.js', count: 1 },
  ];
  assert.equal(countVisibleLinks(conns, new Set(['a.js', 'b.js'])), 1);
  assert.equal(countVisibleLinks(conns, new Set(['x.js', 'y.js'])), 0);
});

test('index.html satisfies Modern Web Guidance and offline-asset invariants', () => {
  assert.match(html, /<meta\s+name="color-scheme"\s+content="light dark">/);
  assert.match(html, /popover:'hint'/);
  assert.match(html, /beforetoggle/);
  assert.match(html, /@media\s*\(prefers-reduced-motion:\s*no-preference\)/);
  assert.match(html, /\.canvas-area>svg\{width:100%;height:100%;display:block\}/);
  const scriptSources = Array.from(html.matchAll(/<script\b[^>]*\bsrc=["']([^"']+)["']/gi), (m) => m[1]);
  assert.equal(scriptSources.length, 12);
  assert.equal(scriptSources.every((s) => s.startsWith('./vendor/')), true);
});
