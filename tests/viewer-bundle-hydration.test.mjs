import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import vm from 'node:vm';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');

async function loadKairaUiHelpers() {
  const html = await readFile(join(repoRoot, 'index.html'), 'utf8');
  const startMarker = '// ===== KAIRA_UI_HELPERS_START =====';
  const endMarker = '// ===== KAIRA_UI_HELPERS_END =====';
  const startIdx = html.indexOf(startMarker);
  const endIdx = html.indexOf(endMarker, startIdx);
  assert.ok(startIdx >= 0 && endIdx > startIdx, 'KAIRA_UI_HELPERS block must exist');

  const ctx = {};
  vm.createContext(ctx);
  vm.runInContext(
    html.slice(startIdx, endIdx) +
      '\nthis.normalizeSarifFindingsFromBundle = typeof normalizeSarifFindingsFromBundle === "function" ? normalizeSarifFindingsFromBundle : null;' +
      '\nthis.analysisDataFromBundle = typeof analysisDataFromBundle === "function" ? analysisDataFromBundle : null;' +
      '\nthis.filterTriageFindings = typeof filterTriageFindings === "function" ? filterTriageFindings : null;',
    ctx
  );
  return { html, helpers: ctx };
}

test('normalizeSarifFindingsFromBundle, analysisDataFromBundle, and filterTriageFindings hydrate pure JSON bundles with zero secret leakage', async () => {
  const { helpers } = await loadKairaUiHelpers();
  assert.equal(typeof helpers.normalizeSarifFindingsFromBundle, 'function');
  assert.equal(typeof helpers.analysisDataFromBundle, 'function');
  assert.equal(typeof helpers.filterTriageFindings, 'function');

  const bundle = {
    manifest: {
      schemaVersion: 1,
      repo: 'demo-repo',
      profile: 'fast',
      priorityLabel: 'Structural Blast-Radius Priority (graph fan-in & surface cues — not runtime taint/exploitability)',
      summary: { total: 2, errors: 1, warnings: 1, notes: 0, suppressed: 0 },
    },
    graph: {
      files: [
        { path: 'src/auth.js', name: 'auth.js', folder: 'src', layer: 'services', lines: 40, isCode: true, isTest: false, functionCount: 3, content: null },
        { path: 'src/app.js', name: 'app.js', folder: 'src', layer: 'unclassified', lines: 20, isCode: true, isTest: false, functionCount: 1, content: null },
      ],
      connections: [{ source: 'src/auth.js', target: 'src/app.js', fn: 'login', count: 1 }],
      cycles: [],
      stats: { files: 2, functions: 4, connections: 1, dead: 0 },
      health: { score: 90, grade: 'A' },
      archetypes: { archetypes: ['cli'] },
    },
    sarif: {
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'kaira-audit/secrets', properties: { kaira: { adapterId: 'secrets' } } } },
          invocations: [{ executionSuccessful: true, toolExecutionNotifications: [{ level: 'note', message: { text: 'ruff missing (optional)' } }] }],
          results: [
            {
              ruleId: 'secret/aws-access-key',
              level: 'error',
              rank: 95,
              baselineState: 'new',
              message: { text: 'Potential AWS Access Key ID detected in src/auth.js:12 (content redacted)' },
              locations: [{ physicalLocation: { artifactLocation: { uri: 'src/auth.js' }, region: { startLine: 12 } } }],
              partialFingerprints: { 'kaira/v1': 'fp-secret-1' },
              properties: {
                kaira: {
                  category: 'secret',
                  in_head: true,
                  assignmentLhs: 'AWS_KEY',
                  priorityScore: 95,
                  priorityTier: 'critical',
                  blastRadius: { score: 40, tier: 'medium', directDependents: 1, transitiveDependents: 0, testDependents: 0, graphMapped: true },
                  exposureCues: ['in_head_secret', 'sensitive_domain'],
                },
              },
            },
          ],
        },
        {
          tool: { driver: { name: 'kaira-audit/graph-ast', properties: { kaira: { adapterId: 'graph-ast' } } } },
          invocations: [{ executionSuccessful: true, toolExecutionNotifications: [] }],
          results: [
            {
              ruleId: 'graph-ast/dynamic-eval',
              level: 'warning',
              rank: 45,
              baselineState: 'unchanged',
              message: { text: 'Dynamic eval detected' },
              locations: [{ physicalLocation: { artifactLocation: { uri: 'src/app.js' }, region: { startLine: 5, snippet: { text: 'eval(x)' } } } }],
              partialFingerprints: { 'kaira/v1': 'fp-eval-1' },
              properties: {
                kaira: {
                  category: 'security',
                  priorityScore: 45,
                  priorityTier: 'medium',
                  blastRadius: { score: 0, tier: 'low', directDependents: 0, transitiveDependents: 0, testDependents: 0, graphMapped: true },
                  exposureCues: [],
                },
              },
            },
          ],
        },
      ],
    },
  };

  const normalized = helpers.normalizeSarifFindingsFromBundle(bundle.sarif, bundle.manifest);
  assert.equal(normalized.findings.length, 2);
  assert.equal(normalized.findings[0].fingerprint, 'fp-secret-1');
  assert.equal(normalized.findings[0].isSecret, true);
  assert.equal(normalized.findings[0].snippet, null);
  assert.equal(normalized.findings[1].snippet, 'eval(x)');
  assert.equal(normalized.notifications.length, 1);

  const data = helpers.analysisDataFromBundle(bundle);
  assert.equal(data.files.length, 2);
  assert.equal(data.files.every((f) => f.content === null), true);
  assert.equal(data.connections.length, 1);
  assert.equal(data.kairaBundle.findings.length, 2);

  const onlyNew = helpers.filterTriageFindings(normalized.findings, { ratchet: 'new' });
  assert.equal(onlyNew.length, 1);
  assert.equal(onlyNew[0].fingerprint, 'fp-secret-1');

  const onlyBaseline = helpers.filterTriageFindings(normalized.findings, { ratchet: 'baseline' });
  assert.equal(onlyBaseline.length, 1);
  assert.equal(onlyBaseline[0].fingerprint, 'fp-eval-1');

  const byAdapter = helpers.filterTriageFindings(normalized.findings, { adapter: 'graph-ast' });
  assert.equal(byAdapter.length, 1);
  assert.equal(byAdapter[0].ruleId, 'graph-ast/dynamic-eval');
});

test('index.html inline script parses cleanly and includes Prototype C + Modern Web Guidance bundle touchpoints', async () => {
  const html = await readFile(join(repoRoot, 'index.html'), 'utf8');
  const startMark = '<script type="text/babel">';
  const start = html.indexOf(startMark);
  const end = html.lastIndexOf('</script>');
  assert.ok(start >= 0 && end > start);
  const script = html.slice(start + startMark.length, end);
  assert.doesNotThrow(() => new vm.Script(script, { filename: 'index.html' }));

  for (const required of [
    '/__kaira/bundle',
    'probeKairaBundle',
    "localSourceKind==='bundle'",
    'READ-ONLY BUNDLE · 0 RAW SOURCE',
    'CONTENT REDACTED — ZERO SECRET BYTES PERSISTED',
    'Isolate Subgraph',
    'Copy kaira/v1',
    'Not mapped to current code graph — blastScore: 0',
    'Structural Blast-Radius Priority (graph fan-in & surface cues — not runtime taint/exploitability)',
    'popover:"hint"',
    'beforetoggle',
  ]) {
    assert.ok(html.includes(required), `index.html must include ${required}`);
  }
});
