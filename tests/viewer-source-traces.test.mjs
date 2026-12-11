import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import vm from 'node:vm';
import { buildSarifLog, writeAuditBundle } from '../src/engine/index.mjs';
import { createViewerServer, loadBundleFromDir } from '../src/viewer/server.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');

function httpGetJson(port, path) {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, path, method: 'GET' }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        resolve({ status: res.statusCode, body, json: res.statusCode === 200 ? JSON.parse(body) : null });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

function makeTraceSarifLog() {
  return buildSarifLog({
    toolVersion: '0.1.0',
    runs: [
      {
        adapterId: 'second-opinion',
        toolName: 'kaira-audit/second-opinion',
        findings: [
          {
            adapterId: 'second-opinion',
            ruleId: 'llm/injection-or-boundary',
            level: 'warning',
            advisory: true,
            verdict: 'confirmed',
            confidence: 'high',
            grounding: 'line',
            path: 'src/sink.mjs',
            line: 14,
            message: 'Untrusted CLI argument reaches sink without validation.',
            crossedBoundary: 'cli-to-core',
            impactedPrincipal: 'local-user',
            remediation: 'Validate CLI input against an allowlist.',
            fingerprint: 'a'.repeat(64),
            trace: [
              { kind: 'entrypoint', file: 'cli/entry.mjs', line: 5, scope: 'main', description: 'CLI arg parsed' },
              { kind: 'propagation', file: 'src/router.mjs', line: 9, scope: 'dispatch', description: 'Forwarded to router' },
              { kind: 'sink', file: 'src/sink.mjs', line: 14, scope: 'execSink', description: 'Executed at sink' },
            ],
            conditions: [
              { kind: 'user_interaction', description: 'Caller invokes CLI with untrusted argument.' },
            ],
            scoring: {
              rank: 72,
              priorityModel: 'structural-blast-v1',
              priorityScore: 72,
              priorityTier: 'high',
              blastRadius: {
                score: 40,
                tier: 'medium',
                directDependents: 1,
                transitiveDependents: 1,
                testDependents: 0,
                relativeFanInPct: 50,
                fnsUsed: 2,
                graphMapped: true,
              },
              exposureCues: ['cli-entrypoint'],
            },
          },
          {
            adapterId: 'second-opinion',
            ruleId: 'llm/logic-bug',
            level: 'note',
            advisory: true,
            verdict: 'needs_validation',
            confidence: 'medium',
            grounding: 'line',
            path: 'src/router.mjs',
            line: 3,
            message: 'Missing runtime limit verification.',
            fingerprint: 'b'.repeat(64),
            validationBlocker: {
              missingFact: 'runtime_buffer_cap',
              verificationPlan: 'Inspect caller allocation bound.',
            },
          },
        ],
      },
    ],
  });
}

test('index.html KAIRA_UI_HELPERS extract and build 2D/3D directional source traces with reduced-motion support', () => {
  const html = readFileSync(join(repoRoot, 'index.html'), 'utf8');
  const startMarker = '// ===== KAIRA_UI_HELPERS_START =====';
  const endMarker = '// ===== KAIRA_UI_HELPERS_END =====';
  const startIdx = html.indexOf(startMarker);
  const endIdx = html.indexOf(endMarker, startIdx);
  assert.ok(startIdx >= 0 && endIdx > startIdx);

  const ctx = {};
  vm.createContext(ctx);
  vm.runInContext(
    html.slice(startIdx, endIdx) +
      '\nthis.analysisDataFromBundle = analysisDataFromBundle;' +
      '\nthis.extractTraceFromSarifResult = extractTraceFromSarifResult;' +
      '\nthis.buildSourceTraceOverlayModel = buildSourceTraceOverlayModel;' +
      '\nthis.getTrace3dLinkStyle = getTrace3dLinkStyle;',
    ctx
  );

  assert.equal(typeof ctx.extractTraceFromSarifResult, 'function');
  assert.equal(typeof ctx.buildSourceTraceOverlayModel, 'function');
  assert.equal(typeof ctx.getTrace3dLinkStyle, 'function');

  const sarif = makeTraceSarifLog();
  const data = ctx.analysisDataFromBundle({
    manifest: { schemaVersion: 1, repo: 'trace-demo', profile: 'llm', summary: { total: 2, errors: 0, warnings: 1, notes: 1, suppressed: 0 } },
    graph: {
      files: [
        { path: 'cli/entry.mjs', content: null },
        { path: 'src/router.mjs', content: null },
        { path: 'src/sink.mjs', content: null },
      ],
      connections: [
        { source: 'cli/entry.mjs', target: 'src/router.mjs', count: 1 },
        { source: 'src/router.mjs', target: 'src/sink.mjs', count: 1 },
      ],
      stats: { files: 3, connections: 2 },
    },
    sarif,
  });

  const confirmedFinding = data.kairaBundle.findings.find((f) => f.verdict === 'confirmed');
  assert.ok(confirmedFinding);
  assert.equal(confirmedFinding.trace.length, 3);
  assert.equal(confirmedFinding.conditions.length, 1);
  assert.equal(confirmedFinding.remediation, 'Validate CLI input against an allowlist.');
  assert.equal(confirmedFinding.crossedBoundary, 'cli-to-core');

  const needsValFinding = data.kairaBundle.findings.find((f) => f.verdict === 'needs_validation');
  assert.ok(needsValFinding);
  assert.equal(needsValFinding.validationBlocker.missingFact, 'runtime_buffer_cap');

  // Native SARIF codeFlows fallback (when properties.kaira.trace is absent)
  const codeFlowsOnly = ctx.extractTraceFromSarifResult({
    codeFlows: [
      {
        threadFlows: [
          {
            locations: [
              {
                kinds: ['entrypoint'],
                location: {
                  physicalLocation: { artifactLocation: { uri: 'cli/entry.mjs' }, region: { startLine: 5 } },
                  message: { text: 'Entry' },
                },
              },
              {
                kinds: ['sink'],
                location: {
                  physicalLocation: { artifactLocation: { uri: 'src/sink.mjs' }, region: { startLine: 14 } },
                  message: { text: 'Sink' },
                },
              },
            ],
          },
        ],
      },
    ],
    properties: { kaira: {} },
  });
  assert.equal(codeFlowsOnly.length, 2);
  assert.equal(codeFlowsOnly[0].kind, 'entrypoint');
  assert.equal(codeFlowsOnly[1].kind, 'sink');

  // Overlay model maps steps, edges, and handles missing files + same-file multi-step traces
  const overlay = ctx.buildSourceTraceOverlayModel(confirmedFinding, [
    { path: 'cli/entry.mjs' },
    { path: 'src/sink.mjs' },
  ]);
  assert.equal(overlay.hasTrace, true);
  assert.equal(overlay.steps.length, 3);
  assert.equal(overlay.steps[0].badge, 'EP');
  assert.equal(overlay.steps[1].badge, 'P');
  assert.equal(overlay.steps[2].badge, 'SINK');
  assert.deepEqual(Array.from(overlay.mappedFiles), ['cli/entry.mjs', 'src/sink.mjs']);
  assert.deepEqual(Array.from(overlay.unmappedFiles), ['src/router.mjs']);
  assert.equal(overlay.edges.length, 1);
  assert.equal(overlay.edges[0].source, 'cli/entry.mjs');
  assert.equal(overlay.edges[0].target, 'src/sink.mjs');

  const sameFileOverlay = ctx.buildSourceTraceOverlayModel(
    {
      verdict: 'confirmed',
      trace: [
        { kind: 'entrypoint', file: 'cli/entry.mjs', line: 1, description: 'Start' },
        { kind: 'sink', file: 'cli/entry.mjs', line: 10, description: 'End' },
      ],
    },
    [{ path: 'cli/entry.mjs' }]
  );
  assert.equal(sameFileOverlay.hasTrace, true);
  assert.equal(sameFileOverlay.edges.length, 0, 'intra-file hops must not create self-loop graph edges');

  // 3D trace link style respects prefers-reduced-motion
  const motionStyle = ctx.getTrace3dLinkStyle(
    { source: 'cli/entry.mjs', target: 'src/sink.mjs' },
    overlay,
    { reducedMotion: false, thickness: 2 }
  );
  assert.equal(motionStyle.isTraceEdge, true);
  assert.ok(motionStyle.particleCount > 0);
  assert.ok(motionStyle.particleSpeed > 0);
  assert.ok(motionStyle.arrowLength > 0);

  const reducedStyle = ctx.getTrace3dLinkStyle(
    { source: 'cli/entry.mjs', target: 'src/sink.mjs' },
    overlay,
    { reducedMotion: true, thickness: 2 }
  );
  assert.equal(reducedStyle.isTraceEdge, true);
  assert.equal(reducedStyle.particleCount, 0);
  assert.equal(reducedStyle.particleSpeed, 0);
  assert.ok(reducedStyle.arrowLength > 0, 'static directional arrow must remain visible under reduced motion');

  const nonTraceStyle = ctx.getTrace3dLinkStyle(
    { source: 'src/other.mjs', target: 'src/sink.mjs' },
    overlay,
    { reducedMotion: false, thickness: 2 }
  );
  assert.equal(nonTraceStyle.isTraceEdge, false);

  // Script parses cleanly and required UI/ADR 0004 invariants are present
  const startMark = '<script type="text/babel">';
  const start = html.indexOf(startMark);
  const end = html.lastIndexOf('</script>');
  assert.doesNotThrow(() => new vm.Script(html.slice(start + startMark.length, end), { filename: 'index.html' }));

  for (const token of [
    'Structural Blast-Radius Priority (graph fan-in & surface cues — not runtime taint/exploitability)',
    '@media (prefers-reduced-motion: no-preference)',
    '.kaira-trace-edge',
    'kaira-trace-arr',
    'Source Trace',
    'Preconditions',
    'Validation Blocker',
  ]) {
    assert.ok(html.includes(token), `index.html must include ${token}`);
  }
});

test('viewer server hydrates SARIF codeFlows bundle without adding HTTP endpoints', async (t) => {
  const scratch = await mkdtemp(join(tmpdir(), 'kaira-viewer-trace-'));
  t.after(() => rm(scratch, { recursive: true, force: true }));

  const bundleDir = join(scratch, 'bundle');
  const sarifLog = makeTraceSarifLog();
  const graph = {
    files: [
      { path: 'cli/entry.mjs', content: null },
      { path: 'src/router.mjs', content: null },
      { path: 'src/sink.mjs', content: null },
    ],
    connections: [
      { source: 'cli/entry.mjs', target: 'src/router.mjs', count: 1 },
      { source: 'src/router.mjs', target: 'src/sink.mjs', count: 1 },
    ],
    cycles: [],
    stats: { files: 3 },
  };
  await writeAuditBundle(bundleDir, {
    sarifLog,
    graph,
    manifestMeta: { repo: 'trace-demo', profile: 'llm', toolVersion: '0.1.0' },
  });

  const loaded = await loadBundleFromDir(bundleDir);
  assert.equal(loaded.sarif.runs[0].results[0].codeFlows[0].threadFlows[0].locations.length, 3);

  const server = await createViewerServer({ bundleDir, uiRoot: repoRoot });
  await new Promise((res) => server.listen(0, '127.0.0.1', res));
  t.after(() => new Promise((res) => server.close(res)));
  const port = server.address().port;

  const bundleRes = await httpGetJson(port, '/__kaira/bundle');
  assert.equal(bundleRes.status, 200);
  assert.equal(bundleRes.json.sarif.runs[0].results[0].codeFlows[0].threadFlows[0].locations.length, 3);

  const extra = await httpGetJson(port, '/__kaira/traces');
  assert.equal(extra.status, 404);
});
