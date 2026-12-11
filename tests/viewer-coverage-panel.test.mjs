import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import vm from 'node:vm';
import {
  LEDGER_SCHEMA_VERSION,
  LedgerValidationError,
  PreWriteLeakGuardError,
  buildSarifLog,
  writeAuditBundle,
} from '../src/engine/index.mjs';
import { ViewerBundleError, createViewerServer, loadBundleFromDir } from '../src/viewer/server.mjs';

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

function makeSampleLedger() {
  const hashA = 'a'.repeat(64);
  const hashB = 'b'.repeat(64);
  const fp1 = '1'.repeat(64);
  return {
    schemaVersion: LEDGER_SCHEMA_VERSION,
    completeness: 'partial',
    generatedAt: '2026-12-08T12:00:00.000Z',
    profile: 'fast',
    archetypes: ['cli', 'backend-service'],
    surfaceCues: ['ai-agent'],
    summary: {
      total: 4,
      planned: 1,
      covered: 1,
      candidate: 1,
      blocked: 0,
      not_applicable: 1,
      out_of_scope: 0,
    },
    units: [
      {
        coverageId: 'http-entrypoints::network-to-handler::WEB-PROTOCOL-AND-AUTH',
        surface: 'http-entrypoints',
        trustBoundary: 'network-to-handler',
        attackClass: 'WEB-PROTOCOL-AND-AUTH',
        startingPaths: ['src/routes/auth.js', 'src/unmapped.js'],
        startingPathHashes: { 'src/routes/auth.js': hashA, 'src/unmapped.js': hashB },
        status: 'candidate',
        evidenceKind: 'static-rules',
        priorStatus: 'prior_needs_validation',
        findingFingerprints: [fp1],
        note: 'Candidate SQL/auth rule matched.',
      },
      {
        coverageId: 'package-and-supply-chain::dependency-and-unicode-boundary::SUPPLY-CHAIN-AND-RELEASE',
        surface: 'package-and-supply-chain',
        trustBoundary: 'dependency-and-unicode-boundary',
        attackClass: 'SUPPLY-CHAIN-AND-RELEASE',
        startingPaths: ['package.json'],
        startingPathHashes: { 'package.json': hashA },
        status: 'covered',
        evidenceKind: 'static-rules',
        priorStatus: 'prior_covered_same_source',
        findingFingerprints: [],
        note: 'Deterministic static rules executed.',
      },
      {
        coverageId: 'agent-config::agent-tool-boundary::AI-AND-LLM',
        surface: 'agent-config',
        trustBoundary: 'agent-tool-boundary',
        attackClass: 'AI-AND-LLM',
        startingPaths: ['.mcp.json'],
        startingPathHashes: { '.mcp.json': hashB },
        status: 'planned',
        evidenceKind: 'none',
        priorStatus: 'prior_covered_changed_source',
        findingFingerprints: [],
        note: 'Source hash changed; reopened.',
      },
      {
        coverageId: 'browser-ui::untrusted-dom-input::CLIENT-SIDE',
        surface: 'browser-ui',
        trustBoundary: 'untrusted-dom-input',
        attackClass: 'CLIENT-SIDE',
        startingPaths: [],
        startingPathHashes: {},
        status: 'not_applicable',
        evidenceKind: 'none',
        priorStatus: 'new',
        findingFingerprints: [],
        note: 'No browser surface.',
      },
    ],
  };
}

test('loadBundleFromDir loads 4-file v2 bundle, preserves legacy 3-file v1 compatibility, and fails closed on corrupt ledger', async (t) => {
  const scratch = await mkdtemp(join(tmpdir(), 'kaira-viewer-cov-'));
  t.after(() => rm(scratch, { recursive: true, force: true }));

  const sarifLog = buildSarifLog({ toolVersion: '0.1.0', runs: [] });
  const graph = {
    files: [{ path: 'src/routes/auth.js', content: null }],
    connections: [],
    cycles: [],
    stats: { files: 1 },
  };
  const ledger = makeSampleLedger();

  // 1. 4-file v2 bundle
  const v2Dir = join(scratch, 'v2-bundle');
  await writeAuditBundle(v2Dir, {
    sarifLog,
    graph,
    coverageLedger: ledger,
    manifestMeta: { repo: 'v2-demo', profile: 'fast', toolVersion: '0.1.0' },
  });

  const loadedV2 = await loadBundleFromDir(v2Dir);
  assert.equal(loadedV2.coverageLedger.units.length, 4);

  const server = await createViewerServer({ bundleDir: v2Dir, uiRoot: repoRoot });
  await new Promise((res) => server.listen(0, '127.0.0.1', res));
  t.after(() => new Promise((res) => server.close(res)));
  const port = server.address().port;

  const bundleRes = await httpGetJson(port, '/__kaira/bundle');
  assert.equal(bundleRes.status, 200);
  assert.equal(bundleRes.json.coverageLedger.units.length, 4);
  assert.equal(bundleRes.json.manifest.artifacts.coverageLedger.path, 'coverage-ledger.json');

  // Zero new HTTP endpoints (e.g. /__kaira/coverage does not exist)
  const extraEndpoint = await httpGetJson(port, '/__kaira/coverage');
  assert.equal(extraEndpoint.status, 404);

  // 2. Legacy 3-file v1 bundle loads cleanly with coverageLedger: null
  const v1Dir = join(scratch, 'v1-bundle');
  await writeAuditBundle(v1Dir, {
    sarifLog,
    graph,
    manifestMeta: { repo: 'v1-demo', profile: 'fast', toolVersion: '0.1.0' },
  });
  const loadedV1 = await loadBundleFromDir(v1Dir);
  assert.equal(loadedV1.manifest.repo, 'v1-demo');
  assert.equal(loadedV1.coverageLedger, null);

  // 3. Declared in manifest but missing on disk -> ViewerBundleError (exitCode 2)
  const missingLedgerDir = join(scratch, 'missing-ledger');
  await writeAuditBundle(missingLedgerDir, {
    sarifLog,
    graph,
    coverageLedger: ledger,
    manifestMeta: { repo: 'missing-ledger', profile: 'fast', toolVersion: '0.1.0' },
  });
  await rm(join(missingLedgerDir, 'coverage-ledger.json'));
  await assert.rejects(
    loadBundleFromDir(missingLedgerDir),
    (err) => err instanceof ViewerBundleError && err.exitCode === 2
  );

  // 4. Corrupt schema in coverage-ledger.json -> LedgerValidationError (exitCode 2)
  const corruptLedgerDir = join(scratch, 'corrupt-ledger');
  await writeAuditBundle(corruptLedgerDir, {
    sarifLog,
    graph,
    coverageLedger: ledger,
    manifestMeta: { repo: 'corrupt-ledger', profile: 'fast', toolVersion: '0.1.0' },
  });
  await writeFile(join(corruptLedgerDir, 'coverage-ledger.json'), JSON.stringify({ ...ledger, completeness: 'complete' }));
  await assert.rejects(
    loadBundleFromDir(corruptLedgerDir),
    (err) => err instanceof LedgerValidationError && err.exitCode === 2
  );

  // 5. Unredacted secret in coverage-ledger.json -> PreWriteLeakGuardError (exitCode 2)
  const leakLedgerDir = join(scratch, 'leak-ledger');
  await writeAuditBundle(leakLedgerDir, {
    sarifLog,
    graph,
    coverageLedger: ledger,
    manifestMeta: { repo: 'leak-ledger', profile: 'fast', toolVersion: '0.1.0' },
  });
  const rawAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
  const dirtyLedger = { ...ledger, units: [{ ...ledger.units[0], note: rawAws }, ...ledger.units.slice(1)] };
  await writeFile(join(leakLedgerDir, 'coverage-ledger.json'), JSON.stringify(dirtyLedger));
  await assert.rejects(
    loadBundleFromDir(leakLedgerDir),
    (err) => err instanceof PreWriteLeakGuardError && err.exitCode === 2
  );
});

test('index.html KAIRA_UI_HELPERS and Coverage panel markup handle v2 coverage ledgers and legacy v1 bundles', () => {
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
      '\nthis.summarizeCoverageLedger = summarizeCoverageLedger;' +
      '\nthis.filterCoverageUnits = filterCoverageUnits;' +
      '\nthis.resolveCoverageHighlightPaths = resolveCoverageHighlightPaths;',
    ctx
  );

  assert.equal(typeof ctx.summarizeCoverageLedger, 'function');
  assert.equal(typeof ctx.filterCoverageUnits, 'function');
  assert.equal(typeof ctx.resolveCoverageHighlightPaths, 'function');

  const ledger = makeSampleLedger();
  const v2Data = ctx.analysisDataFromBundle({
    manifest: { schemaVersion: 1, repo: 'v2-demo', profile: 'fast', summary: { total: 0, errors: 0, warnings: 0, notes: 0, suppressed: 0 } },
    graph: { files: [{ path: 'src/routes/auth.js', content: null }], connections: [], stats: { files: 1 } },
    sarif: { version: '2.1.0', runs: [] },
    coverageLedger: ledger,
  });
  assert.equal(v2Data.kairaBundle.coverageLedger.units.length, 4);

  const v1Data = ctx.analysisDataFromBundle({
    manifest: { schemaVersion: 1, repo: 'v1-demo', profile: 'fast', summary: { total: 0, errors: 0, warnings: 0, notes: 0, suppressed: 0 } },
    graph: { files: [], connections: [], stats: { files: 0 } },
    sarif: { version: '2.1.0', runs: [] },
  });
  assert.equal(v1Data.kairaBundle.coverageLedger, null);
  assert.equal(ctx.summarizeCoverageLedger(null), null);

  const summary = ctx.summarizeCoverageLedger(ledger);
  assert.equal(summary.total, 4);
  assert.equal(summary.completeness, 'partial');
  assert.equal(summary.counts.candidate, 1);
  assert.equal(summary.counts.covered, 1);
  assert.equal(summary.counts.planned, 1);
  assert.equal(summary.counts.not_applicable, 1);

  assert.equal(ctx.filterCoverageUnits(ledger.units, { status: 'candidate' }).length, 1);
  assert.equal(ctx.filterCoverageUnits(ledger.units, { attackClass: 'AI-AND-LLM' }).length, 1);
  assert.equal(ctx.filterCoverageUnits(ledger.units, { priorStatus: 'prior_covered_same_source' }).length, 1);
  assert.equal(ctx.filterCoverageUnits(ledger.units, { query: 'network-to-handler' }).length, 1);

  const highlight = ctx.resolveCoverageHighlightPaths(ledger.units[0], v2Data.files);
  assert.deepEqual(Array.from(highlight.matchedPaths), ['src/routes/auth.js']);
  assert.deepEqual(Array.from(highlight.unmappedPaths), ['src/unmapped.js']);
  assert.equal(highlight.primaryPath, 'src/routes/auth.js');

  const startMark = '<script type="text/babel">';
  const start = html.indexOf(startMark);
  const end = html.lastIndexOf('</script>');
  assert.doesNotThrow(() => new vm.Script(html.slice(start + startMark.length, end), { filename: 'index.html' }));

  for (const token of [
    "'Coverage'",
    "'Bundle & Files'",
    'Legacy v1 bundle',
    'PARTIAL COVERAGE',
    'Coverage ledger matrix',
    '@container (width < 340px)',
    'kaira-coverage-table-wrap',
  ]) {
    assert.ok(html.includes(token), `index.html must include ${token}`);
  }
});

test('loadBundleFromDir ignores undeclared coverage-ledger.json and rejects SHA-256 mismatch', async (t) => {
  const scratch = await mkdtemp(join(tmpdir(), 'kaira-viewer-sha-'));
  t.after(() => rm(scratch, { recursive: true, force: true }));

  const sarifLog = buildSarifLog({ toolVersion: '0.1.0', runs: [] });
  const graph = { files: [{ path: 'src/a.js', content: null }], connections: [], cycles: [], stats: { files: 1 } };
  const ledger = makeSampleLedger();

  // 1. Stale undeclared coverage-ledger.json next to v1 bundle is ignored
  const staleDir = join(scratch, 'stale-v1');
  await writeAuditBundle(staleDir, {
    sarifLog,
    graph,
    manifestMeta: { repo: 'stale-v1', profile: 'fast', toolVersion: '0.1.0' },
  });
  await writeFile(join(staleDir, 'coverage-ledger.json'), JSON.stringify(ledger, null, 2), 'utf8');
  const loadedStale = await loadBundleFromDir(staleDir);
  assert.equal(loadedStale.coverageLedger, null);

  // 2. Valid schema/secret-safe ledger whose SHA-256 differs from manifest throws ViewerBundleError
  const tamperedDir = join(scratch, 'tampered-sha');
  await writeAuditBundle(tamperedDir, {
    sarifLog,
    graph,
    coverageLedger: ledger,
    manifestMeta: { repo: 'tampered-sha', profile: 'fast', toolVersion: '0.1.0' },
  });
  const alteredLedger = {
    ...ledger,
    units: [{ ...ledger.units[0], note: 'Substituted harmless note.' }, ...ledger.units.slice(1)],
  };
  await writeFile(join(tamperedDir, 'coverage-ledger.json'), JSON.stringify(alteredLedger, null, 2), 'utf8');
  await assert.rejects(
    loadBundleFromDir(tamperedDir),
    (err) => err instanceof ViewerBundleError && /SHA-256 mismatch/i.test(err.message)
  );
});
