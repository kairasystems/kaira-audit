import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import { PreWriteLeakGuardError } from '../src/engine/redaction.mjs';
import {
  PRIORITY_MODEL,
  PRIORITY_TRANSPARENCY_LABEL,
  scoreFinding,
} from '../src/engine/scoring.mjs';
import { SARIF_VERSION, buildSarifLog } from '../src/engine/sarif.mjs';
import { writeAuditBundle } from '../src/engine/bundle.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');
const cliPath = join(repoRoot, 'cli', 'kaira-audit.mjs');

async function runCliProcess(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [cliPath, ...args], {
      cwd: repoRoot,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return {
      code: typeof err.code === 'number' ? err.code : 1,
      stdout: err.stdout || '',
      stderr: err.stderr || '',
    };
  }
}

test('scoreFinding enforces structural-blast-v1 monotonicity, unmutated level, in_head floor, and test dampener', () => {
  const highBlast = {
    'src/routes/auth.js': {
      score: 100,
      tier: 'critical',
      directDependents: 10,
      transitiveDependents: 15,
      testDependents: 2,
      relativeFanInPct: 50,
      fnsUsed: 6,
      graphMapped: true,
    },
    'src/leaf.js': {
      score: 0,
      tier: 'low',
      directDependents: 0,
      transitiveDependents: 0,
      testDependents: 0,
      relativeFanInPct: 0,
      fnsUsed: 0,
      graphMapped: true,
    },
  };

  const maxNote = scoreFinding({ level: 'note', path: 'src/routes/auth.js', category: 'quality' }, highBlast);
  const isolatedError = scoreFinding({ level: 'error', path: 'src/leaf.js', category: 'security' }, highBlast);
  const exposedWarning = scoreFinding({ level: 'warning', path: 'src/routes/auth.js', category: 'security' }, highBlast);
  const exposedError = scoreFinding({ level: 'error', path: 'src/routes/auth.js', category: 'security' }, highBlast);

  assert.equal(maxNote.priorityModel, PRIORITY_MODEL);
  assert.ok(maxNote.priorityScore <= 55);
  assert.equal(isolatedError.priorityScore, 60);
  assert.ok(maxNote.priorityScore < isolatedError.priorityScore, 'max note must never outrank production error');
  assert.ok(exposedWarning.priorityScore <= 75 && exposedWarning.priorityScore > isolatedError.priorityScore);
  assert.ok(exposedError.priorityScore > exposedWarning.priorityScore);

  const testSecret = scoreFinding(
    { level: 'error', path: 'tests/auth.test.js', category: 'secret', in_head: true },
    highBlast
  );
  assert.ok(testSecret.priorityScore >= 85, 'in_head secret must floor at >= 85 even in tests');
  assert.ok(testSecret.exposureCues.includes('in_head_secret'));

  const testNonSecret = scoreFinding(
    { level: 'warning', path: 'tests/auth.test.js', category: 'quality' },
    highBlast
  );
  assert.ok(testNonSecret.exposureCues.includes('test_or_fixture_dampened'));
  assert.equal(testNonSecret.blastRadius.graphMapped, false);
  assert.equal(Number.isNaN(testNonSecret.priorityScore), false);
});

test('buildSarifLog and writeAuditBundle emit valid 3-file bundle and abort with zero writes on leak guard trip', async (t) => {
  const outRoot = await mkdtemp(join(tmpdir(), 'kaira-bundle-'));
  t.after(() => rm(outRoot, { recursive: true, force: true }));

  const sarifLog = buildSarifLog({
    toolVersion: '0.1.0',
    runs: [
      {
        adapterId: 'graph-ast',
        toolName: 'kaira-audit/graph-ast',
        executionSuccessful: true,
        notifications: [],
        findings: [
          {
            adapterId: 'graph-ast',
            ruleId: 'graph-ast/dynamic-eval',
            level: 'warning',
            message: 'Dynamic eval detected',
            path: 'src/app.js',
            line: 4,
            snippet: 'eval(x)',
            fingerprint: 'a'.repeat(64),
            scoring: scoreFinding({ level: 'warning', path: 'src/app.js', category: 'security' }, {}),
          },
        ],
      },
    ],
  });

  assert.equal(sarifLog.version, SARIF_VERSION);
  assert.equal(sarifLog.runs.length, 1);
  assert.equal(sarifLog.runs[0].tool.driver.properties.kaira.priorityLabel, PRIORITY_TRANSPARENCY_LABEL);
  assert.equal(sarifLog.runs[0].results[0].level, 'warning');
  assert.equal(sarifLog.runs[0].results[0].partialFingerprints['kaira/v1'], 'a'.repeat(64));

  const cleanDir = join(outRoot, 'clean-bundle');
  const graph = { files: [{ path: 'src/app.js', content: null }], connections: [], cycles: [], stats: { files: 1 } };
  const written = await writeAuditBundle(cleanDir, {
    sarifLog,
    graph,
    manifestMeta: { repo: 'demo', profile: 'fast', toolVersion: '0.1.0' },
  });

  const sarifBytes = await readFile(written.files.sarif);
  const manifest = JSON.parse(await readFile(written.files.manifest, 'utf8'));
  assert.equal(manifest.artifacts.sarif.sha256, createHash('sha256').update(sarifBytes).digest('hex'));
  assert.equal(manifest.priorityLabel, PRIORITY_TRANSPARENCY_LABEL);

  // Deliberate unredacted secret trips pre-write leak guard and writes NOTHING
  const leakDir = join(outRoot, 'leaked-bundle');
  const leakedSecret = 'AKIA' + 'IOSFODNN7EXAMPLE';
  const badSarif = {
    ...sarifLog,
    runs: [
      {
        ...sarifLog.runs[0],
        results: [{ ...sarifLog.runs[0].results[0], message: { text: `leak ${leakedSecret}` } }],
      },
    ],
  };
  await assert.rejects(
    writeAuditBundle(leakDir, { sarifLog: badSarif, graph, manifestMeta: { repo: 'demo', profile: 'fast' } }),
    (err) => err instanceof PreWriteLeakGuardError && err.exitCode === 2
  );
  assert.equal(fs.existsSync(leakDir), false, 'pre-write leak guard must write nothing');
});

test('kaira-audit scan and baseline enforce secret redaction, in_head refusal, waiver expiry, and self-scan on kaira-audit', async (t) => {
  const tempRepo = await mkdtemp(join(tmpdir(), 'kaira-scan-e2e-'));
  t.after(() => rm(tempRepo, { recursive: true, force: true }));

  const syntheticSecret = 'AKIA' + 'IOSFODNN7EXAMPLE';
  await mkdir(join(tempRepo, 'src'), { recursive: true });
  await writeFile(
    join(tempRepo, 'src', 'creds.js'),
    `export const AWS_KEY = "${syntheticSecret}";\n`
  );

  const outDir = join(tempRepo, '.kaira-audit');
  const scanRes = await runCliProcess(['scan', tempRepo, '--out', outDir]);
  assert.equal(scanRes.code, 1, `expected exit 1 for planted secret, got ${scanRes.code}: ${scanRes.stderr}`);
  assert.ok(scanRes.stdout.includes(PRIORITY_TRANSPARENCY_LABEL), 'CLI must print non-taint transparency label');

  const sarifRaw = await readFile(join(outDir, 'findings.sarif.json'), 'utf8');
  const graphRaw = await readFile(join(outDir, 'graph.json'), 'utf8');
  const manifestRaw = await readFile(join(outDir, 'manifest.json'), 'utf8');
  for (const raw of [sarifRaw, graphRaw, manifestRaw]) {
    assert.equal(raw.includes(syntheticSecret), false, 'bundle on disk must contain zero secret bytes');
    assert.equal(raw.includes(syntheticSecret.slice(0, 10)), false, 'bundle on disk must contain zero secret prefixes');
  }

  const sarif = JSON.parse(sarifRaw);
  const secretRun = sarif.runs.find((r) => r.tool.driver.properties.kaira.adapterId === 'secrets');
  assert.ok(secretRun && secretRun.results.length === 1);
  const secretFp = secretRun.results[0].partialFingerprints['kaira/v1'];
  assert.equal(secretRun.results[0].locations[0].physicalLocation.region.snippet, undefined);

  // --update-baseline must refuse unwaived in_head secret (exit 1)
  const updateRes = await runCliProcess(['scan', tempRepo, '--out', outDir, '--update-baseline']);
  assert.equal(updateRes.code, 1);

  // Active exact-fingerprint waiver suppresses secret -> scan exits 0 & baseline status exits 0
  await writeFile(
    join(tempRepo, '.kaira-audit.waivers.json'),
    JSON.stringify({
      schemaVersion: 1,
      waivers: [{ fingerprint: secretFp, reason: 'rotating', owner: '@sec', expires: '2099-01-01' }],
    })
  );
  const waivedScan = await runCliProcess(['scan', tempRepo, '--out', outDir]);
  assert.equal(waivedScan.code, 0, `expected waived scan exit 0: ${waivedScan.stdout}\n${waivedScan.stderr}`);
  const statusActive = await runCliProcess(['baseline', 'status', tempRepo]);
  assert.equal(statusActive.code, 0);

  // Expired waiver reactivates secret -> scan exits 1 & baseline status exits 1
  await writeFile(
    join(tempRepo, '.kaira-audit.waivers.json'),
    JSON.stringify({
      schemaVersion: 1,
      waivers: [{ fingerprint: secretFp, reason: 'expired', owner: '@sec', expires: '2020-01-01' }],
    })
  );
  const expiredScan = await runCliProcess(['scan', tempRepo, '--out', outDir]);
  assert.equal(expiredScan.code, 1);
  const statusExpired = await runCliProcess(['baseline', 'status', tempRepo]);
  assert.equal(statusExpired.code, 1);

  // Self-dogfooding scan on c:\dev\kaira-audit
  const selfOut = join(tempRepo, 'self-bundle');
  const selfScan = await runCliProcess(['scan', '.', '--out', selfOut]);
  assert.equal(selfScan.code, 0, `expected self-scan exit 0: ${selfScan.stdout}\n${selfScan.stderr}`);
  assert.equal(fs.existsSync(join(selfOut, 'manifest.json')), true);
  assert.equal(fs.existsSync(join(selfOut, 'findings.sarif.json')), true);
  assert.equal(fs.existsSync(join(selfOut, 'graph.json')), true);
});
