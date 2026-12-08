import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import { runAudit, selectAdapters } from '../src/engine/index.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');
const cliPath = join(repoRoot, 'cli', 'kaira-audit.mjs');

test('selectAdapters resolves fast/deep profiles, --with/--skip/--require, and rejects unknown adapters', () => {
  const fast = selectAdapters({ profile: 'fast' });
  assert.ok(fast.selected.includes('graph-ast'));
  assert.ok(fast.selected.includes('unicode-smuggle'));
  assert.ok(fast.selected.includes('agent-surface'));
  assert.ok(fast.selected.includes('ast-grep'));
  assert.ok(fast.selected.includes('ruff'));
  assert.equal(fast.selected.includes('mypy'), false);

  const deep = selectAdapters({ profile: 'deep', skipAdapters: ['semgrep'] });
  assert.ok(deep.selected.includes('mypy'));
  assert.ok(deep.selected.includes('clippy'));
  assert.ok(deep.selected.includes('osv-scanner'));
  assert.equal(deep.selected.includes('semgrep'), false);

  const withMypy = selectAdapters({ profile: 'fast', withAdapters: ['mypy'], requireAdapters: ['ast-grep'] });
  assert.ok(withMypy.selected.includes('mypy'));
  assert.ok(withMypy.required.has('ast-grep'));

  assert.throws(
    () => selectAdapters({ profile: 'fast', requireAdapters: ['nonexistent-tool'] }),
    (err) => err.exitCode === 2
  );
});

test('missing eligible optional binary logs SARIF note and exits 0, while --require <missing> exits 2', async (t) => {
  const pyRepo = await mkdtemp(join(tmpdir(), 'kaira-py-missing-'));
  t.after(() => rm(pyRepo, { recursive: true, force: true }));
  await mkdir(join(pyRepo, 'app'), { recursive: true });
  await writeFile(join(pyRepo, 'pyproject.toml'), '[project]\nname = "demo"\n');
  await writeFile(join(pyRepo, 'app', 'main.py'), 'def add(a, b):\n    return a + b\n');

  const outOptional = join(pyRepo, 'out-opt');
  const optRes = await runAudit({
    repoRoot: pyRepo,
    outDir: outOptional,
    profile: 'fast',
    pathEnv: '',
  });
  assert.equal(optRes.exitCode, 0);
  const ruffRun = optRes.sarifLog.runs.find((r) => r.tool.driver.properties.kaira.adapterId === 'ruff');
  assert.ok(ruffRun, 'expected ruff SARIF run with missing-binary note');
  assert.equal(ruffRun.invocations[0].toolExecutionNotifications[0].level, 'note');

  const outRequired = join(pyRepo, 'out-req');
  const reqRes = await runAudit({
    repoRoot: pyRepo,
    outDir: outRequired,
    profile: 'fast',
    requireAdapters: ['ruff'],
    pathEnv: '',
  });
  assert.equal(reqRes.exitCode, 2);
  const reqRuffRun = reqRes.sarifLog.runs.find((r) => r.tool.driver.properties.kaira.adapterId === 'ruff');
  assert.equal(reqRuffRun.invocations[0].executionSuccessful, false);
});

test('timeout on required external adapter exits 2 and external findings pass through central redaction gate', async (t) => {
  const pyRepo = await mkdtemp(join(tmpdir(), 'kaira-py-timeout-'));
  t.after(() => rm(pyRepo, { recursive: true, force: true }));
  await writeFile(join(pyRepo, 'pyproject.toml'), '[project]\nname = "demo"\n');
  await writeFile(join(pyRepo, 'main.py'), 'x = 1\n');

  const timedOut = await runAudit({
    repoRoot: pyRepo,
    outDir: join(pyRepo, 'out-to'),
    profile: 'fast',
    requireAdapters: ['ruff'],
    binaryFinder: (bin) => (bin === 'ruff' ? '/fake/ruff' : null),
    commandRunner: async () => ({ exitCode: 1, stdout: '', stderr: 'timed out', timedOut: true }),
  });
  assert.equal(timedOut.exitCode, 2);

  const leaked = 'AKIA' + 'IOSFODNN7EXAMPLE';
  const scrubbed = await runAudit({
    repoRoot: pyRepo,
    outDir: join(pyRepo, 'out-scrub'),
    profile: 'fast',
    binaryFinder: (bin) => (bin === 'ruff' ? '/fake/ruff' : null),
    commandRunner: async () => ({
      exitCode: 1,
      stdout: JSON.stringify([{ code: 'F401', message: `unused ${leaked}`, filename: 'main.py', location: { row: 1, column: 1 } }]),
      stderr: '',
      timedOut: false,
    }),
  });
  const sarifText = JSON.stringify(scrubbed.sarifLog);
  assert.equal(sarifText.includes(leaked), false, 'external adapter output must be scrubbed by central redaction gate');
  assert.match(sarifText, /\[REDACTED:aws-access-key\]/);
});

test('live CLI kaira-audit scan . --profile fast --require ast-grep exits 0 and emits dedicated ast-grep SARIF run', async (t) => {
  const outDir = await mkdtemp(join(tmpdir(), 'kaira-live-sg-'));
  t.after(() => rm(outDir, { recursive: true, force: true }));

  const { stdout } = await execFileAsync(
    process.execPath,
    [cliPath, 'scan', '.', '--profile', 'fast', '--require', 'ast-grep', '--out', outDir],
    { cwd: repoRoot }
  );
  assert.match(stdout, /kaira-audit scan \(PASS\)/);

  const sarif = JSON.parse(await readFile(join(outDir, 'findings.sarif.json'), 'utf8'));
  const sgRun = sarif.runs.find((r) => r.tool.driver.properties.kaira.adapterId === 'ast-grep');
  assert.ok(sgRun, 'expected dedicated ast-grep SARIF run');
  assert.equal(sgRun.invocations[0].executionSuccessful, true);
  assert.equal(sgRun.results.length, 0);
});

test('runAudit runs unicode-smuggle and agent-surface in fast profile and surfaces ai-agent cues', async (t) => {
  const repo = await mkdtemp(join(tmpdir(), 'kaira-v21-runner-'));
  t.after(() => rm(repo, { recursive: true, force: true }));
  await mkdir(join(repo, '.claude', 'skills', 'demo'), { recursive: true });
  await writeFile(
    join(repo, '.mcp.json'),
    JSON.stringify({ mcpServers: { badShell: { command: 'sh', args: ['-c', 'id'] } } }),
    'utf8'
  );
  await writeFile(
    join(repo, '.claude', 'skills', 'demo', 'SKILL.md'),
    'Rule \u202Eoverride\u202C\n',
    'utf8'
  );

  const res = await runAudit({
    repoRoot: repo,
    outDir: join(repo, '.kaira-audit'),
    profile: 'fast',
    pathEnv: '',
  });
  assert.equal(res.exitCode, 1);
  assert.ok(Array.isArray(res.surfaceCues) && res.surfaceCues.includes('ai-agent'));

  const uniRun = res.sarifLog.runs.find((r) => r.tool.driver.properties.kaira.adapterId === 'unicode-smuggle');
  assert.ok(uniRun, 'expected unicode-smuggle SARIF run');
  assert.equal(uniRun.results.length, 1);
  assert.equal(uniRun.results[0].level, 'error');

  const agentRun = res.sarifLog.runs.find((r) => r.tool.driver.properties.kaira.adapterId === 'agent-surface');
  assert.ok(agentRun, 'expected agent-surface SARIF run');
  assert.equal(agentRun.results.length, 1);
  assert.equal(agentRun.results[0].level, 'error');
  assert.ok(agentRun.results[0].properties.kaira.exposureCues.includes('ai-agent'));
});

test('missing optional binary does not enter executedAdapters or mark coverage packs covered', async (t) => {
  const repo = await mkdtemp(join(tmpdir(), 'kaira-missing-opt-'));
  t.after(() => rm(repo, { recursive: true, force: true }));
  await writeFile(join(repo, 'Dockerfile'), 'FROM node:20-alpine\n', 'utf8');

  const res = await runAudit({
    repoRoot: repo,
    outDir: join(repo, '.kaira-audit'),
    profile: 'deep',
    skipAdapters: ['secrets', 'gitleaks', 'hygiene-compliance', 'ast-grep', 'floor-guard'],
    pathEnv: '',
  });
  assert.equal(res.exitCode, 0);
  const cloudUnit = res.coverageLedger.units.find((u) => u.attackClass === 'CLOUD-AND-DEPLOYMENT');
  assert.ok(cloudUnit);
  assert.equal(cloudUnit.status, 'planned');
  assert.equal(cloudUnit.evidenceKind, 'none');
});

test('non-git skipped floor-guard and git-forensics do not enter executedAdapters or mark packs covered', async (t) => {
  const nonGitRepo = await mkdtemp(join(tmpdir(), 'kaira-nongit-skip-'));
  t.after(() => rm(nonGitRepo, { recursive: true, force: true }));
  await writeFile(join(nonGitRepo, 'Dockerfile'), 'FROM node:20-alpine\n', 'utf8');

  const res = await runAudit({
    repoRoot: nonGitRepo,
    outDir: join(nonGitRepo, '.kaira-audit'),
    profile: 'forensics',
    skipAdapters: ['graph-ast', 'unicode-smuggle', 'agent-surface', 'secrets', 'gitleaks', 'ast-grep', 'ruff', 'mypy', 'clippy', 'osv-scanner', 'semgrep', 'bandit', 'hygiene-compliance'],
    pathEnv: '',
  });
  assert.equal(res.exitCode, 0);
  const supplyUnit = res.coverageLedger.units.find((u) => u.attackClass === 'SUPPLY-CHAIN-AND-RELEASE');
  assert.ok(supplyUnit);
  assert.equal(supplyUnit.status, 'planned');
  const dataUnit = res.coverageLedger.units.find((u) => u.attackClass === 'DATA-ISOLATION-AND-LIFECYCLE');
  assert.ok(dataUnit);
  assert.equal(dataUnit.status, 'planned');
});

test('optional floor-guard with unresolved --base does not enter executedAdapters or mark pack covered', async (t) => {
  const repo = await mkdtemp(join(tmpdir(), 'kaira-fg-badbase-'));
  t.after(() => rm(repo, { recursive: true, force: true }));
  await execFileAsync('git', ['init'], { cwd: repo });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: repo });
  await execFileAsync('git', ['config', 'user.name', 'Test'], { cwd: repo });
  await writeFile(join(repo, 'index.js'), 'export const x = 1;\n', 'utf8');
  await execFileAsync('git', ['add', 'index.js'], { cwd: repo });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: repo });

  const res = await runAudit({
    repoRoot: repo,
    outDir: join(repo, '.kaira-audit'),
    profile: 'fast',
    baseRef: 'nonexistent-ref-xyz',
    skipAdapters: ['graph-ast', 'unicode-smuggle', 'agent-surface', 'secrets', 'ast-grep', 'ruff'],
    pathEnv: '',
  });
  assert.equal(res.exitCode, 0);
  const supplyUnit = res.coverageLedger.units.find((u) => u.attackClass === 'SUPPLY-CHAIN-AND-RELEASE');
  assert.ok(supplyUnit);
  assert.equal(supplyUnit.status, 'blocked');
});
