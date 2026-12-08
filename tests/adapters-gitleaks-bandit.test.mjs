import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import test from 'node:test';
import {
  banditAdapter,
  deduplicateGitleaksFindings,
  gitleaksAdapter,
  runAudit,
  runDoctor,
  selectAdapters,
} from '../src/engine/index.mjs';

const execFileAsync = promisify(execFile);

test('gitleaksAdapter builds zero-shell dir/git args, strips raw secrets in RAM, and deduplicates against secrets & git-forensics', async (t) => {
  const deep = selectAdapters({ profile: 'deep' });
  assert.ok(deep.selected.includes('gitleaks'));
  const forensics = selectAdapters({ profile: 'forensics' });
  assert.ok(forensics.selected.includes('gitleaks'));

  const deepCmd = gitleaksAdapter.buildCommand('/repo', { eligible: true }, { profile: 'deep' });
  assert.deepEqual(deepCmd.args, ['dir', '.', '--report-format', 'json', '--report-path', '-', '--exit-code', '1']);
  assert.deepEqual(deepCmd.okExitCodes, [0, 1]);

  const forensicsCmd = gitleaksAdapter.buildCommand('/repo', { eligible: true }, { profile: 'forensics', maxCommits: 250 });
  assert.deepEqual(forensicsCmd.args, [
    'git',
    '.',
    '--report-format',
    'json',
    '--report-path',
    '-',
    '--exit-code',
    '1',
    '--log-opts',
    '-n 250',
  ]);

  const rawAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
  const rawPayload = JSON.stringify([
    {
      RuleID: 'aws-access-token',
      Description: 'AWS Access Key',
      File: 'src/config.js',
      StartLine: 3,
      StartColumn: 15,
      Secret: rawAws,
      Match: `const k = "${rawAws}"`,
      Context: `line 3: ${rawAws}`,
      Commit: '',
    },
    {
      RuleID: 'generic-api-key',
      Description: 'Generic API Key',
      File: 'src/other.js',
      StartLine: 9,
      StartColumn: 7,
      Secret: 'super-secret-value-123456',
      Match: 'token = "super-secret-value-123456"',
      Context: 'token = "super-secret-value-123456"',
      Commit: 'deadbeef1234567890',
      BlobOID: 'blob1234567890',
    },
  ]);

  const normalizedDeep = gitleaksAdapter.normalize(rawPayload, '', { repoRoot: '/repo', profile: 'deep' });
  const serializedDeep = JSON.stringify(normalizedDeep);
  assert.equal(serializedDeep.includes(rawAws), false, 'Secret/Match/Context must be stripped immediately in RAM');
  assert.equal(serializedDeep.includes('super-secret-value-123456'), false);
  assert.equal(normalizedDeep[0].category, 'secret');
  assert.equal(normalizedDeep[0].snippet, null);
  assert.equal(normalizedDeep[0].in_head, true);

  const dedupedDeep = deduplicateGitleaksFindings(normalizedDeep, {
    profile: 'deep',
    secretFindings: [{ path: 'src/config.js', line: 3 }],
  });
  assert.equal(dedupedDeep.length, 1);
  assert.equal(dedupedDeep[0].path, 'src/other.js');

  const normalizedForensics = gitleaksAdapter.normalize(rawPayload, '', { repoRoot: '/repo', profile: 'forensics' });
  assert.equal(normalizedForensics[1].in_head, false);
  assert.equal(normalizedForensics[1].commit_sha, 'deadbeef1234567890');
  assert.equal(normalizedForensics[1].blob_oid, 'blob1234567890');

  const normalizedHeadBlob = gitleaksAdapter.normalize(rawPayload, '', {
    repoRoot: '/repo',
    profile: 'forensics',
    headBlobOids: new Set(['blob1234567890']),
  });
  assert.equal(normalizedHeadBlob[1].in_head, true, 'live HEAD blob OID must set in_head: true even with introducing Commit SHA');

  const noBlobOidPayload = JSON.stringify([
    {
      RuleID: 'generic-api-key',
      Description: 'Generic API Key',
      File: 'src/live.js',
      StartLine: 2,
      Secret: 'super-secret-value-123456',
      Commit: 'oldercommit1234',
    },
    {
      RuleID: 'generic-api-key',
      Description: 'Generic API Key',
      File: 'src/deleted.js',
      StartLine: 2,
      Secret: 'super-secret-value-123456',
      Commit: 'oldercommit1234',
    },
  ]);
  const normalizedHeadPath = gitleaksAdapter.normalize(noBlobOidPayload, '', {
    repoRoot: '/repo',
    profile: 'forensics',
    headFilePaths: new Set(['src/live.js']),
  });
  assert.equal(normalizedHeadPath[0].in_head, true);
  assert.equal(normalizedHeadPath[1].in_head, false);

  const dedupedForensics = deduplicateGitleaksFindings(normalizedForensics, {
    profile: 'forensics',
    gitForensicsFindings: [{ blob_oid: 'blob1234567890', commit_sha: 'deadbeef1234567890', path: 'src/other.js', line: 9 }],
  });
  assert.equal(dedupedForensics.length, 1);
  assert.equal(dedupedForensics[0].path, 'src/config.js');

  // Forensics mode must also deduplicate live HEAD secrets matched on (uri, line) even when Commit SHA is set
  const dedupedHeadForensics = deduplicateGitleaksFindings(normalizedForensics, {
    profile: 'forensics',
    secretFindings: [{ path: 'src/other.js', line: 9 }],
  });
  assert.equal(dedupedHeadForensics.length, 1);
  assert.equal(dedupedHeadForensics[0].path, 'src/config.js');

  // End-to-end runner deduplication check in deep profile
  const repoDir = await mkdtemp(join(tmpdir(), 'kaira-gitleaks-runner-'));
  t.after(() => rm(repoDir, { recursive: true, force: true }));
  await writeFile(join(repoDir, 'app.js'), `const AWS_KEY = "${rawAws}";\n`, 'utf8');

  const auditRes = await runAudit({
    repoRoot: repoDir,
    outDir: join(repoDir, '.kaira-audit'),
    profile: 'deep',
    skipAdapters: ['ast-grep', 'ruff', 'mypy', 'clippy', 'osv-scanner', 'semgrep', 'bandit', 'hygiene-compliance', 'floor-guard'],
    binaryFinder: (bin) => (bin === 'gitleaks' ? '/fake/gitleaks' : null),
    commandRunner: async () => ({
      exitCode: 1,
      stdout: JSON.stringify([
        {
          RuleID: 'aws-access-token',
          Description: 'AWS Access Key',
          File: 'app.js',
          StartLine: 1,
          StartColumn: 17,
          Secret: rawAws,
          Match: rawAws,
        },
        {
          RuleID: 'custom-token',
          Description: 'Custom Secret',
          File: 'app.js',
          StartLine: 4,
          StartColumn: 1,
          Secret: 'tok-9876543210abcdef',
          Match: 'tok-9876543210abcdef',
        },
      ]),
      stderr: '',
      timedOut: false,
    }),
  });
  const glRun = auditRes.sarifLog.runs.find((r) => r.tool.driver.properties.kaira.adapterId === 'gitleaks');
  assert.ok(glRun);
  assert.equal(glRun.results.length, 1, 'duplicate on (app.js, 1) must be suppressed');
  assert.equal(glRun.results[0].locations[0].physicalLocation.region.startLine, 4);
  assert.equal(JSON.stringify(auditRes.sarifLog).includes(rawAws), false);
});

test('banditAdapter enforces Python marker gating, buildCommand, severity mapping, and doctor registration', async (t) => {
  const deep = selectAdapters({ profile: 'deep' });
  assert.ok(deep.selected.includes('bandit'));

  assert.equal(banditAdapter.detectEligibility('/repo', ['src/index.js']).eligible, false);
  assert.equal(banditAdapter.detectEligibility('/repo', ['requirements-dev.txt']).eligible, true);
  assert.equal(banditAdapter.detectEligibility('/repo', ['setup.py']).eligible, true);
  assert.equal(banditAdapter.detectEligibility('/repo', ['app/main.py']).eligible, true);

  const cmd = banditAdapter.buildCommand('/repo');
  assert.deepEqual(cmd.args, ['-f', 'json', '-q', '-r', '.', '-x', '.git,node_modules,.venv,vendor']);
  assert.deepEqual(cmd.okExitCodes, [0, 1]);

  const findings = banditAdapter.normalize(
    JSON.stringify({
      results: [
        { test_id: 'B602', issue_severity: 'HIGH', filename: './app/run.py', line_number: 12, col_offset: 4, issue_text: 'subprocess shell=True' },
        { test_id: 'B101', issue_severity: 'LOW', filename: 'app/run.py', line_number: 20, issue_text: 'assert used' },
        { test_id: 'B301', issue_severity: 'MEDIUM', filename: 'app/run.py', line_number: 30, issue_text: 'pickle load' },
      ],
    }),
    '',
    { repoRoot: '/repo' }
  );

  assert.equal(findings.length, 3);
  assert.deepEqual(
    findings.map((f) => [f.ruleId, f.level, f.path, f.line]),
    [
      ['bandit/B602', 'error', 'app/run.py', 12],
      ['bandit/B101', 'note', 'app/run.py', 20],
      ['bandit/B301', 'warning', 'app/run.py', 30],
    ]
  );

  const pyRepo = await mkdtemp(join(tmpdir(), 'kaira-bandit-runner-'));
  t.after(() => rm(pyRepo, { recursive: true, force: true }));
  await writeFile(join(pyRepo, 'app.py'), 'print("ok")\n', 'utf8');

  const res = await runAudit({
    repoRoot: pyRepo,
    outDir: join(pyRepo, '.kaira-audit'),
    profile: 'deep',
    skipAdapters: ['ast-grep', 'ruff', 'mypy', 'clippy', 'osv-scanner', 'semgrep', 'gitleaks', 'hygiene-compliance', 'floor-guard'],
    binaryFinder: (bin) => (bin === 'bandit' ? '/fake/bandit' : null),
    commandRunner: async () => ({
      exitCode: 1,
      stdout: JSON.stringify({
        results: [{ test_id: 'B608', issue_severity: 'HIGH', filename: 'app.py', line_number: 1, issue_text: 'SQL injection vector' }],
      }),
      stderr: '',
      timedOut: false,
    }),
  });
  const banditRun = res.sarifLog.runs.find((r) => r.tool.driver.properties.kaira.adapterId === 'bandit');
  assert.ok(banditRun);
  assert.equal(banditRun.results[0].ruleId, 'bandit/B608');
  assert.equal(banditRun.results[0].level, 'error');

  const doctorReport = await runDoctor({ pathEnv: '' });
  const ids = doctorReport.checks.adapters.map((a) => a.id);
  assert.ok(ids.includes('gitleaks'));
  assert.ok(ids.includes('bandit'));
});
