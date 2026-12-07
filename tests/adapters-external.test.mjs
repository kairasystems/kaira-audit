import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { ConfigValidationError, loadRepoConfig } from '../src/engine/config.mjs';
import { astGrepAdapter } from '../src/engine/adapters/ast-grep.mjs';
import { ruffAdapter } from '../src/engine/adapters/ruff.mjs';
import { mypyAdapter } from '../src/engine/adapters/mypy.mjs';
import { clippyAdapter } from '../src/engine/adapters/clippy.mjs';
import { osvScannerAdapter } from '../src/engine/adapters/osv-scanner.mjs';
import { semgrepAdapter } from '../src/engine/adapters/semgrep.mjs';

test('loadRepoConfig loads declarative .kaira-audit.json and rejects forbidden executable keys or corrupt JSON', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'kaira-cfg-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const emptyCfg = await loadRepoConfig(dir);
  assert.equal(emptyCfg.exists, false);
  assert.deepEqual(emptyCfg.require, []);

  await writeFile(
    join(dir, '.kaira-audit.json'),
    JSON.stringify({
      profile: 'deep',
      archetypes: ['cli', 'library'],
      require: ['ast-grep'],
      skip: ['semgrep'],
      adapters: { ruff: { enabled: true, timeoutMs: 15000 } },
    })
  );
  const loaded = await loadRepoConfig(dir);
  assert.equal(loaded.exists, true);
  assert.equal(loaded.profile, 'deep');
  assert.deepEqual(loaded.require, ['ast-grep']);
  assert.equal(loaded.adapters.ruff.timeoutMs, 15000);

  for (const forbidden of ['plugins', 'hooks', 'scripts', 'exec', 'command']) {
    await writeFile(join(dir, '.kaira-audit.json'), JSON.stringify({ [forbidden]: ['./evil.mjs'] }));
    await assert.rejects(
      loadRepoConfig(dir),
      (err) => err instanceof ConfigValidationError && err.exitCode === 2
    );
  }

  await writeFile(join(dir, '.kaira-audit.json'), '{not-json');
  await assert.rejects(
    loadRepoConfig(dir),
    (err) => err instanceof ConfigValidationError && err.exitCode === 2
  );
});

test('all 6 external adapters enforce marker gating, zero-shell argv, and deterministic fixture normalization', async (t) => {
  const emptyDir = await mkdtemp(join(tmpdir(), 'kaira-adp-empty-'));
  const richDir = await mkdtemp(join(tmpdir(), 'kaira-adp-rich-'));
  t.after(() => Promise.all([rm(emptyDir, { recursive: true, force: true }), rm(richDir, { recursive: true, force: true })]));

  await mkdir(join(richDir, 'src'), { recursive: true });
  await writeFile(join(richDir, 'sgconfig.yml'), 'ruleDirs: [./rules]\n');
  await writeFile(join(richDir, 'pyproject.toml'), '[project]\nname = "demo"\n');
  await writeFile(join(richDir, 'Cargo.toml'), '[package]\nname = "demo"\n');
  await writeFile(join(richDir, 'package-lock.json'), '{"lockfileVersion": 3}\n');
  await writeFile(join(richDir, 'src', 'app.py'), 'print(1)\n');

  const richFiles = ['sgconfig.yml', 'pyproject.toml', 'Cargo.toml', 'package-lock.json', 'src/app.py'];

  // 1. ast-grep
  assert.equal(astGrepAdapter.detectEligibility(emptyDir, []).eligible, false);
  const sgElig = astGrepAdapter.detectEligibility(richDir, richFiles);
  assert.equal(sgElig.eligible, true);
  assert.ok(astGrepAdapter.buildCommand(richDir, sgElig).args.includes('--json'));
  const sgFindings = astGrepAdapter.normalize(
    JSON.stringify([{ ruleId: 'no-eval', severity: 'error', message: 'no eval', file: 'src/a.js', range: { start: { line: 4, column: 2 } }, lines: 'eval(x)' }]),
    '',
    { repoRoot: richDir }
  );
  assert.equal(sgFindings.length, 1);
  assert.equal(sgFindings[0].ruleId, 'ast-grep/no-eval');
  assert.equal(sgFindings[0].level, 'error');
  assert.equal(sgFindings[0].line, 5);

  // 2. ruff
  assert.equal(ruffAdapter.detectEligibility(emptyDir, []).eligible, false);
  assert.equal(ruffAdapter.detectEligibility(richDir, richFiles).eligible, true);
  assert.ok(ruffAdapter.buildCommand(richDir).args.includes('json'));
  const ruffFindings = ruffAdapter.normalize(
    JSON.stringify([{ code: 'S602', message: 'shell=True', filename: join(richDir, 'src', 'app.py'), location: { row: 9, column: 1 } }]),
    '',
    { repoRoot: richDir }
  );
  assert.equal(ruffFindings[0].ruleId, 'ruff/S602');
  assert.equal(ruffFindings[0].level, 'error');
  assert.equal(ruffFindings[0].path, 'src/app.py');

  // 3. mypy
  assert.equal(mypyAdapter.detectEligibility(emptyDir, []).eligible, false);
  assert.equal(mypyAdapter.detectEligibility(richDir, richFiles).eligible, true);
  const mypyFindings = mypyAdapter.normalize(
    JSON.stringify({ file: 'src/app.py', line: 3, column: 5, message: 'Incompatible type', code: 'assignment', severity: 'error' }) + '\n',
    '',
    { repoRoot: richDir }
  );
  assert.equal(mypyFindings[0].ruleId, 'mypy/assignment');
  assert.equal(mypyFindings[0].level, 'error');
  assert.equal(mypyFindings[0].line, 3);

  // 4. clippy
  assert.equal(clippyAdapter.detectEligibility(emptyDir, []).eligible, false);
  assert.equal(clippyAdapter.detectEligibility(richDir, richFiles).eligible, true);
  const clippyFindings = clippyAdapter.normalize(
    JSON.stringify({
      reason: 'compiler-message',
      message: {
        level: 'warning',
        message: 'unused variable',
        code: { code: 'clippy::unused_var' },
        spans: [{ file_name: 'src/main.rs', line_start: 12, column_start: 9, is_primary: true }],
      },
    }) + '\n',
    '',
    { repoRoot: richDir }
  );
  assert.equal(clippyFindings[0].ruleId, 'clippy/clippy::unused_var');
  assert.equal(clippyFindings[0].level, 'warning');
  assert.equal(clippyFindings[0].line, 12);

  // 5. osv-scanner
  assert.equal(osvScannerAdapter.detectEligibility(emptyDir, []).eligible, false);
  assert.equal(osvScannerAdapter.detectEligibility(richDir, richFiles).eligible, true);
  const osvFindings = osvScannerAdapter.normalize(
    JSON.stringify({
      results: [
        {
          source: { path: join(richDir, 'package-lock.json') },
          packages: [{ package: { name: 'lodash', version: '4.17.15' }, vulnerabilities: [{ id: 'GHSA-1234', summary: 'Prototype pollution', database_specific: { severity: 'HIGH' } }] }],
        },
      ],
    }),
    '',
    { repoRoot: richDir }
  );
  assert.equal(osvFindings[0].ruleId, 'osv-scanner/GHSA-1234');
  assert.equal(osvFindings[0].level, 'error');
  assert.equal(osvFindings[0].path, 'package-lock.json');

  // 6. semgrep
  assert.equal(semgrepAdapter.detectEligibility(emptyDir, []).eligible, false);
  assert.equal(semgrepAdapter.detectEligibility(richDir, richFiles).eligible, true);
  const semgrepFindings = semgrepAdapter.normalize(
    JSON.stringify({
      results: [{ check_id: 'python.lang.security.audit.exec', path: 'src/app.py', start: { line: 7, col: 1 }, extra: { message: 'Avoid exec', severity: 'ERROR', lines: 'exec(x)' } }],
    }),
    '',
    { repoRoot: richDir }
  );
  assert.equal(semgrepFindings[0].ruleId, 'semgrep/python.lang.security.audit.exec');
  assert.equal(semgrepFindings[0].level, 'error');
  assert.equal(semgrepFindings[0].line, 7);
});
