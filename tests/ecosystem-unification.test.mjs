import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import {
  ConfigValidationError,
  SPDX_SNAPSHOT_META,
  floorGuardAdapter,
  getCapabilitiesPayload,
  loadKairaIgnorePatterns,
  loadRepoConfig,
  renderWorkflowYaml,
  runAudit,
  scanHygieneCompliance,
} from '../src/engine/index.mjs';
import { loadBundleFromDir } from '../src/viewer/server.mjs';
import { runCli } from '../cli/kaira-audit.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');

function createIo() {
  let out = '';
  let err = '';
  return {
    stdout: { write: (s) => { out += String(s); } },
    stderr: { write: (s) => { err += String(s); } },
    getOut: () => out,
    getErr: () => err,
  };
}

test('ci-init pins all generated GitHub/Forgejo Actions to 40-char commit SHAs', () => {
  const yaml = renderWorkflowYaml({ platform: 'github', profile: 'deep' });
  assert.doesNotMatch(yaml, /uses:\s*actions\/[^@\s]+@v\d+/);
  assert.match(yaml, /uses:\s*actions\/checkout@[0-9a-f]{40}/);
  assert.match(yaml, /uses:\s*actions\/setup-node@[0-9a-f]{40}/);
  assert.match(yaml, /uses:\s*actions\/upload-artifact@[0-9a-f]{40}/);
});

test('SPDX 3.29 snapshot has SHA-256 provenance and eliminates false positives on valid SPDX 3.29 IDs', () => {
  assert.equal(SPDX_SNAPSHOT_META.spdxListVersion, '3.29.0');
  assert.match(SPDX_SNAPSHOT_META.sourceSha256, /^[0-9a-f]{64}$/);
  assert.ok(SPDX_SNAPSHOT_META.count >= 100);

  const validFindings = scanHygieneCompliance([
    { path: 'package.json', content: JSON.stringify({ name: 'a', license: 'Apache-2.0 WITH LLVM-exception' }) },
    { path: 'LICENSE', content: 'Apache License, Version 2.0, January 2004' },
  ]);
  assert.equal(validFindings.some((f) => f.ruleId === 'compliance/spdx-license'), false);

  const euplFindings = scanHygieneCompliance([
    { path: 'package.json', content: JSON.stringify({ name: 'b', license: 'EUPL-1.2' }) },
    { path: 'LICENSE', content: 'European Union Public Licence v. 1.2' },
  ]);
  assert.equal(euplFindings.some((f) => f.ruleId === 'compliance/spdx-license'), false);

  const invalidFindings = scanHygieneCompliance([
    { path: 'package.json', content: JSON.stringify({ name: 'c', license: 'Custom-Proprietary-1.0' }) },
  ]);
  assert.ok(invalidFindings.some((f) => f.ruleId === 'compliance/spdx-license'));
});

test('floorGuardAdapter delegates to external SARIF spoke and falls back with explicit notification when unavailable', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'kaira-fg-spoke-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'Test'], { cwd: dir });
  await writeFile(join(dir, 'index.js'), 'export const a = 1;\n', 'utf8');
  await execFileAsync('git', ['add', 'index.js'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });
  const stubLine = ['export function f() { throw new ', 'Error("not ', 'implemented"); }\n'].join('');
  await writeFile(join(dir, 'index.js'), stubLine, 'utf8');

  const mockSpoke = join(dir, 'mock-floor-guard.mjs');
  await writeFile(
    mockSpoke,
    `const sarif = {
      version: '2.1.0',
      runs: [{
        tool: { driver: { name: 'floor-guard' } },
        results: [{
          ruleId: 'KAIRA-KIT-STUB',
          level: 'error',
          message: { text: '[unfinished-work] index.js:1' },
          locations: [{ physicalLocation: { artifactLocation: { uri: 'index.js' }, region: { startLine: 1 } } }],
          partialFingerprints: { 'kaira/v1': '0123456789abcdef0123456789abcdef' }
        }]
      }]
    };
    process.stdout.write(JSON.stringify(sarif));
    process.exit(1);\n`,
    'utf8'
  );

  const delegated = await floorGuardAdapter.run({ repoRoot: dir, floorGuardBin: mockSpoke });
  assert.equal(delegated.delegated, true);
  assert.equal(delegated.findings.length, 1);
  assert.equal(delegated.findings[0].ruleId, 'KAIRA-KIT-STUB');
  assert.equal(delegated.findings[0].externalFingerprint, '0123456789abcdef0123456789abcdef');

  const fallback = await floorGuardAdapter.run({ repoRoot: dir, forceFallback: true });
  assert.equal(fallback.delegated, false);
  assert.ok(fallback.notifications.some((n) => /fallback/i.test(n.message)));
  assert.ok(fallback.findings.some((f) => f.ruleId === 'floor-guard/unfinished-work'));
});

test('supports .kaira.json#audit fallback, .kaira/ignore, --capabilities, --exclude-rules, and unified .kaira/reports/*.sarif ingestion', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'kaira-unified-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  await writeFile(join(dir, '.kaira.json'), '[]\n', 'utf8');
  await assert.rejects(() => loadRepoConfig(dir), ConfigValidationError);

  await writeFile(join(dir, '.kaira.json'), JSON.stringify({ audit: 'bad' }), 'utf8');
  await assert.rejects(() => loadRepoConfig(dir), ConfigValidationError);

  await writeFile(join(dir, '.kaira.json'), JSON.stringify({ audit: { profile: 'fast', exclude: ['gen/**'] } }), 'utf8');
  const cfg = await loadRepoConfig(dir);
  assert.equal(cfg.exists, true);
  assert.equal(cfg.source, '.kaira.json');
  assert.deepEqual(cfg.exclude, ['gen/**']);

  await mkdir(join(dir, '.kaira', 'reports'), { recursive: true });
  await writeFile(join(dir, '.kaira', 'ignore'), '# ignore\ndist/\n', 'utf8');
  assert.deepEqual(loadKairaIgnorePatterns(dir), ['dist/']);

  const capIo = createIo();
  const capCode = await runCli(['node', 'kaira-audit', '--capabilities'], capIo);
  assert.equal(capCode, 0);
  const cap = JSON.parse(capIo.getOut());
  assert.equal(cap.protocol, 'kaira-spoke/v1');
  assert.equal(cap.tool, 'kaira-audit');
  assert.deepEqual(cap, getCapabilitiesPayload(cap.version));

  await writeFile(join(dir, 'index.js'), 'export const x = 1;\n', 'utf8');
  const extSarif = {
    version: '2.1.0',
    runs: [
      {
        automationDetails: { id: 'kaira-doc/' },
        tool: { driver: { name: 'doc-guard', version: '0.3.0', rules: [] } },
        results: [
          {
            ruleId: 'matrix/missing-artifact',
            level: 'warning',
            message: { text: 'Missing LICENSE' },
            locations: [{ physicalLocation: { artifactLocation: { uri: 'LICENSE', uriBaseId: '%SRCROOT%' }, region: { startLine: 1 } } }],
            partialFingerprints: { 'kaira/v1': 'abcdef0123456789abcdef0123456789' },
          },
        ],
      },
    ],
  };
  await writeFile(join(dir, '.kaira', 'reports', 'doc.sarif.json'), JSON.stringify(extSarif, null, 2), 'utf8');

  const scanRes = await runAudit({
    repoRoot: dir,
    profile: 'fast',
    skipAdapters: ['ast-grep', 'ruff', 'floor-guard'],
    excludeRules: ['graph-ast/*'],
  });
  assert.equal(scanRes.exitCode, 0);

  const loaded = await loadBundleFromDir(join(dir, '.kaira-audit'));
  assert.ok(loaded.sarif.runs.some((r) => r.tool?.driver?.name === 'doc-guard'));
  assert.ok(loaded.manifest.externalReports.length === 1);

  for (const svg of ['logo.svg', 'header-light.svg', 'header-dark.svg']) {
    const raw = await readFile(join(repoRoot, 'assets', svg), 'utf8');
    assert.equal(/#00ff9d|#22d3ee|#a78bfa/i.test(raw), false, `Legacy neon hex in assets/${svg}`);
    assert.equal(/rx="[1-9]/.test(raw), false, `Rounded corner in assets/${svg}`);
  }
});
