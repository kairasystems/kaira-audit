import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import {
  HARDENED_GIT_PREFIX,
  loadRepoConfig,
  spawnHardenedGit,
} from '../src/engine/index.mjs';
import { gitForensicsAdapter } from '../src/engine/adapters/git-forensics.mjs';
import { createViewerServer } from '../src/viewer/server.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');
const cliPath = join(repoRoot, 'cli', 'kaira-audit.mjs');

const execFileAsync = promisify(execFile);

async function initTempGitRepo(t, prefix = 'kaira-git-test-') {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@kaira.local'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'Kaira Test'], { cwd: dir });
  return dir;
}

test('spawnHardenedGit neutralizes malicious .git/config fsmonitor/textconv and loadRepoConfig parses forensics bounds', async (t) => {
  assert.ok(HARDENED_GIT_PREFIX.includes('core.fsmonitor=false'));
  assert.ok(HARDENED_GIT_PREFIX.includes('--no-optional-locks'));

  const repo = await initTempGitRepo(t, 'kaira-git-malicious-');
  const markerFile = join(repo, 'pwned.txt');
  await writeFile(join(repo, 'a.txt'), 'hello\n');
  await execFileAsync('git', ['add', '.'], { cwd: repo });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: repo });

  const maliciousCmd = `${process.execPath.replace(/\\/g, '/')} -e "require('fs').writeFileSync('${markerFile.replace(/\\/g, '/')}','PWNED')"`;
  await execFileAsync('git', ['config', 'core.fsmonitor', maliciousCmd], { cwd: repo });
  await execFileAsync('git', ['config', 'diff.evil.textconv', maliciousCmd], { cwd: repo });
  await writeFile(join(repo, '.gitattributes'), '*.txt diff=evil\n');

  const proc = spawnHardenedGit(['log', '--raw', '--no-textconv', '--no-ext-diff', '-n', '1'], { cwd: repo });
  const { exitCode } = await proc.waitForExit();
  assert.equal(exitCode, 0);
  assert.equal(fs.existsSync(markerFile), false, 'malicious fsmonitor/textconv must never execute');

  await writeFile(
    join(repo, '.kaira-audit.json'),
    JSON.stringify({ forensics: { maxCommits: 250, maxBlobs: 500, bloatWarnBytes: 1048576 } })
  );
  const cfg = await loadRepoConfig(repo);
  assert.equal(cfg.forensics.maxCommits, 250);
  assert.equal(cfg.forensics.maxBlobs, 500);
});

test('gitForensicsAdapter detects historical deleted secret with earliest commit_sha, blob_oid, and zero secret bytes', async (t) => {
  const repo = await initTempGitRepo(t, 'kaira-git-hist-');
  const syntheticSecret = 'AKIA' + 'IOSFODNN7EXAMPLE';

  await writeFile(join(repo, 'creds.js'), `export const KEY = "${syntheticSecret}";\n`);
  await execFileAsync('git', ['add', '.'], { cwd: repo });
  await execFileAsync('git', ['commit', '-m', 'add secret'], { cwd: repo });
  const commit1 = (await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: repo })).stdout.trim();

  await writeFile(join(repo, 'creds.js'), 'export const KEY = process.env.KEY;\n');
  await execFileAsync('git', ['add', '.'], { cwd: repo });
  await execFileAsync('git', ['commit', '-m', 'remove secret'], { cwd: repo });

  const res = await gitForensicsAdapter.run({ repoRoot: repo, workingTreeSecretsActive: true });
  const secFindings = res.findings.filter((f) => f.category === 'secret');
  assert.equal(secFindings.length, 1);
  assert.equal(secFindings[0].in_head, false);
  assert.equal(secFindings[0].level, 'error');
  assert.equal(secFindings[0].commit_sha, commit1);
  assert.ok(secFindings[0].blob_oid && secFindings[0].blob_oid.length === 40);
  assert.equal(secFindings[0].snippet, null);

  const raw = JSON.stringify(res);
  assert.equal(raw.includes(syntheticSecret), false);
  assert.equal(raw.includes(syntheticSecret.slice(0, 10)), false);
});

test('gitForensicsAdapter deduplicates live HEAD secret via RAM-only HMAC across edits and respects single-owner split', async (t) => {
  const repo = await initTempGitRepo(t, 'kaira-git-live-');
  const liveSecret = 'ghp_' + 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8';

  await writeFile(join(repo, 'live.js'), `export const T = "${liveSecret}";\n`);
  await execFileAsync('git', ['add', '.'], { cwd: repo });
  await execFileAsync('git', ['commit', '-m', 'c1'], { cwd: repo });

  // Edit unrelated line -> blob_oid changes while secret remains live in HEAD
  await writeFile(join(repo, 'live.js'), `// edited\nexport const T = "${liveSecret}";\n`);
  await execFileAsync('git', ['add', '.'], { cwd: repo });
  await execFileAsync('git', ['commit', '-m', 'c2'], { cwd: repo });

  const withFastActive = await gitForensicsAdapter.run({ repoRoot: repo, workingTreeSecretsActive: true });
  assert.equal(withFastActive.findings.filter((f) => f.category === 'secret').length, 0);

  const withFastSkipped = await gitForensicsAdapter.run({ repoRoot: repo, workingTreeSecretsActive: false });
  const emitted = withFastSkipped.findings.filter((f) => f.category === 'secret');
  assert.equal(emitted.length, 1);
  assert.equal(emitted[0].in_head, true);
});

test('gitForensicsAdapter reports truncation partialHistory, binary bloat thresholds, LFS pointer ignore, and non-Git skip', async (t) => {
  const repo = await initTempGitRepo(t, 'kaira-git-bloat-');
  const bigBuf = Buffer.alloc(1024 * 1024 + 512, 0x00);
  await writeFile(join(repo, 'big.bin'), bigBuf);
  await writeFile(
    join(repo, 'model.lfs'),
    'version https://git-lfs.github.com/spec/v1\noid sha256:' + 'a'.repeat(64) + '\nsize 50000000\n'
  );
  await execFileAsync('git', ['add', '.'], { cwd: repo });
  await execFileAsync('git', ['commit', '-m', 'c1'], { cwd: repo });

  await writeFile(join(repo, 'note.txt'), 'v2\n');
  await execFileAsync('git', ['add', '.'], { cwd: repo });
  await execFileAsync('git', ['commit', '-m', 'c2'], { cwd: repo });

  const res = await gitForensicsAdapter.run({
    repoRoot: repo,
    maxCommits: 1,
    bloatWarnBytes: 1024 * 1024,
    bloatErrorBytes: 10 * 1024 * 1024,
  });
  assert.equal(res.partialHistory, true);
  assert.ok(res.notifications.some((n) => n.level === 'warning'));
  const bloat = res.findings.filter((f) => f.ruleId === 'git-forensics/blob-bloat');
  assert.equal(bloat.length, 1);
  assert.equal(bloat[0].level, 'warning');
  assert.equal(bloat[0].path, 'big.bin');

  const nonGitDir = await mkdtemp(join(tmpdir(), 'kaira-nongit-'));
  t.after(() => rm(nonGitDir, { recursive: true, force: true }));
  const nonGitRes = await gitForensicsAdapter.run({ repoRoot: nonGitDir });
  assert.equal(nonGitRes.findings.length, 0);
  assert.ok(nonGitRes.notifications.some((n) => n.level === 'note'));
});

test('Integration Checkpoint 2: kaira-audit scan . --profile forensics -> viewer serves valid secret-safe bundle', async (t) => {
  const outDir = await mkdtemp(join(tmpdir(), 'kaira-cp2-'));
  t.after(() => rm(outDir, { recursive: true, force: true }));

  const { stdout } = await execFileAsync(
    process.execPath,
    [cliPath, 'scan', '.', '--profile', 'forensics', '--max-commits', '15', '--out', outDir],
    { cwd: repoRoot }
  );
  assert.match(stdout, /kaira-audit scan \(PASS\)/);

  const manifest = JSON.parse(await readFile(join(outDir, 'manifest.json'), 'utf8'));
  assert.equal(manifest.profile, 'forensics');
  assert.equal(manifest.partialHistory, true);

  const sarif = JSON.parse(await readFile(join(outDir, 'findings.sarif.json'), 'utf8'));
  assert.ok(sarif.runs.some((r) => r.tool.driver.properties.kaira.adapterId === 'git-forensics'));

  const server = await createViewerServer({ bundleDir: outDir, uiRoot: repoRoot });
  await new Promise((res) => server.listen(0, '127.0.0.1', res));
  t.after(() => new Promise((res) => server.close(res)));
  const port = server.address().port;

  const bundleStatus = await new Promise((resolveStatus, rejectStatus) => {
    const req = http.get(`http://127.0.0.1:${port}/__kaira/bundle`, (res) => {
      res.resume();
      res.on('end', () => resolveStatus(res.statusCode));
    });
    req.on('error', rejectStatus);
  });
  assert.equal(bundleStatus, 200);
});
