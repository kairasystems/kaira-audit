import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import { ENGINE_VERSION, runDoctor } from '../src/engine/index.mjs';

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

test('bare invocation and --help print 4 commands and exit 0', async () => {
  for (const args of [[], ['--help'], ['-h']]) {
    const res = await runCliProcess(args);
    assert.equal(res.code, 0, `expected exit 0 for ${JSON.stringify(args)}: ${res.stderr}`);
    assert.match(res.stdout, /\bscan\b/);
    assert.match(res.stdout, /\bview\b/);
    assert.match(res.stdout, /\bbaseline\b/);
    assert.match(res.stdout, /\bdoctor\b/);
  }
});

test('unknown subcommand and unknown flag exit 2 with error on stderr', async () => {
  const badCmd = await runCliProcess(['bogus']);
  assert.equal(badCmd.code, 2);
  assert.match(badCmd.stderr, /unknown command/i);

  const badFlag = await runCliProcess(['doctor', '--bogus']);
  assert.equal(badFlag.code, 2);
  assert.match(badFlag.stderr, /unknown option/i);
});

test('kaira-audit doctor and doctor --json verify Node >=18, vendor manifest/WASMs, git, and PATH adapters', async () => {
  const textRes = await runCliProcess(['doctor']);
  assert.equal(textRes.code, 0, `doctor failed: ${textRes.stderr}`);
  assert.match(textRes.stdout, /node/i);
  assert.match(textRes.stdout, /vendor/i);
  assert.match(textRes.stdout, /wasm/i);

  const jsonRes = await runCliProcess(['doctor', '--json']);
  assert.equal(jsonRes.code, 0, `doctor --json failed: ${jsonRes.stderr}`);
  const report = JSON.parse(jsonRes.stdout);
  assert.equal(report.ok, true);
  assert.equal(report.exitCode, 0);
  assert.equal(report.checks.node.ok, true);
  assert.equal(report.checks.vendor.ok, true);
  assert.equal(report.checks.vendor.assetCount, 35);
  assert.ok(report.checks.vendor.wasmCount >= 18);
  assert.ok(Array.isArray(report.checks.adapters));
  assert.equal(report.checks.adapters.length, 8);
  assert.ok(report.checks.adapters.some((a) => a.id === 'gitleaks'));
  assert.ok(report.checks.adapters.some((a) => a.id === 'bandit'));
});

test('runDoctor fails closed (exitCode 2) on Node <18 or broken vendor assets, but stays healthy when optional adapters are missing', async (t) => {
  assert.equal(typeof ENGINE_VERSION, 'string');

  const oldNode = await runDoctor({ packageRoot: repoRoot, nodeVersion: '16.20.0' });
  assert.equal(oldNode.ok, false);
  assert.equal(oldNode.exitCode, 2);
  assert.equal(oldNode.checks.node.ok, false);

  const brokenDir = await mkdtemp(join(tmpdir(), 'kaira-doctor-broken-'));
  t.after(() => rm(brokenDir, { recursive: true, force: true }));
  await mkdir(join(brokenDir, 'vendor'), { recursive: true });
  await writeFile(
    join(brokenDir, 'vendor', 'manifest.json'),
    JSON.stringify({ version: 1, assets: [{ file: 'missing.wasm', sha256: '0000' }] })
  );
  const brokenVendor = await runDoctor({ packageRoot: brokenDir });
  assert.equal(brokenVendor.ok, false);
  assert.equal(brokenVendor.exitCode, 2);
  assert.equal(brokenVendor.checks.vendor.ok, false);

  const noOptionalTools = await runDoctor({
    packageRoot: repoRoot,
    pathEnv: '',
    secondOpinionCandidates: [],
  });
  assert.equal(noOptionalTools.ok, true);
  assert.equal(noOptionalTools.exitCode, 0);
  assert.equal(noOptionalTools.checks.adapters.every((a) => a.found === false), true);
});

test('packaging, dual MIT attribution, and .gitignore satisfy ADR 0008', async () => {
  const pkg = JSON.parse(await readFile(join(repoRoot, 'package.json'), 'utf8'));
  assert.equal(pkg.name, '@kairasystems/kaira-audit');
  assert.equal(pkg.private, true);
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.license, 'MIT');
  assert.equal(pkg.bin['kaira-audit'], './cli/kaira-audit.mjs');
  assert.equal(pkg.bin.codeflow, undefined);
  assert.equal(pkg.exports['.'], './src/engine/index.mjs');
  assert.equal(Object.keys(pkg.dependencies || {}).length, 0);
  assert.equal(pkg.repository, undefined);

  const license = await readFile(join(repoRoot, 'LICENSE'), 'utf8');
  assert.match(license, /Copyright \(c\) 2026 Kaira Systems/);
  assert.match(license, /Copyright \(c\) 2026 Braedon Saunders/);

  const notices = await readFile(join(repoRoot, 'THIRD_PARTY_NOTICES.md'), 'utf8');
  assert.match(notices, /braedonsaunders\/codeflow/);
  assert.match(notices, /vendor\/THIRD_PARTY_NOTICES\.md/);

  const gitignore = await readFile(join(repoRoot, '.gitignore'), 'utf8');
  assert.match(gitignore, /^\.kaira-audit\/$/m);
});

test('ast-grep security rules fail on deliberate violations, ignore regex.exec(), and pass on clean src/ + cli/', async (t) => {
  const scratch = await mkdtemp(join(tmpdir(), 'kaira-sg-'));
  t.after(() => rm(scratch, { recursive: true, force: true }));

  const violationFile = join(scratch, 'violations.mjs');
  await writeFile(
    violationFile,
    [
      "import { exec, execSync } from 'node:child_process';",
      "import vm from 'node:vm';",
      "execSync('echo hi');",
      "const opts = { shell: true };",
      "const s = new vm.Script('1+1');",
      "const a = eval('1+1');",
      "const f = new Function('return 1');",
      "const ep = '/__codeflow/file';",
      'export { exec, opts, s, a, f, ep };',
    ].join('\n')
  );

  const sgConfig = join(repoRoot, 'scripts', 'ast-grep', 'sgconfig.yml');
  let violationExit = 0;
  let violationOut = '';
  try {
    const res = await execFileAsync('ast-grep', ['scan', '--config', sgConfig, violationFile], {
      cwd: repoRoot,
    });
    violationOut = res.stdout + res.stderr;
  } catch (err) {
    violationExit = typeof err.code === 'number' ? err.code : 1;
    violationOut = (err.stdout || '') + (err.stderr || '');
  }
  assert.notEqual(violationExit, 0, 'ast-grep must fail on deliberate violations');
  for (const ruleId of [
    'no-child-process-exec',
    'no-shell-true',
    'no-vm-script',
    'no-eval-or-function',
    'no-codeflow-file-endpoint',
  ]) {
    assert.match(violationOut, new RegExp(ruleId), `expected rule ${ruleId} to fire`);
  }

  const benignFile = join(scratch, 'benign.mjs');
  await writeFile(benignFile, "export const m = /abc/.exec('abcdef');\n");
  const benignRes = await execFileAsync('ast-grep', ['scan', '--config', sgConfig, benignFile], {
    cwd: repoRoot,
  });
  assert.equal(benignRes.stdout.trim(), '');

  const cleanRes = await execFileAsync('ast-grep', ['scan', '--config', sgConfig, 'src', 'cli'], {
    cwd: repoRoot,
  });
  assert.equal(cleanRes.stdout.trim(), '');
});
