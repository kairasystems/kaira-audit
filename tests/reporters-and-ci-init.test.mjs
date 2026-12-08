import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import {
  PreWriteLeakGuardError,
  detectCiPlatform,
  escapeXml,
  renderJunitReport,
  renderMarkdownReport,
  runAudit,
  runCiInit,
} from '../src/engine/index.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');
const cliPath = join(repoRoot, 'cli', 'kaira-audit.mjs');

async function runCliProcess(args, cwd = repoRoot) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [cliPath, ...args], { cwd });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return {
      code: typeof err.code === 'number' ? err.code : 1,
      stdout: err.stdout || '',
      stderr: err.stderr || '',
    };
  }
}

function makeSampleBundleObjects() {
  return {
    manifest: {
      schemaVersion: 1,
      toolVersion: '0.1.0',
      generatedAt: '2026-12-08T00:00:00.000Z',
      repo: 'demo-repo',
      profile: 'fast',
      summary: {
        total: 2,
        errors: 1,
        warnings: 1,
        notes: 0,
        suppressed: 0,
        coverage: { total: 4, covered: 2, candidate: 0, planned: 1, blocked: 0, not_applicable: 1 },
      },
    },
    sarifLog: {
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'kaira-audit/graph-ast', properties: { kaira: { adapterId: 'graph-ast' } } } },
          invocations: [{ executionSuccessful: true, toolExecutionNotifications: [] }],
          results: [
            {
              ruleId: 'graph-ast/sql-injection',
              level: 'error',
              message: { text: 'Unsanitized <script> & "pipe|val"\u202E' },
              locations: [{ physicalLocation: { artifactLocation: { uri: 'src/db.js' }, region: { startLine: 14 } } }],
              properties: { kaira: { priorityScore: 88, priorityTier: 'high' } },
            },
          ],
        },
        {
          tool: { driver: { name: 'kaira-audit/secrets', properties: { kaira: { adapterId: 'secrets' } } } },
          invocations: [{ executionSuccessful: true, toolExecutionNotifications: [] }],
          results: [
            {
              ruleId: 'secret/aws-access-key',
              level: 'warning',
              message: { text: 'Potential AWS Access Key ID detected in src/cfg.js:2 (content redacted)' },
              locations: [{ physicalLocation: { artifactLocation: { uri: 'src/cfg.js' }, region: { startLine: 2 } } }],
              properties: { kaira: { category: 'secret', priorityScore: 95, priorityTier: 'critical' } },
            },
          ],
        },
      ],
    },
    coverageLedger: {
      schemaVersion: 1,
      completeness: 'partial',
      summary: { total: 4, covered: 2, candidate: 0, planned: 1, blocked: 0, not_applicable: 1 },
    },
  };
}

test('renderMarkdownReport and renderJunitReport escape special/control chars and fail closed on leaked secrets', () => {
  const sample = makeSampleBundleObjects();

  const md = renderMarkdownReport(sample);
  assert.match(md, /# Kaira Audit Report/);
  assert.match(md, /graph-ast\/sql-injection/);
  assert.match(md, /src\/db\.js:14/);
  assert.match(md, /\\u202E/);
  assert.equal(md.includes('\u202E'), false);

  const xml = renderJunitReport(sample);
  assert.match(xml, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
  assert.match(xml, /<testsuites\b/);
  assert.match(xml, /<testsuite name="kaira-audit\/graph-ast"/);
  assert.match(xml, /&lt;script&gt; &amp; &quot;pipe\|val&quot;\\u202E/);
  assert.equal(escapeXml('a<b>c&d"e\'f'), 'a&lt;b&gt;c&amp;d&quot;e&apos;f');

  const leakedSecret = 'AKIA' + 'IOSFODNN7EXAMPLE';
  const poisoned = makeSampleBundleObjects();
  poisoned.sarifLog.runs[0].results[0].message.text = `raw ${leakedSecret}`;

  assert.throws(
    () => renderMarkdownReport(poisoned),
    (err) => err instanceof PreWriteLeakGuardError && err.exitCode === 2
  );
  assert.throws(
    () => renderJunitReport(poisoned),
    (err) => err instanceof PreWriteLeakGuardError && err.exitCode === 2
  );
});

test('kaira-audit scan --format sarif,markdown,junit emits leak-checked report.md and junit.xml and rejects invalid --format', async (t) => {
  const targetDir = await mkdtemp(join(tmpdir(), 'kaira-scan-formats-'));
  t.after(() => rm(targetDir, { recursive: true, force: true }));
  await writeFile(join(targetDir, 'index.js'), 'export function add(a, b) { return a + b; }\n', 'utf8');

  const outDir = join(targetDir, '.kaira-audit');
  const res = await runAudit({
    repoRoot: targetDir,
    outDir,
    profile: 'fast',
    skipAdapters: ['ast-grep', 'ruff', 'floor-guard'],
    formats: ['sarif', 'markdown', 'junit'],
  });
  assert.equal(res.exitCode, 0);
  const md = await readFile(join(outDir, 'report.md'), 'utf8');
  const junit = await readFile(join(outDir, 'junit.xml'), 'utf8');
  assert.match(md, /# Kaira Audit Report/);
  assert.match(junit, /<testsuites\b/);

  const badCli = await runCliProcess(['scan', targetDir, '--format', 'sarif,bogus']);
  assert.equal(badCli.code, 2);
  assert.match(badCli.stderr, /format/i);
});

test('detectCiPlatform, runCiInit, and kaira-audit ci init default to Forgejo, avoid private IPs, and fail closed on overwrite without --force', async (t) => {
  const emptyRepo = await mkdtemp(join(tmpdir(), 'kaira-ci-empty-'));
  const ghOnlyRepo = await mkdtemp(join(tmpdir(), 'kaira-ci-gh-'));
  const bothRepo = await mkdtemp(join(tmpdir(), 'kaira-ci-both-'));
  t.after(async () => {
    await rm(emptyRepo, { recursive: true, force: true });
    await rm(ghOnlyRepo, { recursive: true, force: true });
    await rm(bothRepo, { recursive: true, force: true });
  });

  assert.equal(detectCiPlatform(emptyRepo), 'forgejo');

  await mkdir(join(ghOnlyRepo, '.github'), { recursive: true });
  assert.equal(detectCiPlatform(ghOnlyRepo), 'github');

  await mkdir(join(bothRepo, '.github'), { recursive: true });
  await mkdir(join(bothRepo, '.forgejo'), { recursive: true });
  assert.equal(detectCiPlatform(bothRepo), 'forgejo');

  const initRes = await runCiInit({ repoRoot: emptyRepo, profile: 'deep' });
  assert.equal(initRes.platform, 'forgejo');
  const forgejoPath = join(emptyRepo, '.forgejo', 'workflows', 'kaira-audit.yml');
  const yaml = await readFile(forgejoPath, 'utf8');
  assert.match(yaml, /kaira-audit doctor/);
  assert.match(yaml, /kaira-audit scan \. --profile deep --format sarif,markdown,junit/);
  assert.match(yaml, /node-version:\s*'?(?:18|20|22)/);
  assert.equal(/\b(?:100\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+)\b/.test(yaml), false);

  // Without --force, existing workflow must exit 2 without overwriting
  await writeFile(forgejoPath, '# custom workflow\n', 'utf8');
  const overwriteBlocked = await runCliProcess(['ci', 'init', emptyRepo]);
  assert.equal(overwriteBlocked.code, 2);
  assert.equal(await readFile(forgejoPath, 'utf8'), '# custom workflow\n');

  // With --force and --platform both, both workflow files are written cleanly
  const forceBoth = await runCliProcess(['ci', 'init', emptyRepo, '--platform', 'both', '--profile', 'fast', '--force']);
  assert.equal(forceBoth.code, 0, forceBoth.stderr);
  const newForgejo = await readFile(forgejoPath, 'utf8');
  const newGithub = await readFile(join(emptyRepo, '.github', 'workflows', 'kaira-audit.yml'), 'utf8');
  assert.match(newForgejo, /--profile fast --format sarif,markdown,junit/);
  assert.match(newGithub, /--profile fast --format sarif,markdown,junit/);
});

test('renderJunitReport aligns failures with evaluated policy and excludes advisory findings unless failOnConfirmedLlm is enabled', () => {
  const sample = makeSampleBundleObjects();
  sample.sarifLog.runs.push({
    tool: { driver: { name: 'kaira-audit/second-opinion', properties: { kaira: { adapterId: 'second-opinion' } } } },
    invocations: [{ executionSuccessful: true, toolExecutionNotifications: [] }],
    results: [
      {
        ruleId: 'llm/authz-gap',
        level: 'warning',
        message: { text: 'Advisory finding' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/db.js' }, region: { startLine: 5 } } }],
        properties: { kaira: { advisory: true, verdict: 'confirmed' } },
      },
    ],
  });

  // Under failOn='error' and failOnConfirmedLlm=false, only error (sql-injection) emits <failure>
  const strictXml = renderJunitReport({
    ...sample,
    policy: { failOn: 'error', failOnConfirmedLlm: false },
  });
  assert.match(strictXml, /<testsuites[^>]*failures="1"/);

  // Under failOnConfirmedLlm=true, confirmed advisory finding also emits <failure>
  const llmFailXml = renderJunitReport({
    ...sample,
    policy: { failOn: 'error', failOnConfirmedLlm: true },
  });
  assert.match(llmFailXml, /<testsuites[^>]*failures="2"/);

  // Expired waivers in policy must also emit JUnit failure
  const expiredWaiverXml = renderJunitReport({
    ...sample,
    policy: { failOn: 'none', expiredWaivers: [{ fingerprint: 'abc123', expires: '2020-01-01' }] },
  });
  assert.match(expiredWaiverXml, /<testsuites[^>]*failures="1"/);
  assert.match(expiredWaiverXml, /expired-waiver/);
});
