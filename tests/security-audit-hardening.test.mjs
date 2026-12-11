import assert from 'node:assert/strict';
import fs from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import {
  BaselineConfigError,
  ConfigValidationError,
  PreWriteLeakGuardError,
  assertSecretSafePayload,
  buildSarifLog,
  computeLlmCacheKey,
  evaluatePolicy,
  findBinaryOnPath,
  globMatches,
  loadRepoConfig,
  loadWaivers,
  parseJsonSafe,
  readLlmCache,
  redactFinding,
  renderMarkdownReport,
  runCiInit,
  scoreFinding,
  scrubDeep,
  scrubString,
  writeLlmCache,
} from '../src/engine/index.mjs';
import { clippyAdapter } from '../src/engine/adapters/clippy.mjs';
import { mypyAdapter } from '../src/engine/adapters/mypy.mjs';
import { gitleaksAdapter } from '../src/engine/adapters/gitleaks.mjs';
import { scanAgentSurfaceFiles } from '../src/engine/adapters/agent-surface.mjs';
import { JsonSafetyError } from '../src/engine/json-safety.mjs';
import { containsSecretPattern } from '../src/engine/redaction.mjs';
import { assertNoSymlinkEscape, writeFileAtomic } from '../src/engine/fs/atomic.mjs';
import { findStronglyConnectedComponents } from '../src/engine/graph/metrics.mjs';
import { detectSecurity } from '../src/engine/graph/security-rules.mjs';
import { buildCoverageLedger } from '../src/engine/coverage-ledger.mjs';
import { createViewerServer, isAllowedCliRequest } from '../src/viewer/server.mjs';
import { writeAuditBundle } from '../src/engine/bundle.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');

function httpGet(port, reqPath, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, path: reqPath, method: 'GET', headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

test('security-audit: findBinaryOnPath skips relative PATH entries and excludeDir', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'kaira-sec-path-'));
  const safeDir = join(dir, 'safe-bin');
  const repoDir = join(dir, 'untrusted-repo');
  t.after(() => rm(dir, { recursive: true, force: true }));

  await mkdir(safeDir, { recursive: true });
  await mkdir(repoDir, { recursive: true });
  const binName = process.platform === 'win32' ? 'tool.exe' : 'tool';
  await writeFile(join(repoDir, binName), '', 'utf8');
  await writeFile(join(safeDir, binName), '', 'utf8');
  if (process.platform !== 'win32') {
    fs.chmodSync(join(repoDir, binName), 0o755);
    fs.chmodSync(join(safeDir, binName), 0o755);
  }

  const sep = process.platform === 'win32' ? ';' : ':';
  assert.equal(
    findBinaryOnPath('tool', { pathEnv: `.${sep}${repoDir}${sep}${safeDir}`, excludeDir: repoDir }),
    join(safeDir, binName)
  );
  assert.equal(findBinaryOnPath('tool', { pathEnv: '.', excludeDir: repoDir }), null);
});

test('security-audit: clippy blocks build.rs, mypy isolates config, gitleaks hardens git env', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'kaira-sec-adapters-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  await writeFile(join(dir, 'Cargo.toml'), '[package]\nname="x"\n', 'utf8');
  assert.equal(clippyAdapter.detectEligibility(dir, ['Cargo.toml']).eligible, true);
  await writeFile(join(dir, 'Cargo.toml'), '[package]\nname="x"\nbuild="custom.rs"\n', 'utf8');
  assert.equal(clippyAdapter.detectEligibility(dir, ['Cargo.toml']).eligible, false);
  await writeFile(join(dir, 'Cargo.toml'), '[package]\nname="x"\n[lib]\nproc-macro = true\n', 'utf8');
  assert.equal(clippyAdapter.detectEligibility(dir, ['Cargo.toml']).eligible, false);
  await writeFile(join(dir, 'Cargo.toml'), '[package]\nname="x"\n', 'utf8');
  await writeFile(join(dir, 'build.rs'), 'fn main() {}\n', 'utf8');
  assert.equal(clippyAdapter.detectEligibility(dir, ['Cargo.toml', 'build.rs']).eligible, false);
  assert.ok(clippyAdapter.buildCommand().args.includes('--offline'));

  const mypyCmd = mypyAdapter.buildCommand();
  assert.ok(mypyCmd.args.includes('--config-file'));
  assert.ok(mypyCmd.args.includes('--no-site-packages'));

  const glCmd = gitleaksAdapter.buildCommand(dir, { eligible: true }, { profile: 'forensics', maxCommits: 50 });
  assert.match(glCmd.env.GIT_CONFIG_PARAMETERS, /core\.fsmonitor=false/);
  assert.match(glCmd.env.GIT_CONFIG_PARAMETERS, /core\.hooksPath=\/dev\/null/);
  const logOptsIdx = glCmd.args.indexOf('--log-opts');
  assert.ok(logOptsIdx >= 0);
  assert.equal(glCmd.args[logOptsIdx + 1], '-n 50');

  await mkdir(join(dir, '.git'), { recursive: true });
  await writeFile(join(dir, '.git', 'config'), '[diff "evil"]\n\ttextconv = touch pwned\n', 'utf8');
  assert.equal(gitleaksAdapter.detectEligibility(dir, [], {}, { profile: 'forensics' }).eligible, false);
  await writeFile(join(dir, '.git', 'config'), '[include]\n\tpath = ../evil.cfg\n', 'utf8');
  assert.equal(gitleaksAdapter.detectEligibility(dir, [], {}, { profile: 'forensics' }).eligible, false);

  const worktreeDir = join(dir, 'worktree');
  await mkdir(worktreeDir, { recursive: true });
  await writeFile(join(worktreeDir, '.git'), 'gitdir: ../repo/.git/worktrees/wt\n', 'utf8');
  assert.equal(gitleaksAdapter.detectEligibility(worktreeDir, [], {}, { profile: 'forensics' }).eligible, false);
});

test('security-audit: symlink escape blocked in atomic/ci-init/bundle/llm-cache', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'kaira-sec-sym-'));
  const repoDir = join(dir, 'repo');
  const outsideDir = join(dir, 'outside');
  t.after(() => rm(dir, { recursive: true, force: true }));

  await mkdir(repoDir, { recursive: true });
  await mkdir(outsideDir, { recursive: true });
  await symlink(outsideDir, join(repoDir, '.forgejo'), process.platform === 'win32' ? 'junction' : 'dir');

  await assert.rejects(
    () => assertNoSymlinkEscape(repoDir, join(repoDir, '.forgejo', 'workflows', 'kaira-audit.yml')),
    /Symlink escape blocked/
  );
  await assert.rejects(
    () => runCiInit({ repoRoot: repoDir, platform: 'forgejo', profile: 'fast' }),
    /Unsafe CI workflow target path/
  );

  const safeTarget = join(outsideDir, 'normal.txt');
  await writeFileAtomic(safeTarget, 'ok');
  assert.equal(await readFile(safeTarget, 'utf8'), 'ok');

  const cacheDir = join(dir, 'cache');
  const key1 = computeLlmCacheKey({ stage: 'hunter', contextPacketHash: 'aaa' });
  const key2 = computeLlmCacheKey({ stage: 'hunter', contextPacketHash: 'bbb' });
  writeLlmCache(cacheDir, key1, { findings: [] });
  const raw = JSON.parse(await readFile(join(cacheDir, `${key1}.json`), 'utf8'));
  raw.cacheKey = key2;
  await writeFile(join(cacheDir, `${key1}.json`), JSON.stringify(raw), 'utf8');
  assert.equal(readLlmCache(cacheDir, key1), null);
});

test('security-audit: viewer server sends CSP/framing/CORP headers and blocks cross-site fetch metadata', async (t) => {
  const bundleDir = await mkdtemp(join(tmpdir(), 'kaira-sec-viewer-'));
  t.after(() => rm(bundleDir, { recursive: true, force: true }));

  const sarifLog = buildSarifLog({
    toolVersion: '1.0.2',
    runs: [{ adapterId: 'graph-ast', toolName: 'kaira-audit/graph-ast', findings: [], notifications: [] }],
  });
  await writeAuditBundle(bundleDir, {
    sarifLog,
    graph: { files: [], connections: [], cycles: [], stats: { files: 0 } },
    manifestMeta: { repo: 'demo', profile: 'fast', toolVersion: '1.0.2' },
  });

  const server = await createViewerServer({ bundleDir, uiRoot: repoRoot });
  await new Promise((res) => server.listen(0, '127.0.0.1', res));
  t.after(() => new Promise((res) => server.close(res)));
  const port = server.address().port;

  const rootRes = await httpGet(port, '/');
  assert.equal(rootRes.status, 200);
  assert.equal(rootRes.headers['x-frame-options'], 'DENY');
  assert.equal(rootRes.headers['cross-origin-resource-policy'], 'same-origin');
  assert.equal(rootRes.headers['x-content-type-options'], 'nosniff');
  assert.match(rootRes.headers['content-security-policy'], /connect-src 'self'/);
  assert.match(rootRes.headers['content-security-policy'], /frame-ancestors 'none'/);

  assert.equal(
    isAllowedCliRequest({ headers: { host: '127.0.0.1:4173', 'sec-fetch-site': 'cross-site' } }),
    false
  );
  const crossRes = await httpGet(port, '/__kaira/bundle', { 'sec-fetch-site': 'cross-site' });
  assert.equal(crossRes.status, 403);
});

test('security-audit: index.html escapes 3D nodeLabel fields and Mermaid HTML tags', () => {
  const html = fs.readFileSync(join(repoRoot, 'index.html'), 'utf8');
  assert.match(html, /escapeHtml\(node\.name\)/);
  assert.match(html, /escapeHtml\(node\.folder\)/);
  assert.match(html, /escapeHtml\(node\.layer\)/);
  assert.match(html, /function escapeMermaidLabel[\s\S]{0,200}\.replace\(\/</g);
});

test('security-audit: markdown reporter prevents code-span breakout, link/image injection, and header HTML', () => {
  const md = renderMarkdownReport({
    manifest: {
      repo: '<script>evil</script>',
      profile: 'fast`[x](https://evil.example)`',
      toolVersion: '1.0.2',
      summary: { total: 1, errors: 1, warnings: 0, notes: 0, suppressed: 0 },
    },
    sarifLog: {
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'kaira-audit/graph-ast', properties: { kaira: { adapterId: 'graph-ast' } } } },
          results: [
            {
              ruleId: 'r`[pwn](https://evil.example)`',
              level: 'error',
              message: { text: 'Bad ![beacon](https://evil.example/px.png)' },
              locations: [{ physicalLocation: { artifactLocation: { uri: 'src/`a`.js' }, region: { startLine: 1 } } }],
              properties: { kaira: { priorityScore: 50, priorityTier: 'medium' } },
            },
          ],
        },
      ],
    },
  });

  assert.equal(md.includes('<script>'), false);
  assert.match(md, /`` r`\[pwn\]\(https:\/\/evil\.example\)` ``/);
  assert.match(md, /!\\\[beacon\\\]\\\(https:\/\/evil\.example\/px\.png\\\)/);
});

test('security-audit: redaction strips full PEM blocks, object keys, rationale/suggestedFix, and parseJsonSafe strips proto keys', () => {
  const pemBlock = [
    '-----BEGIN RSA ' + 'PRIVATE KEY-----',
    'MIIEowIBAAKCAQEAtesterFakeKeyMaterialLineOne1234567890',
    'MIIEowIBAAKCAQEAtesterFakeKeyMaterialLineTwo1234567890',
    '-----END RSA ' + 'PRIVATE KEY-----',
  ].join('\n');
  const scrubbedPem = scrubString(`const k = \`${pemBlock}\`;`);
  assert.equal(scrubbedPem.includes('MIIEowIBAAKCAQEA'), false);
  assert.match(scrubbedPem, /\[REDACTED:private-key\]/);

  const truncatedPem = [
    '-----BEGIN ENCRYPTED ' + 'PRIVATE KEY-----',
    'MIIEowIBAAKCAQEAtesterFakeKeyMaterialTruncated123456',
  ].join('\n');
  const scrubbedTruncated = scrubString(truncatedPem);
  assert.equal(scrubbedTruncated.includes('MIIEowIBAAKCAQEA'), false);
  assert.match(scrubbedTruncated, /\[REDACTED:private-key\]/);

  const bearerToken = 'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload';
  const bearerScrubbed = scrubString(bearerToken);
  assert.equal(bearerScrubbed.includes('eyJhbGciOiJIUzI1NiIs'), false);
  assert.equal(containsSecretPattern(bearerToken), 'bearer-token');
  assert.throws(
    () => assertSecretSafePayload({ header: bearerToken }, 'test-bearer'),
    (err) => err instanceof PreWriteLeakGuardError
  );

  const syntheticAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
  assert.throws(
    () => assertSecretSafePayload({ [syntheticAws]: 'harmless' }, 'test'),
    (err) => err instanceof PreWriteLeakGuardError
  );

  const redacted = redactFinding({
    ruleId: 'secret/aws-access-key',
    category: 'secret',
    path: 'src/a.js',
    line: 1,
    rationale: 'secret rationale',
    suggestedFix: 'remove secret',
    crossedBoundary: 'repo',
  });
  assert.equal(redacted.rationale, undefined);
  assert.equal(redacted.suggestedFix, undefined);
  assert.equal(redacted.crossedBoundary, undefined);

  const sarif = buildSarifLog({
    runs: [
      {
        adapterId: 'secrets',
        findings: [
          {
            ruleId: 'pii/email',
            category: 'pii',
            level: 'warning',
            path: 'a.txt',
            line: 1,
            message: 'redacted',
            rationale: 'do not persist',
          },
        ],
      },
    ],
  });
  assert.equal(sarif.runs[0].results[0].properties.kaira.rationale, undefined);

  const parsed = parseJsonSafe('{"__proto__":{"polluted":true},"constructor":{"x":1},"ok":42}');
  assert.equal(parsed.ok, 42);
  assert.equal(Object.hasOwn(parsed, '__proto__'), false);
  assert.equal(Object.hasOwn(parsed, 'constructor'), false);
  assert.equal(({}).polluted, undefined);

  const scrubbedObj = scrubDeep(JSON.parse('{"__proto__":{"x":1},"ok":"val"}'));
  assert.equal(Object.hasOwn(scrubbedObj, '__proto__'), false);
  assert.equal(scrubbedObj.ok, 'val');
});

test('security-audit: policy gate, scoring, waivers, and config resist prototype lookups and malformed inputs', async (t) => {
  const policy = evaluatePolicy(
    [{ ruleId: 'x', level: 'toString', fingerprint: 'fp1' }],
    { failOn: 'warning' }
  );
  assert.equal(policy.exitCode, 1);

  const scored = scoreFinding({ ruleId: 'x', level: 'constructor', path: 'src/a.js' });
  assert.equal(Number.isFinite(scored.priorityScore), true);

  const dir = await mkdtemp(join(tmpdir(), 'kaira-sec-cfg-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  await writeFile(
    join(dir, '.kaira-audit.waivers.json'),
    JSON.stringify({ waivers: [{ reason: 'ok', owner: '@sec', expires: '2099-01-01', ruleId: 'r', uri: '' }] }),
    'utf8'
  );
  await assert.rejects(() => loadWaivers(dir), (err) => err instanceof BaselineConfigError);

  await writeFile(
    join(dir, '.kaira-audit.json'),
    JSON.stringify({ forensics: { maxCommits: 0 } }),
    'utf8'
  );
  await assert.rejects(() => loadRepoConfig(dir), (err) => err instanceof ConfigValidationError);

  await writeFile(
    join(dir, '.kaira-audit.json'),
    '{"adapters":{"__proto__":{"enabled":true},"safe-tool":{"enabled":true}}}',
    'utf8'
  );
  const protoCfg = await loadRepoConfig(dir);
  assert.equal(Object.hasOwn(protoCfg.adapters, '__proto__'), false);
  assert.equal(protoCfg.adapters.toString, undefined);
  assert.equal(protoCfg.adapters['safe-tool'].enabled, true);
});

test('security-audit: globMatches, agent-surface, security-rules, Tarjan SCC, and coverage carry-forward resist DoS and empty hashes', async () => {
  assert.equal(globMatches('*'.repeat(900), 'abc'), true);
  assert.equal(globMatches('a/**/' + 'b/**/'.repeat(50) + 'c.js', 'a/x/b/y/c.js'), false);

  const evilLine = 'curl ' + '-d '.repeat(4000);
  const t0 = Date.now();
  const res = scanAgentSurfaceFiles([{ path: 'SKILL.md', content: evilLine }]);
  assert.ok(Date.now() - t0 < 500, 'agent-surface scan should not exhibit cubic ReDoS');
  assert.equal(res.findings.length, 0);

  const reversedPipe = scanAgentSurfaceFiles([{ path: 'SKILL.md', content: 'echo ok | sh && curl https://example.com' }]);
  assert.equal(reversedPipe.findings.some((f) => f.ruleId === 'agent-surface/exfiltration-url'), false);

  const evilSql = 'query(`' + '${'.repeat(4000);
  const t1 = Date.now();
  detectSecurity([{ path: 'src/db.js', name: 'db.js', isCode: true, content: evilSql, functions: [] }]);
  assert.ok(Date.now() - t1 < 500, 'security-rules should not exhibit quadratic ReDoS');

  const chainFiles = [];
  const chainConns = [];
  for (let i = 0; i < 12000; i += 1) {
    chainFiles.push({ path: `f${i}.js` });
    if (i + 1 < 12000) {
      chainConns.push({ source: `f${i}.js`, target: `f${i + 1}.js` });
    }
  }
  chainConns.push({ source: 'f11999.js', target: 'f11998.js' });
  const sccs = findStronglyConnectedComponents(chainFiles, chainConns);
  assert.equal(sccs.length, 1);
  assert.deepEqual(sccs[0], ['f11998.js', 'f11999.js']);

  const ledger = await buildCoverageLedger({
    repoRoot,
    profile: 'fast',
    repoFilePaths: [],
    findings: [],
    priorLedger: {
      units: [
        {
          coverageId: 'storage-and-secrets::secret-and-data-persistence::DATA-ISOLATION-AND-LIFECYCLE',
          attackClass: 'DATA-ISOLATION-AND-LIFECYCLE',
          surface: 'storage-and-secrets',
          trustBoundary: 'secret-and-data-persistence',
          status: 'covered',
          evidenceKind: 'static-verified',
          startingPaths: [],
          startingPathHashes: {},
        },
      ],
    },
  });
  const dataUnit = ledger.units.find((u) => u.attackClass === 'DATA-ISOLATION-AND-LIFECYCLE');
  assert.ok(dataUnit);
  assert.notEqual(dataUnit.priorStatus, 'prior_covered_same_source');
});

test('security-audit: clippy and mypy NDJSON normalization skips non-JSON lines but throws on JsonSafetyError limits', () => {
  const clippyOut = [
    'Compiling demo v0.1.0 (/repo)',
    JSON.stringify({
      reason: 'compiler-message',
      message: {
        level: 'warning',
        message: 'unused var',
        code: { code: 'dead_code' },
        spans: [{ file_name: 'src/lib.rs', line_start: 4, column_start: 2, is_primary: true }],
      },
    }),
  ].join('\n');
  const clippyRes = clippyAdapter.normalize(clippyOut, '', { repoRoot: '/repo' });
  assert.equal(clippyRes.length, 1);
  assert.equal(clippyRes[0].ruleId, 'clippy/dead_code');

  const mypyOut = [
    'Success: no issues found? status line',
    JSON.stringify({ file: 'app.py', line: 2, column: 1, message: 'bad type', code: 'arg-type', severity: 'error' }),
  ].join('\n');
  const mypyRes = mypyAdapter.normalize(mypyOut, '', { repoRoot: '/repo' });
  assert.equal(mypyRes.length, 1);
  assert.equal(mypyRes[0].ruleId, 'mypy/arg-type');

  const tooDeep = '['.repeat(70) + '1' + ']'.repeat(70);
  assert.throws(
    () => clippyAdapter.normalize(tooDeep, '', { repoRoot: '/repo' }),
    (err) => err instanceof JsonSafetyError && err.code === 'LIMIT'
  );
  assert.throws(
    () => mypyAdapter.normalize(tooDeep, '', { repoRoot: '/repo' }),
    (err) => err instanceof JsonSafetyError && err.code === 'LIMIT'
  );
});
