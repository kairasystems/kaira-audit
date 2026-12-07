import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import http from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import { PreWriteLeakGuardError, buildSarifLog, writeAuditBundle } from '../src/engine/index.mjs';
import {
  createViewerServer,
  isAllowedCliRequest,
  isLoopbackHost,
  loadBundleFromDir,
} from '../src/viewer/server.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');
const cliPath = join(repoRoot, 'cli', 'kaira-audit.mjs');

function httpRequest({ port, path, method = 'GET', headers = {} }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { hostname: '127.0.0.1', port, path, method, headers },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    req.end();
  });
}

test('isLoopbackHost and isAllowedCliRequest reject non-loopback Host and Origin headers', () => {
  assert.equal(isLoopbackHost('127.0.0.1:4173'), true);
  assert.equal(isLoopbackHost('localhost:4173'), true);
  assert.equal(isLoopbackHost('[::1]:4173'), true);
  assert.equal(isLoopbackHost('evil.example'), false);

  assert.equal(isAllowedCliRequest({ headers: { host: '127.0.0.1:4173' } }), true);
  assert.equal(isAllowedCliRequest({ headers: { host: '127.0.0.1:4173', origin: 'http://127.0.0.1:4173' } }), true);
  assert.equal(isAllowedCliRequest({ headers: { host: 'evil.example' } }), false);
  assert.equal(isAllowedCliRequest({ headers: { host: '127.0.0.1:4173', origin: 'http://evil.example' } }), false);
});

test('viewer server serves index.html, vendor assets, and GET /__kaira/bundle while blocking /__codeflow/file*, non-loopback, and mutations', async (t) => {
  const bundleDir = await mkdtemp(join(tmpdir(), 'kaira-viewer-bundle-'));
  t.after(() => rm(bundleDir, { recursive: true, force: true }));

  const sarifLog = buildSarifLog({
    toolVersion: '0.1.0',
    runs: [
      {
        adapterId: 'graph-ast',
        toolName: 'kaira-audit/graph-ast',
        findings: [],
        notifications: [],
      },
    ],
  });
  await writeAuditBundle(bundleDir, {
    sarifLog,
    graph: { files: [{ path: 'src/app.js', content: null }], connections: [], cycles: [], stats: { files: 1 } },
    manifestMeta: { repo: 'demo', profile: 'fast', toolVersion: '0.1.0' },
  });

  const server = await createViewerServer({ bundleDir, uiRoot: repoRoot });
  await new Promise((res) => server.listen(0, '127.0.0.1', res));
  t.after(() => new Promise((res) => server.close(res)));
  const port = server.address().port;

  const rootRes = await httpRequest({ port, path: '/' });
  assert.equal(rootRes.status, 200);
  assert.match(rootRes.headers['content-type'], /text\/html/);

  const vendorRes = await httpRequest({ port, path: '/vendor/manifest.json' });
  assert.equal(vendorRes.status, 200);

  const traversalRes = await httpRequest({ port, path: '/vendor/../package.json' });
  assert.equal(traversalRes.status, 404);

  const bundleRes = await httpRequest({ port, path: '/__kaira/bundle' });
  assert.equal(bundleRes.status, 200);
  assert.equal(bundleRes.headers['cache-control'], 'no-store');
  const payload = JSON.parse(bundleRes.body);
  assert.equal(payload.manifest.repo, 'demo');
  assert.equal(payload.sarif.version, '2.1.0');
  assert.equal(payload.graph.files[0].content, null);

  for (const banned of ['/__codeflow/file?path=package.json', '/__codeflow/files', '/__codeflow/status', '/__codeflow/events']) {
    const r = await httpRequest({ port, path: banned });
    assert.equal(r.status, 404, `expected 404 for ${banned}`);
  }

  const badHost = await httpRequest({ port, path: '/__kaira/bundle', headers: { host: 'evil.example' } });
  assert.equal(badHost.status, 403);

  const badOrigin = await httpRequest({
    port,
    path: '/__kaira/bundle',
    headers: { host: `127.0.0.1:${port}`, origin: 'http://evil.example' },
  });
  assert.equal(badOrigin.status, 403);

  const postRes = await httpRequest({ port, path: '/__kaira/bundle', method: 'POST' });
  assert.equal(postRes.status, 405);
});

test('loadBundleFromDir fails closed (PreWriteLeakGuardError) if bundle on disk contains an unredacted secret', async (t) => {
  const dirtyDir = await mkdtemp(join(tmpdir(), 'kaira-viewer-dirty-'));
  t.after(() => rm(dirtyDir, { recursive: true, force: true }));

  const leaked = 'AKIA' + 'IOSFODNN7EXAMPLE';
  await writeFile(join(dirtyDir, 'manifest.json'), JSON.stringify({ schemaVersion: 1, repo: leaked }));
  await writeFile(join(dirtyDir, 'findings.sarif.json'), JSON.stringify({ version: '2.1.0', runs: [] }));
  await writeFile(join(dirtyDir, 'graph.json'), JSON.stringify({ files: [], connections: [] }));

  await assert.rejects(
    loadBundleFromDir(dirtyDir),
    (err) => err instanceof PreWriteLeakGuardError && err.exitCode === 2
  );
});

test('kaira-audit view CLI fails with exit 2 on missing bundle and serves live loopback bundle with --no-open', async (t) => {
  const missingDir = join(tmpdir(), `kaira-missing-bundle-${process.pid}-${Date.now()}`);
  let missingCode = 0;
  try {
    await execFileAsync(process.execPath, [cliPath, 'view', missingDir, '--no-open'], { cwd: repoRoot });
  } catch (err) {
    missingCode = typeof err.code === 'number' ? err.code : 1;
  }
  assert.equal(missingCode, 2);

  const bundleDir = await mkdtemp(join(tmpdir(), 'kaira-cli-view-'));
  t.after(() => rm(bundleDir, { recursive: true, force: true }));
  const sarifLog = buildSarifLog({ toolVersion: '0.1.0', runs: [] });
  await writeAuditBundle(bundleDir, {
    sarifLog,
    graph: { files: [], connections: [], cycles: [], stats: { files: 0 } },
    manifestMeta: { repo: 'cli-view-test', profile: 'fast', toolVersion: '0.1.0' },
  });

  const child = spawn(process.execPath, [cliPath, 'view', bundleDir, '--port', '0', '--no-open'], {
    cwd: repoRoot,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(() => {
    if (!child.killed) child.kill();
  });

  const url = await new Promise((resolveUrl, rejectUrl) => {
    let out = '';
    const timer = setTimeout(() => rejectUrl(new Error('Timed out waiting for viewer URL: ' + out)), 5000);
    child.stdout.on('data', (chunk) => {
      out += chunk.toString('utf8');
      const m = /http:\/\/127\.0\.0\.1:(\d+)\//.exec(out);
      if (m) {
        clearTimeout(timer);
        resolveUrl({ port: Number(m[1]), href: m[0] });
      }
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      rejectUrl(new Error(`Viewer exited early with code ${code}: ${out}`));
    });
  });

  const bundleRes = await httpRequest({ port: url.port, path: '/__kaira/bundle' });
  assert.equal(bundleRes.status, 200);
  assert.equal(JSON.parse(bundleRes.body).manifest.repo, 'cli-view-test');

  const rawFileRes = await httpRequest({ port: url.port, path: '/__codeflow/file?path=package.json' });
  assert.equal(rawFileRes.status, 404);
});
