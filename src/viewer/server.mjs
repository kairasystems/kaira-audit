import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import path, { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ARTIFACT_JSON_LIMITS,
  CONFIG_JSON_LIMITS,
  escapeDiagnosticText,
  isWindowsReservedDeviceName,
  readJsonFileSafe,
} from '../engine/json-safety.mjs';
import { assertValidCoverageLedger } from '../engine/ledger-validator.mjs';
import { assertSecretSafePayload } from '../engine/redaction.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_UI_ROOT = join(__dirname, '..', '..');

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '::ffff:127.0.0.1']);

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
  '.woff2': 'font/woff2',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
};

export class ViewerBundleError extends Error {
  constructor(message) {
    super(escapeDiagnosticText(message));
    this.name = 'ViewerBundleError';
    this.exitCode = 2;
  }
}

function loopbackHostName(hostHeader) {
  let host = String(hostHeader || '').trim().toLowerCase();
  if (!host) return '';
  if (host.startsWith('[')) {
    const end = host.indexOf(']');
    if (end < 0) return '';
    host = host.slice(1, end);
  } else {
    const colon = host.lastIndexOf(':');
    if (colon > 0 && host.indexOf(':') === colon) host = host.slice(0, colon);
  }
  if (host.endsWith('.')) host = host.slice(0, -1);
  return host;
}

export function isLoopbackHost(hostHeader) {
  return LOOPBACK_HOSTS.has(loopbackHostName(hostHeader));
}

export function isAllowedCliRequest(req) {
  const headers = req && req.headers ? req.headers : req || {};
  if (!isLoopbackHost(headers.host || headers.Host)) return false;
  const origin = headers.origin || headers.Origin;
  if (origin == null || origin === '') return true;
  try {
    return isLoopbackHost(new URL(String(origin)).host);
  } catch {
    return false;
  }
}

function pathStaysInRoot(root, candidate) {
  const rootPath = resolve(String(root || ''));
  const full = resolve(String(candidate || ''));
  const prefix = rootPath.endsWith(path.sep) ? rootPath : rootPath + path.sep;
  return full === rootPath || full.startsWith(prefix);
}

async function resolveSafeVendorFile(vendorRoot, relPath) {
  let decoded;
  try {
    decoded = decodeURIComponent(relPath);
  } catch {
    return null;
  }
  const normalized = decoded.replace(/\\/g, '/');
  if (!normalized || normalized.startsWith('/') || normalized.split('/').includes('..')) {
    return null;
  }
  const lexical = resolve(vendorRoot, normalized);
  if (!pathStaysInRoot(vendorRoot, lexical)) return null;
  try {
    const realRoot = await fs.realpath(vendorRoot);
    const realFile = await fs.realpath(lexical);
    if (!pathStaysInRoot(realRoot, realFile)) return null;
    const stat = await fs.stat(realFile);
    if (!stat.isFile()) return null;
    return realFile;
  } catch {
    return null;
  }
}

export async function loadBundleFromDir(bundleDir) {
  const root = resolve(bundleDir);
  const manifestPath = join(root, 'manifest.json');
  const sarifPath = join(root, 'findings.sarif.json');
  const graphPath = join(root, 'graph.json');

  let manifest;
  let sarif;
  let graph;
  try {
    manifest = await readJsonFileSafe(manifestPath, { ...CONFIG_JSON_LIMITS, label: 'manifest.json' });
    sarif = await readJsonFileSafe(sarifPath, { ...ARTIFACT_JSON_LIMITS, label: 'findings.sarif.json' });
    graph = await readJsonFileSafe(graphPath, { ...ARTIFACT_JSON_LIMITS, label: 'graph.json' });
  } catch (err) {
    throw new ViewerBundleError(`Could not load Audit Bundle from ${root}: ${err.message}`);
  }

  const sanitizedGraph = {
    ...graph,
    files: (graph?.files || []).map((f) => ({ ...f, content: null })),
  };

  assertSecretSafePayload(manifest, 'manifest.json');
  assertSecretSafePayload(sarif, 'findings.sarif.json');
  assertSecretSafePayload(sanitizedGraph, 'graph.json');

  const declaredLedger = manifest?.artifacts?.coverageLedger;
  if (declaredLedger !== undefined && declaredLedger !== null) {
    const ledgerRel = typeof declaredLedger === 'string' ? declaredLedger : declaredLedger.path;
    if (
      typeof ledgerRel !== 'string' ||
      ledgerRel !== 'coverage-ledger.json' ||
      isWindowsReservedDeviceName(ledgerRel)
    ) {
      throw new ViewerBundleError(`Invalid declared coverageLedger artifact path in ${root}`);
    }
  }

  const ledgerPath = join(root, 'coverage-ledger.json');
  let ledgerExists = false;
  try {
    await fs.access(ledgerPath);
    ledgerExists = true;
  } catch (err) {
    void err;
  }

  if (declaredLedger && !ledgerExists) {
    throw new ViewerBundleError(
      `Bundle manifest declares coverageLedger, but coverage-ledger.json is missing in ${root}`
    );
  }

  let coverageLedger = null;
  if (declaredLedger && ledgerExists) {
    let actualSha256 = null;
    try {
      coverageLedger = await readJsonFileSafe(ledgerPath, {
        ...CONFIG_JSON_LIMITS,
        label: 'coverage-ledger.json',
        onRawBuffer: (buf) => {
          actualSha256 = createHash('sha256').update(buf).digest('hex');
        },
      });
    } catch (err) {
      throw new ViewerBundleError(`Could not load coverage-ledger.json from ${root}: ${err.message}`);
    }
    assertValidCoverageLedger(coverageLedger, 'coverage-ledger.json');
    if (
      typeof declaredLedger === 'object' &&
      typeof declaredLedger.sha256 === 'string' &&
      declaredLedger.sha256 !== actualSha256
    ) {
      throw new ViewerBundleError(`coverage-ledger.json SHA-256 mismatch in ${root}`);
    }
  }

  return {
    manifest,
    sarif,
    graph: sanitizedGraph,
    coverageLedger,
  };
}

export async function createViewerServer({ bundleDir, uiRoot = DEFAULT_UI_ROOT }) {
  const bundle = await loadBundleFromDir(bundleDir);
  const bundleJson = JSON.stringify(bundle);
  const indexHtmlPath = join(resolve(uiRoot), 'index.html');
  const vendorRoot = join(resolve(uiRoot), 'vendor');
  const indexHtml = await fs.readFile(indexHtmlPath);

  const server = http.createServer(async (req, res) => {
    try {
      if (!isAllowedCliRequest(req)) {
        res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Forbidden: loopback Host and Origin required.');
        return;
      }

      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8', Allow: 'GET, HEAD' });
        res.end('Method Not Allowed: viewer is strictly read-only.');
        return;
      }

      let url;
      try {
        url = new URL(req.url || '/', 'http://127.0.0.1');
      } catch (err) {
        void err;
        res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Bad Request');
        return;
      }

      const pathname = url.pathname;

      if (pathname === '/__kaira/bundle') {
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(req.method === 'HEAD' ? undefined : bundleJson);
        return;
      }

      if (pathname === '/' || pathname === '/index.html') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(req.method === 'HEAD' ? undefined : indexHtml);
        return;
      }

      if (pathname.startsWith('/vendor/')) {
        const rel = pathname.slice('/vendor/'.length);
        const safeFile = await resolveSafeVendorFile(vendorRoot, rel);
        if (!safeFile) {
          res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
          res.end('Not Found');
          return;
        }
        const ext = extname(safeFile).toLowerCase();
        const contentType = MIME_TYPES[ext] || 'application/octet-stream';
        const bytes = await fs.readFile(safeFile);
        res.writeHead(200, {
          'Content-Type': contentType,
          'Cache-Control': 'public, max-age=3600',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(req.method === 'HEAD' ? undefined : bytes);
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
    } catch (err) {
      void err;
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Internal Server Error');
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  });

  return server;
}

export function openBrowser(url, spawnFn = spawn, stderr = process.stderr) {
  let cmd;
  let args;
  if (process.platform === 'win32') {
    cmd = 'rundll32';
    args = ['url.dll,FileProtocolHandler', url];
  } else if (process.platform === 'darwin') {
    cmd = 'open';
    args = [url];
  } else {
    cmd = 'xdg-open';
    args = [url];
  }
  try {
    const child = spawnFn(cmd, args, { detached: true, stdio: 'ignore' });
    child.on('error', () => {
      stderr.write(`Could not open browser automatically. Open manually: ${url}\n`);
    });
    if (typeof child.unref === 'function') child.unref();
  } catch (err) {
    void err;
    stderr.write(`Could not open browser automatically. Open manually: ${url}\n`);
  }
}

export async function startViewerServer({
  bundleDir,
  port = 4173,
  open = true,
  uiRoot = DEFAULT_UI_ROOT,
  io = { stdout: process.stdout, stderr: process.stderr },
}) {
  const server = await createViewerServer({ bundleDir, uiRoot });
  await new Promise((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(port, '127.0.0.1', () => {
      server.off('error', rejectListen);
      resolveListen();
    });
  });

  const actualPort = server.address().port;
  const url = `http://127.0.0.1:${actualPort}/`;
  io.stdout.write(`kaira-audit viewer listening at ${url} (read-only bundle: ${resolve(bundleDir)})\n`);

  if (open) {
    openBrowser(url);
  }

  return { server, port: actualPort, url };
}
