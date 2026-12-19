import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import vm from 'node:vm';
import { PreWriteLeakGuardError, buildSarifLog, writeAuditBundle } from '../src/engine/index.mjs';
import { ViewerBundleError } from '../src/viewer/server.mjs';
import {
  exportStaticDemo,
  injectBundleIntoHtml,
  serializeInlineJson,
} from '../scripts/export-static-demo.mjs';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');
const cliPath = join(repoRoot, 'cli', 'kaira-audit.mjs');
const exporterPath = join(repoRoot, 'scripts', 'export-static-demo.mjs');
const fixtureDir = join(repoRoot, 'tests', 'fixtures', 'security-precision-world');

async function runNodeScript(scriptPath, args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [scriptPath, ...args], {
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

function extractBalancedFunction(source, fnName) {
  const marker = `function ${fnName}(`;
  const start = source.indexOf(marker);
  assert.ok(start >= 0, `expected ${marker} in exported HTML`);
  const braceStart = source.indexOf('{', start);
  assert.ok(braceStart >= 0, `expected body brace for ${fnName}`);
  let depth = 0;
  for (let i = braceStart; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === '{') depth += 1;
    else if (ch === '}') {
      depth -= 1;
      if (depth === 0) return source.slice(start, i + 1);
    }
  }
  assert.fail(`unterminated function body for ${fnName}`);
}

function extractInjectedBundleScript(html) {
  const match = html.match(/<script>(window\.__KAIRA_BUNDLE__=[\s\S]*?;)<\/script>\s*<\/head>/i);
  assert.ok(match, 'expected inline window.__KAIRA_BUNDLE__ script immediately before </head>');
  return match[1];
}

test('serializeInlineJson and injectBundleIntoHtml escape HTML/JS breakout sequences and fail closed without </head>', () => {
  const hostile = {
    manifest: {
      repo: 'xss-check',
      note: '</script><script>alert(1)</script><!-- -->& $& $$ \u2028\u2029',
    },
    sarif: { version: '2.1.0', runs: [] },
    graph: { files: [], connections: [] },
    coverageLedger: null,
  };

  const serialized = serializeInlineJson(hostile);
  assert.equal(serialized.includes('<'), false);
  assert.equal(serialized.includes('>'), false);
  assert.equal(serialized.includes('&'), false);
  assert.equal(serialized.includes('\u2028'), false);
  assert.equal(serialized.includes('\u2029'), false);

  const html = injectBundleIntoHtml('<!DOCTYPE html><html><head><title>t</title></head><body></body></html>', hostile);
  const injectedScript = extractInjectedBundleScript(html);
  const ctx = { window: {} };
  vm.createContext(ctx);
  vm.runInContext(injectedScript, ctx);
  assert.deepEqual(JSON.parse(JSON.stringify(ctx.window.__KAIRA_BUNDLE__)), hostile);

  assert.throws(
    () => injectBundleIntoHtml('<!DOCTYPE html><html><body>no head</body></html>', hostile),
    (err) => err instanceof ViewerBundleError && err.exitCode === 2
  );
});

test('exported static demo hydrates verified 4-file bundle offline with zero /__kaira/bundle fetch and intact vendor assets', async (t) => {
  const workDir = await mkdtemp(join(tmpdir(), 'kaira-static-demo-'));
  t.after(() => rm(workDir, { recursive: true, force: true }));

  const bundleDir = join(workDir, 'bundle');
  const outDir = join(workDir, 'demo');

  const scanRes = await runNodeScript(cliPath, [
    'scan',
    fixtureDir,
    '--out',
    bundleDir,
    '--no-baseline',
    '--fail-on',
    'none',
  ]);
  assert.equal(scanRes.code, 0, `fixture scan failed: ${scanRes.stdout}\n${scanRes.stderr}`);

  const exportRes = await runNodeScript(exporterPath, [
    '--bundle',
    bundleDir,
    '--out',
    outDir,
  ]);
  assert.equal(exportRes.code, 0, `export failed: ${exportRes.stdout}\n${exportRes.stderr}`);

  const html = await readFile(join(outDir, 'index.html'), 'utf8');
  assert.equal(html.includes(repoRoot), false, 'exported HTML must not embed host repo path');
  assert.equal(html.includes(bundleDir), false, 'exported HTML must not embed bundle dir path');
  assert.equal(fs.existsSync(join(outDir, '.nojekyll')), true);
  assert.equal(fs.existsSync(join(outDir, 'assets', 'kaira-audit-social.svg')), true);

  // Verify every vendored script, font, and manifest asset exists with matching SHA-256
  const scriptSources = Array.from(html.matchAll(/<script\b[^>]*\bsrc=["']([^"']+)["']/gi), (m) => m[1]);
  assert.equal(scriptSources.length, 12);
  for (const src of scriptSources) {
    assert.equal(src.startsWith('./vendor/'), true, `expected relative vendor path, got ${src}`);
    assert.equal(fs.existsSync(join(outDir, src.slice(2))), true, `missing vendored script ${src}`);
  }
  const fontUrls = Array.from(html.matchAll(/url\(['"](\.\/vendor\/[^'"]+\.woff2)['"]\)/gi), (m) => m[1]);
  assert.equal(fontUrls.length, 4);
  for (const fontUrl of fontUrls) {
    assert.equal(fs.existsSync(join(outDir, fontUrl.slice(2))), true, `missing font ${fontUrl}`);
  }
  const vendorManifest = JSON.parse(await readFile(join(outDir, 'vendor', 'manifest.json'), 'utf8'));
  assert.equal(vendorManifest.assets.length, 35);
  for (const asset of vendorManifest.assets) {
    const bytes = await readFile(join(outDir, 'vendor', asset.file));
    const digest = createHash('sha256').update(bytes).digest('hex');
    assert.equal(digest, asset.sha256, `vendor hash mismatch for ${asset.file}`);
  }

  // Execute injected bundle + real probeKairaBundle + real analysisDataFromBundle offline
  const injectedScript = extractInjectedBundleScript(html);
  const startMarker = '// ===== KAIRA_UI_HELPERS_START =====';
  const endMarker = '// ===== KAIRA_UI_HELPERS_END =====';
  const startIdx = html.indexOf(startMarker);
  const endIdx = html.indexOf(endMarker, startIdx);
  assert.ok(startIdx >= 0 && endIdx > startIdx, 'KAIRA_UI_HELPERS block must exist in exported HTML');
  const probeSource = extractBalancedFunction(html, 'probeKairaBundle');

  const fetchCalls = [];
  let appliedPayload = null;
  let probeCodeflowCliCalled = false;
  const ctx = {
    window: {},
    fetch(url) {
      fetchCalls.push(String(url));
      return Promise.reject(new Error(`Unexpected network fetch in static demo: ${url}`));
    },
    applyPrebuiltBundle(payload) {
      appliedPayload = payload;
    },
    probeCodeflowCli() {
      probeCodeflowCliCalled = true;
    },
  };
  vm.createContext(ctx);
  vm.runInContext(
    injectedScript +
      '\n' +
      html.slice(startIdx, endIdx) +
      '\n' +
      probeSource +
      '\nprobeKairaBundle();' +
      '\nthis.analysisDataFromBundle = analysisDataFromBundle;',
    ctx
  );

  assert.deepEqual(fetchCalls, [], 'static demo must issue zero fetch calls (zero /__kaira/bundle)');
  assert.equal(probeCodeflowCliCalled, false, 'static demo must not fall through to probeCodeflowCli');
  assert.ok(appliedPayload, 'probeKairaBundle must hydrate from window.__KAIRA_BUNDLE__');
  assert.equal(appliedPayload.manifest.repo, 'security-precision-world');
  assert.equal(appliedPayload.sarif.version, '2.1.0');
  assert.ok(appliedPayload.coverageLedger, '4-file bundle must include coverageLedger');
  assert.equal(appliedPayload.coverageLedger.units.length, 8);
  assert.equal(appliedPayload.graph.files.every((f) => f.content === null), true);

  const hydrated = ctx.analysisDataFromBundle(appliedPayload);
  assert.equal(hydrated.kairaBundle.findings.length, 9);
  assert.equal(hydrated.kairaBundle.coverageLedger.units.length, 8);
  assert.equal(hydrated.files.every((f) => f.content === null), true);
  assert.equal(hydrated.files.length, 18);
  assert.equal(Array.isArray(hydrated.connections), true);
  assert.equal(typeof hydrated.health.score, 'number');
});

test('exportStaticDemo fails closed on secrets, tampered SHA-256 digests, missing bundles, unsafe destinations, and bad CLI flags', async (t) => {
  const workDir = await mkdtemp(join(tmpdir(), 'kaira-static-demo-fail-'));
  t.after(() => rm(workDir, { recursive: true, force: true }));

  // 1. Unredacted secret -> PreWriteLeakGuardError (exit 2), writes nothing
  const leakedBundleDir = join(workDir, 'leaked-bundle');
  const leakedOutDir = join(workDir, 'leaked-out');
  const leakedSecret = 'AKIA' + 'IOSFODNN7EXAMPLE';
  await fs.promises.mkdir(leakedBundleDir, { recursive: true });
  await writeFile(join(leakedBundleDir, 'manifest.json'), JSON.stringify({ schemaVersion: 1, repo: leakedSecret }));
  await writeFile(join(leakedBundleDir, 'findings.sarif.json'), JSON.stringify({ version: '2.1.0', runs: [] }));
  await writeFile(join(leakedBundleDir, 'graph.json'), JSON.stringify({ files: [], connections: [] }));
  await assert.rejects(
    exportStaticDemo({ bundleDir: leakedBundleDir, outDir: leakedOutDir, uiRoot: repoRoot }),
    (err) => err instanceof PreWriteLeakGuardError && err.exitCode === 2
  );
  assert.equal(fs.existsSync(leakedOutDir), false);

  // 2. Tampered findings.sarif.json and graph.json SHA-256 mismatch -> ViewerBundleError (exit 2), writes nothing
  const cleanBundleDir = join(workDir, 'clean-bundle');
  const sarifLog = buildSarifLog({ toolVersion: '1.0.5', runs: [] });
  await writeAuditBundle(cleanBundleDir, {
    sarifLog,
    graph: { files: [{ path: 'src/a.js', content: null }], connections: [], cycles: [], stats: { files: 1 } },
    manifestMeta: { repo: 'integrity-demo', profile: 'fast', toolVersion: '1.0.5' },
  });

  const tamperedSarifDir = join(workDir, 'tampered-sarif');
  const tamperedSarifOut = join(workDir, 'tampered-sarif-out');
  await fs.promises.cp(cleanBundleDir, tamperedSarifDir, { recursive: true });
  await writeFile(join(tamperedSarifDir, 'findings.sarif.json'), JSON.stringify({ version: '2.1.0', runs: [{ results: [] }] }));
  await assert.rejects(
    exportStaticDemo({ bundleDir: tamperedSarifDir, outDir: tamperedSarifOut, uiRoot: repoRoot }),
    (err) => err instanceof ViewerBundleError && err.exitCode === 2
  );
  assert.equal(fs.existsSync(tamperedSarifOut), false);

  const tamperedGraphDir = join(workDir, 'tampered-graph');
  const tamperedGraphOut = join(workDir, 'tampered-graph-out');
  await fs.promises.cp(cleanBundleDir, tamperedGraphDir, { recursive: true });
  await writeFile(join(tamperedGraphDir, 'graph.json'), JSON.stringify({ files: [], connections: [] }));
  await assert.rejects(
    exportStaticDemo({ bundleDir: tamperedGraphDir, outDir: tamperedGraphOut, uiRoot: repoRoot }),
    (err) => err instanceof ViewerBundleError && err.exitCode === 2
  );
  assert.equal(fs.existsSync(tamperedGraphOut), false);

  // 3. Refuses overwriting uiRoot or bundleDir
  await assert.rejects(
    exportStaticDemo({ bundleDir: cleanBundleDir, outDir: repoRoot, uiRoot: repoRoot }),
    (err) => err instanceof ViewerBundleError && err.exitCode === 2
  );
  await assert.rejects(
    exportStaticDemo({ bundleDir: cleanBundleDir, outDir: cleanBundleDir, uiRoot: repoRoot }),
    (err) => err instanceof ViewerBundleError && err.exitCode === 2
  );

  // 4. CLI exits 2 on missing bundle dir and missing/unknown args
  const missingOutDir = join(workDir, 'missing-out');
  const missingRes = await runNodeScript(exporterPath, [
    '--bundle',
    join(workDir, 'does-not-exist'),
    '--out',
    missingOutDir,
  ]);
  assert.equal(missingRes.code, 2);
  assert.equal(fs.existsSync(missingOutDir), false);

  const noArgsRes = await runNodeScript(exporterPath, []);
  assert.equal(noArgsRes.code, 2);

  const badFlagRes = await runNodeScript(exporterPath, ['--unknown']);
  assert.equal(badFlagRes.code, 2);
});

test('.github/workflows/pages.yml pins SHAs, minimizes permissions, and builds the fixture demo', async () => {
  const workflowPath = join(repoRoot, '.github', 'workflows', 'pages.yml');
  const yaml = await readFile(workflowPath, 'utf8');

  assert.match(yaml, /branches:\s*\[main\]/);
  assert.match(yaml, /workflow_dispatch:/);
  assert.match(yaml, /^permissions:\s*\r?\n\s+contents:\s*read/m);
  assert.match(yaml, /pages:\s*write/);
  assert.match(yaml, /id-token:\s*write/);
  assert.match(yaml, /tests\/fixtures\/security-precision-world/);
  assert.match(yaml, /--no-baseline\s+--fail-on\s+none/);
  assert.match(yaml, /node\s+scripts\/export-static-demo\.mjs/);
  assert.match(yaml, /path:\s*dist\/demo/);

  const usesMatches = Array.from(yaml.matchAll(/\buses:\s*([^\s#]+)/g), (m) => m[1]);
  assert.ok(usesMatches.length >= 5, `expected >= 5 pinned actions, found ${usesMatches.length}`);
  for (const ref of usesMatches) {
    assert.match(ref, /^[a-z0-9_.-]+\/[a-z0-9_.-]+@[a-f0-9]{40}$/i, `action must be SHA-pinned: ${ref}`);
  }
});
