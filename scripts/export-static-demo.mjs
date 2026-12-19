#!/usr/bin/env node

import fs from 'node:fs';
import { cp, mkdir, readFile, realpath } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { pathIsInsideRoot, writeFileAtomic } from '../src/engine/fs/atomic.mjs';
import { ViewerBundleError, loadBundleFromDir } from '../src/viewer/server.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_UI_ROOT = join(__dirname, '..');

function canonicalPathKey(pathStr) {
  const abs = resolve(pathStr);
  return process.platform === 'win32' ? abs.toLowerCase() : abs;
}

async function resolveIfExists(targetPath) {
  try {
    return await realpath(targetPath);
  } catch {
    return resolve(targetPath);
  }
}

/**
 * Serializes JSON for safe embedding inside an inline HTML <script> block.
 */
export function serializeInlineJson(value) {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

/**
 * Injects a validated Audit Bundle into index.html as window.__KAIRA_BUNDLE__ before </head>.
 */
export function injectBundleIntoHtml(html, bundle) {
  if (typeof html !== 'string') {
    throw new ViewerBundleError('index.html source must be a string');
  }
  const match = /<\/head>/i.exec(html);
  if (!match) {
    throw new ViewerBundleError('index.html is missing required </head> marker');
  }
  const scriptTag = `<script>window.__KAIRA_BUNDLE__=${serializeInlineJson(bundle)};</script>\n`;
  return html.slice(0, match.index) + scriptTag + html.slice(match.index);
}

/**
 * Exports a self-contained static demo site hydrated with a verified Audit Bundle.
 */
export async function exportStaticDemo({ bundleDir, outDir, uiRoot = DEFAULT_UI_ROOT }) {
  if (!bundleDir || !outDir) {
    throw new ViewerBundleError('Both bundleDir and outDir are required');
  }
  const resolvedUiRoot = resolve(uiRoot);
  const resolvedBundleDir = resolve(bundleDir);
  const resolvedOutDir = resolve(outDir);

  const realUiRoot = await resolveIfExists(resolvedUiRoot);
  const realBundleDir = await resolveIfExists(resolvedBundleDir);
  const realOutDir = await resolveIfExists(resolvedOutDir);

  if (canonicalPathKey(realOutDir) === canonicalPathKey(realUiRoot)) {
    throw new ViewerBundleError('Refusing to overwrite uiRoot with static demo export');
  }
  if (
    canonicalPathKey(realOutDir) === canonicalPathKey(realBundleDir) ||
    pathIsInsideRoot(realBundleDir, realOutDir)
  ) {
    throw new ViewerBundleError('Refusing to write static demo export into bundleDir');
  }

  // Validate secret safety, schema bounds, symlink containment, and SHA-256 digests before touching disk
  const bundle = await loadBundleFromDir(resolvedBundleDir);

  const indexSource = await readFile(join(resolvedUiRoot, 'index.html'), 'utf8');
  const hydratedHtml = injectBundleIntoHtml(indexSource, bundle);

  await mkdir(resolvedOutDir, { recursive: true });
  await writeFileAtomic(join(resolvedOutDir, 'index.html'), hydratedHtml);
  await writeFileAtomic(join(resolvedOutDir, '.nojekyll'), '');

  const vendorSrc = join(resolvedUiRoot, 'vendor');
  if (fs.existsSync(vendorSrc)) {
    await cp(vendorSrc, join(resolvedOutDir, 'vendor'), { recursive: true });
  }

  const socialSrc = join(resolvedUiRoot, 'assets', 'kaira-audit-social.svg');
  if (fs.existsSync(socialSrc)) {
    const socialDest = join(resolvedOutDir, 'assets', 'kaira-audit-social.svg');
    await mkdir(dirname(socialDest), { recursive: true });
    await cp(socialSrc, socialDest);
  }

  return {
    outDir: resolvedOutDir,
    indexPath: join(resolvedOutDir, 'index.html'),
    repo: bundle.manifest.repo || '',
    hasCoverageLedger: bundle.coverageLedger !== null,
  };
}

function parseArgs(argv) {
  const opts = { bundleDir: null, outDir: null, uiRoot: DEFAULT_UI_ROOT };
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok === '--bundle' || tok === '--out' || tok === '--ui-root') {
      const val = argv[i + 1];
      if (val === undefined || val.startsWith('-')) {
        return { error: `Option ${tok} requires a value` };
      }
      i += 1;
      if (tok === '--bundle') opts.bundleDir = val;
      else if (tok === '--out') opts.outDir = val;
      else opts.uiRoot = val;
    } else if (tok === '-h' || tok === '--help') {
      return { help: true };
    } else {
      return { error: `Unknown argument: ${tok}` };
    }
  }
  if (!opts.bundleDir || !opts.outDir) {
    return { error: 'Usage: node scripts/export-static-demo.mjs --bundle <bundle-dir> --out <out-dir> [--ui-root <dir>]' };
  }
  return { opts };
}

function isMainModule() {
  if (!process.argv[1]) return false;
  try {
    return canonicalPathKey(fs.realpathSync(resolve(process.argv[1]))) ===
      canonicalPathKey(fs.realpathSync(fileURLToPath(import.meta.url)));
  } catch {
    return false;
  }
}

if (isMainModule()) {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.help) {
    process.stdout.write(
      'Usage: node scripts/export-static-demo.mjs --bundle <bundle-dir> --out <out-dir> [--ui-root <dir>]\n'
    );
    process.exit(0);
  }
  if (parsed.error) {
    process.stderr.write(`export-static-demo: ${parsed.error}\n`);
    process.exit(2);
  }
  try {
    const result = await exportStaticDemo(parsed.opts);
    process.stdout.write(
      `Exported static demo for "${result.repo}" to ${result.outDir} (coverageLedger=${result.hasCoverageLedger})\n`
    );
  } catch (err) {
    const code = typeof err?.exitCode === 'number' ? err.exitCode : 2;
    process.stderr.write(`export-static-demo: ${err?.message || String(err)}\n`);
    process.exit(code);
  }
}
