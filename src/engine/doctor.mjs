import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import path, { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { discoverSecondOpinionBin } from './adapters/second-opinion.mjs';
import { astGrepAdapter } from './adapters/ast-grep.mjs';
import { clippyAdapter } from './adapters/clippy.mjs';
import { mypyAdapter } from './adapters/mypy.mjs';
import { osvScannerAdapter } from './adapters/osv-scanner.mjs';
import { ruffAdapter } from './adapters/ruff.mjs';
import { semgrepAdapter } from './adapters/semgrep.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_PACKAGE_ROOT = join(__dirname, '..', '..');

const OPTIONAL_ADAPTER_SPECS = [
  astGrepAdapter,
  ruffAdapter,
  mypyAdapter,
  clippyAdapter,
  osvScannerAdapter,
  semgrepAdapter,
].map((a) => ({ id: a.id, binaries: a.binaries }));

export function findBinaryOnPath(name, options = {}) {
  const platform = options.platform || process.platform;
  const pathEnv = options.pathEnv !== undefined ? options.pathEnv : process.env.PATH || '';
  if (!name || !pathEnv) return null;

  const delimiter = platform === 'win32' ? ';' : ':';
  const dirs = pathEnv.split(delimiter).filter(Boolean);
  const pathExtRaw =
    options.pathExt !== undefined
      ? options.pathExt
      : process.env.PATHEXT || '.EXE;.CMD;.BAT;.COM';
  const extensions =
    platform === 'win32'
      ? ['', ...pathExtRaw.split(';').filter(Boolean).map((ext) => ext.toLowerCase())]
      : [''];

  for (const dir of dirs) {
    for (const ext of extensions) {
      const candidate = join(dir, ext && !name.toLowerCase().endsWith(ext) ? name + ext : name);
      try {
        const stat = fs.statSync(candidate);
        if (!stat.isFile()) continue;
        if (platform !== 'win32') {
          fs.accessSync(candidate, fs.constants.X_OK);
        }
        return candidate;
      } catch {
        continue;
      }
    }
  }
  return null;
}

function checkNodeRuntime(nodeVersion) {
  const version = String(nodeVersion || process.versions.node).replace(/^v/, '');
  const major = Number(version.split('.')[0]);
  const ok = Number.isInteger(major) && major >= 18;
  return {
    ok,
    version,
    required: '>=18',
  };
}

async function checkVendorAssets(packageRoot, verifyHashes) {
  const vendorRoot = join(packageRoot, 'vendor');
  const manifestPath = join(vendorRoot, 'manifest.json');
  let manifest;
  try {
    manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  } catch (err) {
    return {
      ok: false,
      manifestPath,
      assetCount: 0,
      wasmCount: 0,
      missingAssets: [],
      hashMismatches: [],
      error: err.message,
    };
  }

  if (manifest.version !== 1 || !Array.isArray(manifest.assets) || manifest.assets.length === 0) {
    return {
      ok: false,
      manifestPath,
      assetCount: 0,
      wasmCount: 0,
      missingAssets: [],
      hashMismatches: [],
      error: 'Invalid vendor/manifest.json structure',
    };
  }

  const missingAssets = [];
  const hashMismatches = [];
  let wasmCount = 0;

  for (const asset of manifest.assets) {
    if (typeof asset.file === 'string' && asset.file.endsWith('.wasm')) {
      wasmCount += 1;
    }
    const assetPath = join(vendorRoot, asset.file);
    let bytes;
    try {
      bytes = await readFile(assetPath);
    } catch {
      missingAssets.push(asset.file);
      continue;
    }
    if (verifyHashes && asset.sha256) {
      const digest = createHash('sha256').update(bytes).digest('hex');
      if (digest !== asset.sha256) {
        hashMismatches.push(asset.file);
      }
    }
  }

  return {
    ok: missingAssets.length === 0 && hashMismatches.length === 0 && wasmCount > 0,
    manifestPath,
    assetCount: manifest.assets.length,
    wasmCount,
    missingAssets,
    hashMismatches,
  };
}

function checkSecondOpinion(candidates) {
  if (candidates !== undefined) {
    for (const candidate of candidates) {
      try {
        const stat = fs.statSync(candidate);
        if (stat.isFile()) return { found: true, path: candidate };
      } catch (err) {
        void err;
        continue;
      }
    }
    return { found: false, path: null };
  }
  const foundPath = discoverSecondOpinionBin();
  return foundPath ? { found: true, path: foundPath } : { found: false, path: null };
}

export async function runDoctor(options = {}) {
  const packageRoot = options.packageRoot || DEFAULT_PACKAGE_ROOT;
  const verifyHashes = options.verifyHashes !== false;
  const pathOptions = {
    pathEnv: options.pathEnv,
    pathExt: options.pathExt,
    platform: options.platform,
  };

  const nodeCheck = checkNodeRuntime(options.nodeVersion);
  const vendorCheck = await checkVendorAssets(packageRoot, verifyHashes);
  const gitPath = findBinaryOnPath('git', pathOptions);
  const adapters = OPTIONAL_ADAPTER_SPECS.map((spec) => {
    let foundPath = null;
    for (const bin of spec.binaries) {
      foundPath = findBinaryOnPath(bin, pathOptions);
      if (foundPath) break;
    }
    return {
      id: spec.id,
      found: Boolean(foundPath),
      path: foundPath,
      optional: true,
    };
  });
  const secondOpinion = checkSecondOpinion(options.secondOpinionCandidates);

  const ok = nodeCheck.ok && vendorCheck.ok;
  return {
    ok,
    exitCode: ok ? 0 : 2,
    checks: {
      node: nodeCheck,
      vendor: vendorCheck,
      git: { found: Boolean(gitPath), path: gitPath, optional: true },
      adapters,
      secondOpinion: { ...secondOpinion, optional: true },
    },
  };
}
