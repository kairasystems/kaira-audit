import { isAbsolute, relative } from 'node:path';

export function toRepoPosix(filePath, repoRoot) {
  if (!filePath) return '';
  const rel = isAbsolute(filePath) && repoRoot ? relative(repoRoot, filePath) : filePath;
  return String(rel).replace(/\\/g, '/').replace(/^\.\//, '');
}

export function isBinaryBuffer(buf) {
  if (!buf || typeof buf.subarray !== 'function') return false;
  const slice = buf.subarray(0, Math.min(buf.length, 8192));
  return slice.includes(0);
}

export function parseAdapterJson(stdout, adapterName, expectedType = 'array') {
  if (!stdout || !stdout.trim()) return null;
  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch (err) {
    void err;
    throw new Error(`Malformed JSON output from ${adapterName}`);
  }
  if (expectedType === 'array') {
    if (!Array.isArray(parsed)) {
      throw new Error(`Unexpected JSON shape from ${adapterName}: expected array`);
    }
  } else if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Unexpected JSON shape from ${adapterName}: expected object`);
  }
  return parsed;
}
