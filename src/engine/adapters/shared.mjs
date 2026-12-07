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
