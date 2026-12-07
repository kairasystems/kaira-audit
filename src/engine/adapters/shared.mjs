import { isAbsolute, relative } from 'node:path';

export function toRepoPosix(repoRoot, filePath) {
  if (!filePath || typeof filePath !== 'string') return '';
  const rel = isAbsolute(filePath) ? relative(repoRoot, filePath) : filePath;
  return rel.replace(/\\/g, '/').replace(/^\.\//, '');
}
