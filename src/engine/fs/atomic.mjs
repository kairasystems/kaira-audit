import crypto from 'node:crypto';
import fs from 'node:fs';
import { lstat, mkdir, realpath, rename, unlink, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

export function pathIsInsideRoot(realRoot, realCandidate) {
  const normRoot = resolve(realRoot);
  const normCand = resolve(realCandidate);
  const prefix = normRoot.endsWith(sep) ? normRoot : normRoot + sep;
  if (process.platform === 'win32') {
    return (
      normCand.toLowerCase() === normRoot.toLowerCase() ||
      normCand.toLowerCase().startsWith(prefix.toLowerCase())
    );
  }
  return normCand === normRoot || normCand.startsWith(prefix);
}

/**
 * Verifies that targetPath stays lexically within rootDir and that no existing
 * path component from rootDir down to targetPath is a symlink escaping rootDir.
 */
export async function assertNoSymlinkEscape(rootDir, targetPath) {
  const absRoot = resolve(rootDir);
  const absTarget = resolve(targetPath);
  const rel = relative(absRoot, absTarget);
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`Target path escapes root directory: ${targetPath}`);
  }
  let realRoot;
  try {
    realRoot = await realpath(absRoot);
  } catch {
    realRoot = absRoot;
  }
  const parts = rel.split(sep).filter(Boolean);
  let cur = absRoot;
  let deepestExisting = absRoot;
  for (const part of parts) {
    cur = join(cur, part);
    try {
      const st = await lstat(cur);
      if (st.isSymbolicLink()) {
        throw new Error(`Symlink escape blocked at path component: ${part}`);
      }
      deepestExisting = cur;
    } catch (err) {
      if (err && err.code === 'ENOENT') break;
      throw err;
    }
  }
  try {
    const realExisting = await realpath(deepestExisting);
    if (!pathIsInsideRoot(realRoot, realExisting)) {
      throw new Error(`Resolved target escapes root directory: ${targetPath}`);
    }
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }
}

export function assertNoSymlinkEscapeSync(rootDir, targetPath) {
  const absRoot = resolve(rootDir);
  const absTarget = resolve(targetPath);
  const rel = relative(absRoot, absTarget);
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`Target path escapes root directory: ${targetPath}`);
  }
  let realRoot;
  try {
    realRoot = fs.realpathSync(absRoot);
  } catch {
    realRoot = absRoot;
  }
  const parts = rel.split(sep).filter(Boolean);
  let cur = absRoot;
  let deepestExisting = absRoot;
  for (const part of parts) {
    cur = join(cur, part);
    try {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink()) {
        throw new Error(`Symlink escape blocked at path component: ${part}`);
      }
      deepestExisting = cur;
    } catch (err) {
      if (err && err.code === 'ENOENT') break;
      throw err;
    }
  }
  try {
    const realExisting = fs.realpathSync(deepestExisting);
    if (!pathIsInsideRoot(realRoot, realExisting)) {
      throw new Error(`Resolved target escapes root directory: ${targetPath}`);
    }
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }
}

export async function writeFileAtomic(filePath, content, { mode } = {}) {
  await mkdir(dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(8).toString('hex')}.tmp`;
  try {
    const writeOpts = mode !== undefined ? { encoding: 'utf8', mode, flag: 'wx' } : { encoding: 'utf8', flag: 'wx' };
    await writeFile(tmpPath, content, writeOpts);
    await rename(tmpPath, filePath);
  } catch (err) {
    try {
      await unlink(tmpPath);
    } catch (cleanupErr) {
      void cleanupErr;
    }
    throw err;
  }
  return filePath;
}

export function writeFileAtomicSync(filePath, content, { mode } = {}) {
  fs.mkdirSync(dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(8).toString('hex')}.tmp`;
  try {
    const writeOpts = mode !== undefined ? { encoding: 'utf8', mode, flag: 'wx' } : { encoding: 'utf8', flag: 'wx' };
    fs.writeFileSync(tmpPath, content, writeOpts);
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch (cleanupErr) {
      void cleanupErr;
    }
    throw err;
  }
  return filePath;
}
