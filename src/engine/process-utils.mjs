import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import { isAbsolute, join, resolve, sep } from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const SAFE_ENV_KEYS = new Set([
  'PATH',
  'PATHEXT',
  'SYSTEMROOT',
  'COMSPEC',
  'WINDIR',
  'HOME',
  'USERPROFILE',
  'TMP',
  'TEMP',
  'TMPDIR',
  'LANG',
  'LC_ALL',
]);

export function buildScrubbedEnv(extra = {}, allowKeys = null) {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    const upper = k.toUpperCase();
    if (typeof v !== 'string') continue;
    if (SAFE_ENV_KEYS.has(upper) || (allowKeys && allowKeys.has(upper))) {
      env[k] = v;
    }
  }
  return { ...env, ...extra };
}

export function isSafeGitRef(ref) {
  return typeof ref === 'string' && ref.length > 0 && !ref.startsWith('-') && !/[\0\s]/.test(ref);
}

export const HARDENED_GIT_PREFIX = [
  '-c', 'core.fsmonitor=false',
  '-c', 'core.pager=cat',
  '-c', 'core.quotePath=false',
  '-c', 'core.hooksPath=/dev/null',
  '-c', 'gc.auto=0',
  '-c', 'diff.external=',
  '-c', 'protocol.file.allow=never',
  '--no-pager',
  '--no-optional-locks',
];

export const HARDENED_GIT_ENV = {
  GIT_TERMINAL_PROMPT: '0',
  GIT_OPTIONAL_LOCKS: '0',
  LC_ALL: 'C',
};

export function spawnStreamingCommand(binary, args, options = {}) {
  const child = spawn(binary, args, {
    cwd: options.cwd || process.cwd(),
    env: buildScrubbedEnv(options.env || {}),
    shell: false,
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });

  let timedOut = false;
  let timer = null;
  if (options.timeoutMs && options.timeoutMs > 0) {
    timer = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, options.timeoutMs);
  }

  const exitPromise = new Promise((resolveExit) => {
    child.on('error', (err) => {
      if (timer) clearTimeout(timer);
      resolveExit({ exitCode: 1, timedOut, error: err });
    });
    child.on('close', (code) => {
      if (timer) clearTimeout(timer);
      resolveExit({ exitCode: code ?? 1, timedOut, error: null });
    });
  });

  return {
    child,
    stdin: child.stdin,
    stdout: child.stdout,
    stderr: child.stderr,
    waitForExit: () => exitPromise,
    kill: () => {
      if (timer) clearTimeout(timer);
      child.kill();
    },
  };
}

export function resolveGitBinary(cwd) {
  return findBinaryOnPath('git', { excludeDir: cwd || process.cwd() });
}

export function spawnHardenedGit(args, options = {}) {
  const cwd = options.cwd || process.cwd();
  const gitBin = resolveGitBinary(cwd);
  if (!gitBin) {
    throw new Error('git binary not found on PATH');
  }
  return spawnStreamingCommand(gitBin, [...HARDENED_GIT_PREFIX, ...args], {
    ...options,
    cwd,
    env: { ...HARDENED_GIT_ENV, ...(options.env || {}) },
  });
}

export function findBinaryOnPath(name, options = {}) {
  const platform = options.platform || process.platform;
  const pathEnv = options.pathEnv !== undefined ? options.pathEnv : process.env.PATH || '';
  if (!name || !pathEnv) return null;

  const excludedRoot = options.excludeDir ? resolve(options.excludeDir) : null;
  const excludedPrefix = excludedRoot
    ? (excludedRoot.endsWith(sep) ? excludedRoot : excludedRoot + sep)
    : null;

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
    if (!isAbsolute(dir)) continue;
    const resolvedDir = resolve(dir);
    if (
      excludedRoot &&
      (platform === 'win32'
        ? resolvedDir.toLowerCase() === excludedRoot.toLowerCase() ||
          resolvedDir.toLowerCase().startsWith(excludedPrefix.toLowerCase())
        : resolvedDir === excludedRoot || resolvedDir.startsWith(excludedPrefix))
    ) {
      continue;
    }
    for (const ext of extensions) {
      const candidate = join(resolvedDir, ext && !name.toLowerCase().endsWith(ext) ? name + ext : name);
      try {
        const stat = fs.statSync(candidate);
        if (!stat.isFile()) continue;
        if (platform !== 'win32') {
          fs.accessSync(candidate, fs.constants.X_OK);
        }
        return candidate;
      } catch (err) {
        void err;
        continue;
      }
    }
  }
  return null;
}

export async function runHardenedGit(args, cwd, timeoutMs = 15000) {
  const gitBin = resolveGitBinary(cwd);
  if (!gitBin) return null;
  try {
    const { stdout, stderr } = await execFileAsync(gitBin, [...HARDENED_GIT_PREFIX, ...args], {
      cwd,
      env: buildScrubbedEnv(HARDENED_GIT_ENV),
      encoding: 'utf8',
      maxBuffer: 10 * 1024 * 1024,
      timeout: timeoutMs,
      windowsHide: true,
    });
    return { exitCode: 0, stdout, stderr };
  } catch (err) {
    void err;
    return null;
  }
}
