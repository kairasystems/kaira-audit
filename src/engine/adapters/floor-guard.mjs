import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { pathIsInsideRoot } from '../fs/atomic.mjs';
import { compileExcludePatterns, matchesExcludePattern } from '../fs/exclude.mjs';
import { isTestFile } from '../graph/parsers.mjs';
import { ARTIFACT_JSON_LIMITS, parseJsonSafe } from '../json-safety.mjs';
import { buildScrubbedEnv, findBinaryOnPath, isSafeGitRef, runHardenedGit } from '../process-utils.mjs';

const execFileAsync = promisify(execFile);
const AUDIT_PACKAGE_ROOT = resolve(fileURLToPath(import.meta.url), '..', '..', '..', '..');

const SUPPRESSIONS_RE =
  /@ts-ignore|@ts-nocheck|@ts-expect-error|eslint-disable|biome-ignore|oxlint-disable|#\s*noqa|#\s*type:\s*ignore|istanbul ignore|c8 ignore|nosemgrep|gitleaks:allow|Stryker disable/;
const STUBS_RE =
  /throw new (?:Error|NotImplementedError?)\s*\([^)]*not implemented|raise NotImplementedError\b|catch\s*(?:\([^)]*\))?\s*\{\s*\}|\bpass\s*#\s*stub\b/i;
const SKIPS_RE =
  /\.(?:skip|only|todo)\b|\bxit\(|\bxdescribe\(|@pytest\.mark\.skip|@unittest\.skip|\bt\.Skip\(/;

const IS_DOC_RE = /\.(?:md|mdx|txt)$/i;
const IS_SELF_GUARD_RE = /(?:^|\/)(?:floor-guard|test-guards)\.mjs$/;

function resolveSpokeExecutable(filePath, repoRoot, { allowSymlink = false, isExplicit = false } = {}) {
  if (!filePath || typeof filePath !== 'string') return null;
  let realPath;
  try {
    const lst = fs.lstatSync(filePath);
    if (!allowSymlink && lst.isSymbolicLink()) return null;
    realPath = fs.realpathSync(filePath);
    if (!fs.statSync(realPath).isFile()) return null;
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) return null;
    return null;
  }
  if (repoRoot && !isExplicit) {
    try {
      const realRepo = fs.realpathSync(resolve(repoRoot));
      if (pathIsInsideRoot(realRepo, realPath)) return null;
    } catch (err) {
      if (err && err.code !== 'ENOENT') return null;
    }
  }
  if (/\.(?:mjs|cjs|js)$/i.test(realPath)) {
    return { found: true, path: realPath, exec: process.execPath, prefixArgs: [realPath], isNodeScript: true };
  }
  if (/\.(?:cmd|bat)$/i.test(realPath)) {
    try {
      const raw = fs.readFileSync(realPath, 'utf8');
      const match = raw.match(/%~?dp0%\\([^"\r\n]+?\.(?:mjs|cjs|js))/i);
      if (!match) return null;
      const shimDir = resolve(realPath, '..');
      const target = resolve(shimDir, match[1]);
      const realTarget = fs.realpathSync(target);
      if (!fs.statSync(realTarget).isFile()) return null;
      return { found: true, path: realTarget, exec: process.execPath, prefixArgs: [realTarget], isNodeScript: true };
    } catch (err) {
      if (err && err.code === 'ENOENT') return null;
      return null;
    }
  }
  return { found: true, path: realPath, exec: realPath, prefixArgs: [], isNodeScript: false };
}

export function discoverFloorGuardSpoke({ env = process.env, pathEnv, repoRoot, explicitBin } = {}) {
  const candidates = [];
  if (explicitBin) candidates.push({ path: resolve(explicitBin), allowSymlink: true, isExplicit: true });
  if (env && env.KAIRA_KIT_ROOT) {
    candidates.push({ path: join(env.KAIRA_KIT_ROOT, 'scripts', 'floor-guard.mjs'), allowSymlink: false, isExplicit: false });
  }
  const onPath = findBinaryOnPath('floor-guard', { pathEnv, excludeDir: repoRoot });
  if (onPath) candidates.push({ path: onPath, allowSymlink: true, isExplicit: false });
  const home = os.homedir();
  if (home) {
    candidates.push({ path: join(home, '.gemini', 'config', 'plugins', 'kaira-kit', 'scripts', 'floor-guard.mjs'), allowSymlink: false, isExplicit: false });
    candidates.push({ path: join(home, '.agents', 'plugins', 'kaira-kit', 'scripts', 'floor-guard.mjs'), allowSymlink: false, isExplicit: false });
  }
  candidates.push({ path: resolve(AUDIT_PACKAGE_ROOT, '..', 'kaira-kit', 'scripts', 'floor-guard.mjs'), allowSymlink: false, isExplicit: false });

  for (const candidate of candidates) {
    const resolved = resolveSpokeExecutable(candidate.path, repoRoot, candidate);
    if (resolved) return resolved;
  }
  return { found: false, path: null, exec: null, prefixArgs: [], isNodeScript: false };
}

async function runExternalFloorGuard(spoke, top, baseRef) {
  const bin = spoke.exec || (spoke.isNodeScript ? process.execPath : spoke.path);
  const prefixArgs = Array.isArray(spoke.prefixArgs) ? spoke.prefixArgs : spoke.isNodeScript ? [spoke.path] : [];
  const args = [
    ...prefixArgs,
    '--cwd',
    top,
    '--base',
    baseRef || 'HEAD',
    '--format',
    'sarif',
  ];
  let stdout = '';
  let stderr = '';
  let exitCode = 0;
  try {
    const res = await execFileAsync(bin, args, {
      cwd: top,
      env: buildScrubbedEnv(),
      encoding: 'utf8',
      timeout: 15000,
      maxBuffer: 10 * 1024 * 1024,
      windowsHide: true,
    });
    stdout = res.stdout || '';
  } catch (err) {
    exitCode = typeof err.code === 'number' ? err.code : 2;
    stdout = err.stdout || '';
    stderr = err.stderr || err.message || '';
  }

  if (exitCode !== 0 && exitCode !== 1) {
    const isLegacyFlag = /unknown argument|unsupported format/i.test(stderr);
    return {
      ok: false,
      reason: isLegacyFlag ? 'no-sarif' : 'exec-error',
      detail: stderr.trim().slice(0, 200),
    };
  }
  let sarif;
  try {
    sarif = parseJsonSafe(stdout, { ...ARTIFACT_JSON_LIMITS, label: 'floor-guard SARIF' });
  } catch (err) {
    return { ok: false, reason: 'parse-error', detail: err.message };
  }
  if (!sarif || sarif.version !== '2.1.0' || !Array.isArray(sarif.runs)) {
    return { ok: false, reason: 'no-sarif', detail: 'non-SARIF output' };
  }

  const findings = [];
  for (const run of sarif.runs) {
    for (const res of run.results || []) {
      const loc = res?.locations?.[0]?.physicalLocation;
      const uri = loc?.artifactLocation?.uri || '';
      const line = loc?.region?.startLine || 1;
      const extFp = res?.partialFingerprints?.['kaira/v1'] || null;
      findings.push({
        adapterId: 'floor-guard',
        ruleId: res.ruleId || 'KAIRA-KIT-FLOOR',
        level: res.level || 'error',
        category: 'quality',
        path: uri,
        line,
        message: res?.message?.text || res.ruleId || 'Floor guard violation',
        snippet: null,
        ...(extFp ? { externalFingerprint: extFp } : {}),
      });
    }
  }
  return { ok: true, findings };
}

async function runGit(args, cwd) {
  const res = await runHardenedGit(args, cwd, 15000);
  return res ? res.stdout : null;
}

function loadConstraintsIgnore(repoRoot) {
  const patterns = [];
  for (const relFile of ['.constraintsignore', join('.kaira', 'ignore')]) {
    const filePath = join(repoRoot, relFile);
    try {
      const lst = fs.lstatSync(filePath);
      if (lst.isSymbolicLink() || !lst.isFile() || lst.size > 256 * 1024) continue;
      const lines = fs
        .readFileSync(filePath, 'utf8')
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith('#'));
      patterns.push(...lines);
    } catch (err) {
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) continue;
      throw err;
    }
  }
  return compileExcludePatterns(patterns);
}

async function runBuiltInFallback(top, diffTarget, fallbackMessage) {
  const trackedDiff = await runGit(['diff', '--no-textconv', '--no-ext-diff', '--unified=0', diffTarget, '--'], top);
  if (trackedDiff === null) {
    return {
      findings: [],
      skipped: true,
      notifications: [{ level: 'note', message: `floor-guard skipped: could not diff against ${diffTarget}` }],
    };
  }

  const ignoreCompiled = loadConstraintsIgnore(top);
  const isIgnored = (rel) => matchesExcludePattern(ignoreCompiled, rel, rel.split('/').pop());

  const findings = [];
  const pathOf = (s) => s.replace(/^[ab]\//, '').replace(/\t$/, '');
  let file = '';
  let oldFile = '';
  let inHeader = false;
  let newLine = 0;

  for (const line of trackedDiff.split(/\r?\n/)) {
    if (line.startsWith('diff ')) {
      inHeader = true;
    } else if (line.startsWith('@@')) {
      inHeader = false;
      const m = /^@@ -(\d+)(?:,\d+)? \+(\d+)/.exec(line);
      if (m) newLine = Number(m[2]);
    } else if (inHeader) {
      if (line.startsWith('--- ')) {
        oldFile = pathOf(line.slice(4));
      } else if (line.startsWith('+++ ')) {
        const newFile = pathOf(line.slice(4));
        file = newFile === '/dev/null' ? oldFile : newFile;
        if (newFile === '/dev/null' && !isIgnored(file) && isTestFile(file)) {
          findings.push({
            adapterId: 'floor-guard',
            ruleId: 'floor-guard/test-deleted',
            level: 'error',
            category: 'quality',
            path: file,
            line: 1,
            message: `Test file deleted without approved exception: ${file}`,
            snippet: null,
          });
        }
      }
    } else if (line.startsWith('+')) {
      const text = line.slice(1);
      if (!isIgnored(file) && !IS_DOC_RE.test(file) && !IS_SELF_GUARD_RE.test(file) && !file.endsWith('CONSTRAINTS.md')) {
        if (SUPPRESSIONS_RE.test(text)) {
          findings.push({
            adapterId: 'floor-guard',
            ruleId: 'floor-guard/silenced-checker',
            level: 'error',
            category: 'quality',
            path: file,
            line: newLine,
            message: `Checker suppression comment added at ${file}:${newLine}`,
            snippet: null,
          });
        } else if (STUBS_RE.test(text)) {
          findings.push({
            adapterId: 'floor-guard',
            ruleId: 'floor-guard/unfinished-work',
            level: 'error',
            category: 'quality',
            path: file,
            line: newLine,
            message: `Unfinished stub or empty catch block added at ${file}:${newLine}`,
            snippet: null,
          });
        } else if (SKIPS_RE.test(text)) {
          findings.push({
            adapterId: 'floor-guard',
            ruleId: 'floor-guard/test-made-easier',
            level: 'error',
            category: 'quality',
            path: file,
            line: newLine,
            message: `Test skip/only directive added at ${file}:${newLine}`,
            snippet: null,
          });
        }
      }
      newLine += 1;
    }
  }

  return {
    findings,
    delegated: false,
    notifications: [{ level: 'note', message: fallbackMessage }],
  };
}

export const floorGuardAdapter = {
  id: 'floor-guard',
  kind: 'builtin',
  profiles: ['fast', 'deep', 'forensics'],
  isEligible() {
    return true;
  },
  async run(context = {}) {
    const repoRoot = context.repoRoot || process.cwd();
    const top = (await runGit(['rev-parse', '--show-toplevel'], repoRoot))?.trim();
    if (!top) {
      return {
        findings: [],
        skipped: true,
        notifications: [{ level: 'note', message: 'floor-guard skipped: target is not a Git repository' }],
      };
    }

    let diffTarget = 'HEAD';
    if (context.baseRef) {
      if (!isSafeGitRef(context.baseRef)) {
        return {
          findings: [],
          failed: true,
          notifications: [
            { level: 'warning', message: 'floor-guard skipped: invalid --base ref' },
          ],
        };
      }
      const mergeBase = (await runGit(['merge-base', '--end-of-options', context.baseRef, 'HEAD'], top))?.trim();
      if (!mergeBase) {
        return {
          findings: [],
          failed: true,
          notifications: [
            { level: 'warning', message: `floor-guard skipped: could not resolve --base ${context.baseRef}` },
          ],
        };
      }
      diffTarget = mergeBase;
    }

    if (!context.forceFallback) {
      const spoke = discoverFloorGuardSpoke({
        env: context.env || process.env,
        pathEnv: context.pathEnv,
        repoRoot: top,
        explicitBin: context.floorGuardBin,
      });
      if (spoke.found) {
        const delegatedRes = await runExternalFloorGuard(spoke, top, context.baseRef || 'HEAD');
        if (delegatedRes.ok) {
          return {
            findings: delegatedRes.findings,
            delegated: true,
            notifications: [
              { level: 'note', message: 'floor-guard delegated to external kaira-kit CLI spoke (SARIF 2.1.0)' },
            ],
          };
        }
        return runBuiltInFallback(
          top,
          diffTarget,
          'floor-guard fallback: external floor-guard lacks SARIF 2.1.0 (--format sarif); using minimal built-in diff scanner (upgrade kaira-kit >= 2.3.0 for full CONSTRAINTS.md ratchet)'
        );
      }
    }

    return runBuiltInFallback(
      top,
      diffTarget,
      'floor-guard fallback: external kaira-kit floor-guard CLI not found; using minimal built-in diff scanner (install @kairasystems/kaira-kit for full CONSTRAINTS.md ratchet)'
    );
  },
};
