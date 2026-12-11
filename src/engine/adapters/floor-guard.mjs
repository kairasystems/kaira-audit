import fs from 'node:fs';
import { join } from 'node:path';
import { compileExcludePatterns, matchesExcludePattern } from '../fs/exclude.mjs';
import { isTestFile } from '../graph/parsers.mjs';
import { runHardenedGit } from '../process-utils.mjs';

const SUPPRESSIONS_RE =
  /@ts-ignore|@ts-nocheck|@ts-expect-error|eslint-disable|biome-ignore|oxlint-disable|#\s*noqa|#\s*type:\s*ignore|istanbul ignore|c8 ignore|nosemgrep|gitleaks:allow|Stryker disable/;
const STUBS_RE =
  /throw new (?:Error|NotImplementedError?)\s*\([^)]*not implemented|raise NotImplementedError\b|catch\s*(?:\([^)]*\))?\s*\{\s*\}|\bpass\s*#\s*stub\b/i;
const SKIPS_RE =
  /\.(?:skip|only|todo)\b|\bxit\(|\bxdescribe\(|@pytest\.mark\.skip|@unittest\.skip|\bt\.Skip\(/;

const IS_DOC_RE = /\.(?:md|mdx|txt)$/i;
const IS_SELF_GUARD_RE = /(?:^|\/)(?:floor-guard|test-guards)\.mjs$/;

async function runGit(args, cwd) {
  const res = await runHardenedGit(args, cwd, 15000);
  return res ? res.stdout : null;
}

function isSafeGitRef(ref) {
  return typeof ref === 'string' && ref.length > 0 && !ref.startsWith('-') && !/[\0\s]/.test(ref);
}

function loadConstraintsIgnore(repoRoot) {
  const filePath = join(repoRoot, '.constraintsignore');
  try {
    const lst = fs.lstatSync(filePath);
    if (lst.isSymbolicLink() || !lst.isFile() || lst.size > 256 * 1024) return [];
    const lines = fs
      .readFileSync(filePath, 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'));
    return compileExcludePatterns(lines);
  } catch (err) {
    void err;
    return [];
  }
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

    return { findings, notifications: [] };
  },
};
