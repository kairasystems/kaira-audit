import fs from 'node:fs';
import { join } from 'node:path';
import { HARDENED_GIT_ENV } from '../process-utils.mjs';
import { redactFinding } from '../redaction.mjs';
import { parseAdapterJson, toRepoPosix } from './shared.mjs';

function normalizeKeyPath(p) {
  return String(p || '').replace(/\\/g, '/').replace(/^\.\//, '');
}

/**
 * Deduplicates normalized gitleaks findings against built-in secrets (deep) or git-forensics (forensics).
 */
export function deduplicateGitleaksFindings(
  gitleaksFindings = [],
  { secretFindings = [], gitForensicsFindings = [], profile = 'deep' } = {}
) {
  const secretKeys = new Set(
    (secretFindings || []).map((f) => `${normalizeKeyPath(f.path)}:${f.line || 1}`)
  );

  const forensicKeys = new Set();
  for (const f of gitForensicsFindings || []) {
    const uri = normalizeKeyPath(f.path);
    const line = f.line || 1;
    if (f.blob_oid) forensicKeys.add(`${f.blob_oid}:${uri}:${line}`);
    if (f.commit_sha) forensicKeys.add(`${f.commit_sha}:${uri}:${line}`);
  }

  return (gitleaksFindings || []).filter((f) => {
    const uri = normalizeKeyPath(f.path);
    const line = f.line || 1;
    if (profile === 'forensics') {
      if (f.blob_oid && forensicKeys.has(`${f.blob_oid}:${uri}:${line}`)) return false;
      if (f.commit_sha && forensicKeys.has(`${f.commit_sha}:${uri}:${line}`)) return false;
      if (secretKeys.has(`${uri}:${line}`)) return false;
      return true;
    }
    return !secretKeys.has(`${uri}:${line}`);
  });
}

export const gitleaksAdapter = {
  id: 'gitleaks',
  kind: 'external',
  profiles: ['deep', 'forensics'],
  binaries: ['gitleaks'],
  defaultTimeoutMs: 60000,
  detectEligibility(repoRoot, _files = [], _adapterCfg = {}, context = {}) {
    if (context?.profile === 'forensics') {
      const gitDir = join(repoRoot, '.git');
      try {
        const gitLst = fs.lstatSync(gitDir);
        if (gitLst.isSymbolicLink() || !gitLst.isDirectory()) {
          return {
            eligible: false,
            reason: 'skipped: .git is missing, a symlink, or a linked worktree gitfile',
          };
        }
      } catch (err) {
        void err;
        return { eligible: false, reason: 'not a git repository' };
      }
      const gitConfigPath = join(gitDir, 'config');
      try {
        const lst = fs.lstatSync(gitConfigPath);
        if (lst.isSymbolicLink() || !lst.isFile() || lst.size > 512 * 1024) {
          return {
            eligible: false,
            reason: 'skipped: .git/config is symlinked, oversized, or not a regular file',
          };
        }
        const cfgText = fs.readFileSync(gitConfigPath, 'utf8');
        if (
          /\b(?:textconv|clean|smudge|fsmonitor|external)\s*=/i.test(cfgText) ||
          /^\s*\[\s*include(?:If)?\b/im.test(cfgText)
        ) {
          return {
            eligible: false,
            reason: 'skipped: .git/config contains potentially unsafe hook, filter, or include settings',
          };
        }
      } catch (err) {
        void err;
        return {
          eligible: false,
          reason: 'skipped: .git/config is missing or unreadable',
        };
      }
      return { eligible: true, reason: 'git repository detected for gitleaks forensics' };
    }
    return { eligible: true, reason: 'working-tree gitleaks scan' };
  },
  buildCommand(_repoRoot, _eligibility, context = {}) {
    if (context?.profile === 'forensics') {
      const maxCommits =
        Number.isInteger(context.maxCommits) && context.maxCommits > 0 ? context.maxCommits : 1000;
      return {
        args: [
          'git',
          '.',
          '--report-format',
          'json',
          '--report-path',
          '-',
          '--exit-code',
          '1',
          '--log-opts',
          `-n ${maxCommits}`,
        ],
        env: {
          ...HARDENED_GIT_ENV,
          GIT_CONFIG_PARAMETERS:
            "'core.fsmonitor=false' 'core.pager=cat' 'diff.external=' 'core.hooksPath=/dev/null'",
        },
        okExitCodes: [0, 1],
      };
    }
    return {
      args: ['dir', '.', '--report-format', 'json', '--report-path', '-', '--exit-code', '1'],
      okExitCodes: [0, 1],
    };
  },
  normalize(stdout, _stderr, context = {}) {
    const items = parseAdapterJson(stdout, 'gitleaks', 'array');
    if (!items || items.length === 0) return [];
    const isForensics = context?.profile === 'forensics';

    return items.map((item) => {
      if (item && typeof item === 'object') {
        delete item.Secret;
        delete item.Match;
        delete item.Line;
        delete item.Context;
      }
      const ruleId = String(item?.RuleID || 'secret').trim() || 'secret';
      const ruleName = String(item?.Description || ruleId).trim() || ruleId;
      const repoPath = toRepoPosix(item?.File || '', context.repoRoot);
      const line = Number.isInteger(item?.StartLine) && item.StartLine > 0 ? item.StartLine : 1;
      const column = Number.isInteger(item?.StartColumn) && item.StartColumn > 0 ? item.StartColumn : 1;
      const commitSha = typeof item?.Commit === 'string' && item.Commit.trim() ? item.Commit.trim() : null;
      const blobOid = typeof item?.BlobOID === 'string' && item.BlobOID.trim() ? item.BlobOID.trim() : null;
      const inHead = !isForensics
        ? true
        : !commitSha ||
          Boolean(context?.headBlobOids instanceof Set && blobOid && context.headBlobOids.has(blobOid)) ||
          Boolean(context?.headCommitSha && commitSha === context.headCommitSha) ||
          Boolean(!blobOid && context?.headFilePaths instanceof Set && context.headFilePaths.has(repoPath));

      return redactFinding({
        adapterId: 'gitleaks',
        ruleId: `secret/gitleaks/${ruleId}`,
        ruleName,
        category: 'secret',
        level: 'error',
        path: repoPath,
        line,
        column,
        in_head: inHead,
        blob_oid: blobOid,
        commit_sha: commitSha,
        snippet: null,
      });
    });
  },
};
