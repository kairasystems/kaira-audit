import { createHmac, randomBytes } from 'node:crypto';
import { formatRedactedSecretMessage, isSecretExemptPath, matchSecretPatternsOnLine, redactFinding } from '../redaction.mjs';
import { spawnHardenedGit } from '../process-utils.mjs';
import { isBinaryBuffer } from './shared.mjs';

const DEFAULTS = {
  maxCommits: 1000,
  maxBlobs: 10000,
  maxBlobBytes: 512 * 1024,
  softTimeoutMs: 90000,
  allRefs: false,
  bloatWarnBytes: 1024 * 1024,
  bloatErrorBytes: 10 * 1024 * 1024,
  packWarnBytes: 100 * 1024 * 1024,
};

const ZERO_OID = '0000000000000000000000000000000000000000';
const LFS_PREFIX = 'version https://git-lfs.github.com/spec/v1';

async function writeOidsSafely(proc, oids) {
  let exited = false;
  const exitP = proc.waitForExit().then(() => {
    exited = true;
  });
  proc.stdin.on('error', (err) => {
    void err;
  });
  for (const oid of oids) {
    if (exited || proc.stdin.destroyed || proc.stdin.writableEnded) break;
    const ok = proc.stdin.write(`${oid}\n`);
    if (!ok) {
      await Promise.race([
        new Promise((resolveDrain) => proc.stdin.once('drain', resolveDrain)),
        exitP,
      ]);
    }
  }
  if (!proc.stdin.destroyed && !proc.stdin.writableEnded) {
    proc.stdin.end();
  }
}

async function collectGitStdout(args, cwd, timeoutMs = 15000) {
  const proc = spawnHardenedGit(args, { cwd, timeoutMs });
  const chunks = [];
  proc.stdout.on('data', (c) => chunks.push(c));
  if (proc.stderr) proc.stderr.resume();
  proc.stdin.on('error', (err) => {
    void err;
  });
  proc.stdin.end();
  const { exitCode, timedOut } = await proc.waitForExit();
  return { exitCode, timedOut, buffer: Buffer.concat(chunks) };
}

export async function readHeadTree(cwd) {
  const headBlobs = new Map();
  const headFilePaths = new Set();
  const { exitCode, buffer } = await collectGitStdout(['ls-tree', '-r', '-l', '-z', 'HEAD'], cwd, 20000);
  if (exitCode !== 0) return { headBlobs, headFilePaths };
  const entries = buffer.toString('utf8').split('\0');
  for (const entry of entries) {
    if (!entry) continue;
    const tabIdx = entry.indexOf('\t');
    if (tabIdx < 0) continue;
    const meta = entry.slice(0, tabIdx).trim().split(/\s+/);
    const filePath = entry.slice(tabIdx + 1).replace(/\\/g, '/');
    const type = meta[1];
    const oid = meta[2];
    const size = Number(meta[3]);
    if (type === 'blob' && oid && oid !== ZERO_OID) {
      headBlobs.set(oid, { path: filePath, size: Number.isFinite(size) ? size : 0 });
      if (filePath) headFilePaths.add(filePath);
    }
  }
  return { headBlobs, headFilePaths };
}

function remainingBudgetMs(startMs, softTimeoutMs) {
  return Math.max(0, softTimeoutMs - (Date.now() - startMs));
}

async function stageBHistoryWalk(cwd, bounds, startMs) {
  const args = [
    'log',
    '--raw',
    '--no-abbrev',
    '--no-renames',
    '--no-textconv',
    '--no-ext-diff',
    '-z',
    '--format=COMMIT%x00%H%x00%ct',
  ];
  if (bounds.maxCommits > 0) {
    args.push('-n', String(bounds.maxCommits + 1));
  }
  args.push(bounds.allRefs ? '--all' : 'HEAD');

  const budget = Math.max(1000, remainingBudgetMs(startMs, bounds.softTimeoutMs));
  const { exitCode, timedOut, buffer } = await collectGitStdout(args, cwd, budget);
  const gitLogFailed = exitCode !== 0 && !timedOut;
  const tokens = buffer.toString('utf8').split('\0');
  const uniqueBlobs = new Map();
  let commitCount = 0;
  let currentCommit = null;
  let truncatedCommits = false;
  let truncatedBlobs = false;
  let timedOutSoft = timedOut;

  for (let i = 0; i < tokens.length; i++) {
    if (Date.now() - startMs >= bounds.softTimeoutMs) {
      timedOutSoft = true;
      break;
    }
    const tok = tokens[i];
    if (!tok) continue;
    const trimmed = tok.replace(/^\n+/, '');

    if (trimmed === 'COMMIT') {
      const sha = tokens[i + 1] || '';
      i += 2; // skip sha + timestamp
      commitCount += 1;
      if (bounds.maxCommits > 0 && commitCount > bounds.maxCommits) {
        truncatedCommits = true;
        break;
      }
      currentCommit = sha;
      continue;
    }

    if (trimmed.startsWith(':') && currentCommit) {
      const parts = trimmed.slice(1).split(/\s+/);
      const oldOid = parts[2];
      const newOid = parts[3];
      const filePath = tokens[i + 1] || '';
      i += 1;

      for (const oid of [newOid, oldOid]) {
        if (!oid || oid === ZERO_OID) continue;
        if (!uniqueBlobs.has(oid)) {
          if (uniqueBlobs.size >= bounds.maxBlobs) {
            truncatedBlobs = true;
            continue;
          }
          uniqueBlobs.set(oid, {
            oid,
            path: filePath,
            earliestCommitSha: currentCommit,
            earliestOrder: commitCount,
            occurrences: 1,
          });
        } else {
          const rec = uniqueBlobs.get(oid);
          rec.earliestCommitSha = currentCommit;
          rec.earliestOrder = commitCount;
          rec.occurrences += 1;
        }
      }
    }
  }

  return { uniqueBlobs, truncatedCommits, truncatedBlobs, timedOutSoft, gitLogFailed };
}

async function stageCBatchCheck(cwd, oids, timeoutMs) {
  const sizes = new Map();
  if (oids.length === 0) return { sizes, failed: false };
  const proc = spawnHardenedGit(['cat-file', '--batch-check=%(objectname) %(objecttype) %(objectsize)'], {
    cwd,
    timeoutMs,
  });

  const chunks = [];
  proc.stdout.on('data', (c) => chunks.push(c));
  if (proc.stderr) proc.stderr.resume();

  await writeOidsSafely(proc, oids);
  const exitInfo = await proc.waitForExit();

  const text = Buffer.concat(chunks).toString('utf8');
  for (const line of text.split(/\r?\n/)) {
    if (!line) continue;
    const parts = line.split(' ');
    if (parts.length >= 3 && parts[1] === 'blob') {
      const size = Number(parts[2]);
      if (Number.isFinite(size)) sizes.set(parts[0], size);
    }
  }
  return { sizes, failed: exitInfo.exitCode !== 0 && !exitInfo.timedOut, timedOut: Boolean(exitInfo.timedOut) };
}

async function readCountObjectsBytes(cwd) {
  const { exitCode, buffer } = await collectGitStdout(['count-objects', '-v'], cwd, 10000);
  if (exitCode !== 0) return 0;
  let kib = 0;
  for (const line of buffer.toString('utf8').split(/\r?\n/)) {
    const m = /^(?:size|size-pack):\s*(\d+)/.exec(line.trim());
    if (m) kib += Number(m[1]);
  }
  return kib * 1024;
}

async function stageDBatchScan(cwd, oids, onBlob, timeoutMs) {
  if (oids.length === 0) return { failed: false };
  const proc = spawnHardenedGit(['cat-file', '--batch'], { cwd, timeoutMs });

  let buf = Buffer.alloc(0);
  let state = 'header';
  let curOid = '';
  let curType = '';
  let curSize = 0;

  const parseAvailable = () => {
    while (true) {
      if (state === 'header') {
        const nl = buf.indexOf(10);
        if (nl < 0) return;
        const headerLine = buf.subarray(0, nl).toString('utf8').trim();
        buf = buf.subarray(nl + 1);
        if (!headerLine) continue;
        const parts = headerLine.split(' ');
        if (parts.length >= 2 && parts[1] === 'missing') {
          continue;
        }
        if (parts.length >= 3 && Number.isFinite(Number(parts[2]))) {
          curOid = parts[0];
          curType = parts[1];
          curSize = Number(parts[2]);
          state = 'body';
        }
      } else {
        if (buf.length < curSize + 1) return;
        const body = buf.subarray(0, curSize);
        buf = buf.subarray(curSize + 1);
        state = 'header';
        if (curType === 'blob') {
          onBlob(curOid, body);
        }
      }
    }
  };

  proc.stdout.on('data', (chunk) => {
    buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
    parseAvailable();
  });
  if (proc.stderr) proc.stderr.resume();

  await writeOidsSafely(proc, oids);
  const exitInfo = await proc.waitForExit();
  parseAvailable();
  return { failed: exitInfo.exitCode !== 0 && !exitInfo.timedOut, timedOut: Boolean(exitInfo.timedOut) };
}

function scanBlobTextForSecrets(text, hmacKey) {
  const hits = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    for (const hit of matchSecretPatternsOnLine(lines[i])) {
      const digest = createHmac('sha256', hmacKey).update(hit.value).digest('hex');
      hits.push({
        ruleId: hit.ruleId,
        ruleName: hit.ruleName,
        line: i + 1,
        digest,
      });
    }
  }
  return hits;
}

export const gitForensicsAdapter = {
  id: 'git-forensics',
  kind: 'builtin',
  profiles: ['forensics'],
  defaultTimeoutMs: 120000,
  async run(context = {}) {
    const startMs = Date.now();
    const cwd = context.repoRoot || process.cwd();
    const bounds = { ...DEFAULTS, ...(context.forensics || {}) };
    if (context.maxCommits !== undefined) bounds.maxCommits = context.maxCommits;
    if (context.allRefs !== undefined) bounds.allRefs = context.allRefs;
    if (context.bloatWarnBytes !== undefined) bounds.bloatWarnBytes = context.bloatWarnBytes;
    if (context.bloatErrorBytes !== undefined) bounds.bloatErrorBytes = context.bloatErrorBytes;
    const workingTreeSecretsActive = context.workingTreeSecretsActive !== false;

    const notifications = [];
    const findings = [];
    let partialHistory = false;

    const topRes = await collectGitStdout(['rev-parse', '--show-toplevel'], cwd, 10000);
    if (topRes.exitCode !== 0) {
      notifications.push({ level: 'note', message: 'git-forensics skipped: target is not a Git repository' });
      return { findings, notifications, partialHistory: false, skippedNonGit: true };
    }

    const shallowRes = await collectGitStdout(['rev-parse', '--is-shallow-repository'], cwd, 10000);
    if (shallowRes.buffer.toString('utf8').trim() === 'true') {
      partialHistory = true;
      notifications.push({ level: 'warning', message: 'Shallow Git repository detected; history forensics is partial' });
    }

    // Stage A: HEAD index
    const { headBlobs, headFilePaths } = await readHeadTree(cwd);

    // Stage B: Bounded history walk
    const { uniqueBlobs, truncatedCommits, truncatedBlobs, timedOutSoft, gitLogFailed } = await stageBHistoryWalk(cwd, bounds, startMs);
    let failed = Boolean(gitLogFailed);
    if (gitLogFailed) {
      partialHistory = true;
      notifications.push({ level: 'warning', message: 'git-forensics git log history walk failed or timed out' });
    }
    if (truncatedCommits || truncatedBlobs || timedOutSoft) {
      partialHistory = true;
      const reasons = [
        truncatedCommits ? `maxCommits=${bounds.maxCommits}` : null,
        truncatedBlobs ? `maxBlobs=${bounds.maxBlobs}` : null,
        timedOutSoft ? `softTimeoutMs=${bounds.softTimeoutMs}` : null,
      ].filter(Boolean);
      notifications.push({
        level: 'warning',
        message: `Git history scan truncated (${reasons.join(', ')}); partial findings emitted`,
      });
    }

    // Union of HEAD + history OIDs
    const allBlobMeta = new Map();
    for (const [oid, info] of headBlobs.entries()) {
      allBlobMeta.set(oid, { oid, path: info.path, inHead: true, earliestCommitSha: null, earliestOrder: 0, occurrences: 1 });
    }
    for (const [oid, info] of uniqueBlobs.entries()) {
      if (allBlobMeta.has(oid)) {
        const existing = allBlobMeta.get(oid);
        existing.earliestCommitSha = info.earliestCommitSha;
        existing.earliestOrder = info.earliestOrder ?? 0;
        existing.occurrences = info.occurrences;
      } else {
        allBlobMeta.set(oid, {
          oid,
          path: info.path,
          inHead: false,
          earliestCommitSha: info.earliestCommitSha,
          earliestOrder: info.earliestOrder ?? 0,
          occurrences: info.occurrences,
        });
      }
    }

    // Stage C: Exact blob sizes & bloat detection
    const allOids = Array.from(allBlobMeta.keys());
    const remC = remainingBudgetMs(startMs, bounds.softTimeoutMs);
    const stageCRes = remC > 0 ? await stageCBatchCheck(cwd, allOids, Math.max(1000, remC)) : { sizes: new Map(), failed: false, timedOut: true };
    const sizes = stageCRes.sizes;
    if (stageCRes.failed) {
      failed = true;
      partialHistory = true;
      notifications.push({ level: 'warning', message: 'git-forensics cat-file --batch-check failed' });
    } else if (stageCRes.timedOut) {
      partialHistory = true;
      notifications.push({ level: 'warning', message: 'git-forensics softTimeoutMs reached during cat-file --batch-check; partial findings emitted' });
    }

    const headScanOids = [];
    const histScanOids = [];
    let totalScannedBytes = 0;
    let deletedBytes = 0;

    for (const [oid, meta] of allBlobMeta.entries()) {
      const size = sizes.get(oid) || 0;
      totalScannedBytes += size;
      if (!meta.inHead) deletedBytes += size;

      if (size >= bounds.bloatWarnBytes) {
        const isErr = size >= bounds.bloatErrorBytes;
        const mib = (size / (1024 * 1024)).toFixed(2);
        findings.push({
          adapterId: 'git-forensics',
          ruleId: 'git-forensics/blob-bloat',
          level: isErr ? 'error' : 'warning',
          category: 'bloat',
          path: meta.path,
          line: 1,
          in_head: meta.inHead,
          blob_oid: oid,
          commit_sha: meta.earliestCommitSha,
          message: `Oversized tracked blob (${mib} MiB) in ${meta.path}${meta.inHead ? '' : ' (historical deleted blob)'}`,
          snippet: null,
        });
      } else if (size > 0 && size <= bounds.maxBlobBytes && !isSecretExemptPath(meta.path)) {
        if (meta.inHead) headScanOids.push(oid);
        else histScanOids.push(oid);
      }
    }

    // Packfile & deleted-blob ratio checks
    const storeBytes = await readCountObjectsBytes(cwd);
    if (storeBytes >= bounds.packWarnBytes) {
      findings.push({
        adapterId: 'git-forensics',
        ruleId: 'git-forensics/pack-bloat',
        level: 'warning',
        category: 'bloat',
        path: '.git',
        line: 1,
        in_head: true,
        blob_oid: null,
        commit_sha: null,
        message: `Git object store size (${(storeBytes / (1024 * 1024)).toFixed(1)} MiB) exceeds warning threshold`,
        snippet: null,
      });
    }
    if (totalScannedBytes >= 10 * 1024 * 1024 && deletedBytes / totalScannedBytes >= 0.5) {
      findings.push({
        adapterId: 'git-forensics',
        ruleId: 'git-forensics/deleted-blob-bloat',
        level: 'warning',
        category: 'bloat',
        path: '.git',
        line: 1,
        in_head: false,
        blob_oid: null,
        commit_sha: null,
        message: `Deleted historical blobs account for ${Math.round((deletedBytes / totalScannedBytes) * 100)}% of scanned Git bytes`,
        snippet: null,
      });
    }

    // Stage D: Backpressured streaming cat-file --batch with RAM-only ephemeral HMAC
    const hmacKey = randomBytes(32);
    const headSecretHmacs = new Set();
    const headFallbackFindings = new Map();

    const remHead = remainingBudgetMs(startMs, bounds.softTimeoutMs);
    const headRes = remHead > 0 ? await stageDBatchScan(
      cwd,
      headScanOids,
      (oid, body) => {
        if (isBinaryBuffer(body)) return;
        const text = body.toString('utf8');
        if (text.startsWith(LFS_PREFIX)) return;
        const meta = allBlobMeta.get(oid);
        for (const hit of scanBlobTextForSecrets(text, hmacKey)) {
          headSecretHmacs.add(hit.digest);
          if (!workingTreeSecretsActive) {
            const key = `${hit.ruleId}|${meta.path}|${hit.digest}`;
            if (!headFallbackFindings.has(key)) {
              headFallbackFindings.set(
                key,
                redactFinding({
                  adapterId: 'git-forensics',
                  ruleId: hit.ruleId,
                  ruleName: hit.ruleName,
                  category: 'secret',
                  level: 'error',
                  path: meta.path,
                  line: hit.line,
                  in_head: true,
                  blob_oid: oid,
                  commit_sha: meta.earliestCommitSha,
                  snippet: null,
                })
              );
            }
          }
        }
      },
      Math.max(1000, remHead)
    ) : { failed: false, timedOut: true };

    const historicalSecrets = new Map();
    if (headRes && headRes.failed) {
      failed = true;
      partialHistory = true;
      notifications.push({ level: 'warning', message: 'git-forensics HEAD cat-file --batch scan failed' });
    } else if (headRes && headRes.timedOut) {
      partialHistory = true;
      notifications.push({ level: 'warning', message: 'git-forensics softTimeoutMs reached during HEAD scan; partial findings emitted' });
    }
    const remHist = remainingBudgetMs(startMs, bounds.softTimeoutMs);
    const histRes = remHist > 0 ? await stageDBatchScan(
      cwd,
      histScanOids,
      (oid, body) => {
        if (isBinaryBuffer(body)) return;
        const text = body.toString('utf8');
        if (text.startsWith(LFS_PREFIX)) return;
        const meta = allBlobMeta.get(oid);
        for (const hit of scanBlobTextForSecrets(text, hmacKey)) {
          const isLiveInHead = headSecretHmacs.has(hit.digest);
          if (isLiveInHead) continue;
          const key = `${hit.ruleId}|${meta.path}|${hit.digest}`;
          const candidateOrder = meta.earliestOrder ?? 0;
          if (!historicalSecrets.has(key)) {
            historicalSecrets.set(key, {
              earliestOrder: candidateOrder,
              finding: redactFinding({
                adapterId: 'git-forensics',
                ruleId: hit.ruleId,
                ruleName: hit.ruleName,
                category: 'secret',
                level: 'error',
                path: meta.path,
                line: hit.line,
                in_head: isLiveInHead,
                blob_oid: oid,
                commit_sha: meta.earliestCommitSha,
                occurrencesInHistory: meta.occurrences,
                snippet: null,
              }),
              occurrencesInHistory: meta.occurrences,
            });
          } else {
            const existing = historicalSecrets.get(key);
            existing.occurrencesInHistory += meta.occurrences;
            existing.finding.occurrencesInHistory = existing.occurrencesInHistory;
            if (candidateOrder > existing.earliestOrder) {
              existing.earliestOrder = candidateOrder;
              existing.finding.commit_sha = meta.earliestCommitSha;
              existing.finding.blob_oid = oid;
              existing.finding.line = hit.line;
              existing.finding.message = formatRedactedSecretMessage(existing.finding);
            }
          }
        }
      },
      Math.max(1000, remHist)
    ) : { failed: false, timedOut: true };

    if (histRes && histRes.failed) {
      failed = true;
      partialHistory = true;
      notifications.push({ level: 'warning', message: 'git-forensics cat-file --batch scan failed' });
    } else if (histRes && histRes.timedOut) {
      partialHistory = true;
      notifications.push({ level: 'warning', message: 'git-forensics softTimeoutMs reached during history scan; partial findings emitted' });
    }

    for (const f of headFallbackFindings.values()) findings.push(f);
    for (const entry of historicalSecrets.values()) findings.push(entry.finding);

    return {
      findings,
      notifications,
      partialHistory,
      failed,
      headBlobOids: new Set(headBlobs.keys()),
      headFilePaths,
    };
  },
};
