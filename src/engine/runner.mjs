import { execFile } from 'node:child_process';
import fs from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { floorGuardAdapter } from './adapters/floor-guard.mjs';
import { graphAstAdapter } from './adapters/graph-ast.mjs';
import { writeAuditBundle } from './bundle.mjs';
import { assignFingerprints } from './fingerprints.mjs';
import { collectRepoFiles } from './fs/collect.mjs';
import { isIncluded, isOversized } from './graph/parsers.mjs';
import {
  DEFAULT_BASELINE_FILE,
  applyBaselineAndWaivers,
  buildBaselineDocument,
  evaluatePolicy,
  loadBaseline,
  loadWaivers,
  writeBaselineFile,
} from './ratchet.mjs';
import { redactFinding, scanWorkingTreeSecrets } from './redaction.mjs';
import { buildSarifLog } from './sarif.mjs';
import { scoreFinding } from './scoring.mjs';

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

export function buildScrubbedEnv(extra = {}) {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (SAFE_ENV_KEYS.has(k.toUpperCase()) && typeof v === 'string') {
      env[k] = v;
    }
  }
  return { ...env, ...extra };
}

export async function runExternalCommand(binary, args, options = {}) {
  const timeout = options.timeoutMs || 30000;
  const maxBuffer = options.maxBuffer || 10 * 1024 * 1024;
  try {
    const { stdout, stderr } = await execFileAsync(binary, args, {
      cwd: options.cwd || process.cwd(),
      env: buildScrubbedEnv(options.env),
      encoding: 'utf8',
      timeout,
      maxBuffer,
      windowsHide: true,
    });
    return { exitCode: 0, stdout, stderr, timedOut: false };
  } catch (err) {
    return {
      exitCode: typeof err.code === 'number' ? err.code : 1,
      stdout: err.stdout || '',
      stderr: err.stderr || err.message || '',
      timedOut: Boolean(err.killed || err.signal === 'SIGTERM'),
    };
  }
}

function readWorkingTreeFilesForSecrets(repoRoot, excludePatterns) {
  const entries = collectRepoFiles(repoRoot, {
    excludePatterns: excludePatterns || [],
    isIncluded,
  });
  const out = [];
  for (const entry of entries) {
    if (isOversized(entry.size)) continue;
    let content;
    try {
      content = fs.readFileSync(entry.fullPath, 'utf8');
    } catch {
      continue;
    }
    if (content.includes('\0')) continue;
    out.push({ path: entry.path, content, functions: [] });
  }
  return out;
}

export async function runAudit(options = {}) {
  const repoRoot = resolve(options.repoRoot || process.cwd());
  const outDir = resolve(options.outDir || join(repoRoot, '.kaira-audit'));
  const profile = options.profile || 'fast';
  const toolVersion = options.toolVersion || '0.1.0';
  const skipSet = new Set((options.skipAdapters || []).map((s) => s.toLowerCase()));

  // Load baseline & waivers first (fails closed with exitCode 2 on corrupt/missing explicit files)
  const baseline = await loadBaseline(repoRoot, {
    baselinePath: options.baselinePath,
    noBaseline: options.noBaseline,
  });
  const waivers = await loadWaivers(repoRoot, {
    waiversPath: options.waiversPath,
  });

  const rawRuns = [];
  let graph = { files: [], connections: [], cycles: [], stats: { files: 0 } };
  let blastByFile = {};

  // 1. Built-in graph-ast adapter
  if (!skipSet.has('graph-ast')) {
    const graphRes = await graphAstAdapter.run({
      repoRoot,
      excludePatterns: options.excludePatterns,
      archetypes: options.archetypes,
    });
    graph = graphRes.graph;
    blastByFile = graphRes.analysis.blastByFile || {};
    rawRuns.push({
      adapterId: 'graph-ast',
      toolName: 'kaira-audit/graph-ast',
      executionSuccessful: true,
      notifications: graphRes.notifications || [],
      findings: graphRes.findings || [],
    });
  }

  // 2. Built-in working-tree secret detector
  if (!skipSet.has('secrets')) {
    const secretFiles = readWorkingTreeFilesForSecrets(repoRoot, options.excludePatterns);
    const secretFindings = scanWorkingTreeSecrets(secretFiles);
    rawRuns.push({
      adapterId: 'secrets',
      toolName: 'kaira-audit/secrets',
      executionSuccessful: true,
      notifications: [],
      findings: secretFindings,
    });
  }

  // 3. Built-in floor-guard adapter
  if (!skipSet.has('floor-guard')) {
    const fgRes = await floorGuardAdapter.run({
      repoRoot,
      baseRef: options.baseRef,
    });
    rawRuns.push({
      adapterId: 'floor-guard',
      toolName: 'kaira-audit/floor-guard',
      executionSuccessful: true,
      notifications: fgRes.notifications || [],
      findings: fgRes.findings || [],
    });
  }

  // Mandatory central redaction -> fingerprinting -> scoring -> baseline & waivers
  const allFindings = [];
  const processedRuns = rawRuns.map((run) => {
    const redacted = (run.findings || []).map((f) => redactFinding({ ...f, adapterId: run.adapterId }));
    const fingerprinted = assignFingerprints(redacted);
    const scored = fingerprinted.map((f) => ({
      ...f,
      scoring: scoreFinding(f, blastByFile, {}),
    }));
    const { findings: ratcheted, expiredWaivers } = applyBaselineAndWaivers(scored, {
      baseline,
      waivers,
      todayUtc: options.todayUtc,
    });
    for (const item of ratcheted) {
      allFindings.push({ ...item, _expiredWaivers: expiredWaivers });
    }
    return {
      ...run,
      findings: ratcheted,
      expiredWaivers,
    };
  });

  const allExpiredWaivers = processedRuns.flatMap((r) => r.expiredWaivers || []);
  const sarifLog = buildSarifLog({ runs: processedRuns, toolVersion });

  const bundle = await writeAuditBundle(outDir, {
    sarifLog,
    graph,
    manifestMeta: {
      toolVersion,
      repo: basename(repoRoot),
      profile,
      baselineRef: baseline ? baseline.path : null,
    },
  });

  const policy = evaluatePolicy(allFindings, {
    failOn: options.failOn || 'error',
    expiredWaivers: allExpiredWaivers,
  });

  let baselineUpdated = false;
  if (options.updateBaseline) {
    const baselineTarget = options.baselinePath
      ? resolve(repoRoot, options.baselinePath)
      : join(repoRoot, DEFAULT_BASELINE_FILE);
    const nextDoc = buildBaselineDocument(allFindings);
    await writeBaselineFile(baselineTarget, nextDoc);
    baselineUpdated = true;
  }

  let finalExitCode = policy.exitCode;
  if (options.updateBaseline) {
    // Updating baseline succeeds (0) unless unwaived live in_head secrets or expired waivers remain (1)
    finalExitCode =
      policy.unwaivedInHeadSecrets.length > 0 || policy.expiredWaivers.length > 0 ? 1 : 0;
  }

  return {
    exitCode: finalExitCode,
    bundle,
    sarifLog,
    manifest: bundle.manifest,
    policy,
    baselineUpdated,
  };
}
