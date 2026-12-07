import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { astGrepAdapter } from './adapters/ast-grep.mjs';
import { clippyAdapter } from './adapters/clippy.mjs';
import { floorGuardAdapter } from './adapters/floor-guard.mjs';
import { gitForensicsAdapter } from './adapters/git-forensics.mjs';
import { graphAstAdapter } from './adapters/graph-ast.mjs';
import { mypyAdapter } from './adapters/mypy.mjs';
import { osvScannerAdapter } from './adapters/osv-scanner.mjs';
import { ruffAdapter } from './adapters/ruff.mjs';
import { runSecondOpinionAdapter } from './adapters/second-opinion.mjs';
import { semgrepAdapter } from './adapters/semgrep.mjs';
import { writeAuditBundle } from './bundle.mjs';
import { ConfigValidationError, loadRepoConfig } from './config.mjs';
import { findBinaryOnPath } from './doctor.mjs';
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

export const EXTERNAL_ADAPTERS = [
  astGrepAdapter,
  ruffAdapter,
  mypyAdapter,
  clippyAdapter,
  osvScannerAdapter,
  semgrepAdapter,
];

const EXTERNAL_BY_ID = new Map(EXTERNAL_ADAPTERS.map((a) => [a.id, a]));
const ALL_KNOWN_ADAPTER_IDS = new Set([
  'graph-ast',
  'secrets',
  'floor-guard',
  'git-forensics',
  'second-opinion',
  ...EXTERNAL_BY_ID.keys(),
]);

const PROFILE_DEFAULTS = {
  fast: ['graph-ast', 'secrets', 'floor-guard', 'ast-grep', 'ruff'],
  deep: ['graph-ast', 'secrets', 'floor-guard', 'ast-grep', 'ruff', 'mypy', 'clippy', 'osv-scanner', 'semgrep'],
  forensics: ['graph-ast', 'secrets', 'floor-guard', 'ast-grep', 'ruff', 'git-forensics'],
  llm: ['graph-ast', 'secrets', 'floor-guard', 'ast-grep', 'ruff', 'second-opinion'],
};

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

export const HARDENED_GIT_PREFIX = [
  '-c', 'core.fsmonitor=false',
  '-c', 'core.pager=cat',
  '-c', 'core.quotePath=false',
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
      resolveExit({ exitCode: typeof code === 'number' ? code : 1, timedOut, error: null });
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

export function spawnHardenedGit(gitArgs, options = {}) {
  return spawnStreamingCommand(options.gitBin || 'git', [...HARDENED_GIT_PREFIX, ...gitArgs], {
    ...options,
    env: { ...HARDENED_GIT_ENV, ...(options.env || {}) },
  });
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

export function selectAdapters({
  profile = 'fast',
  withAdapters = [],
  skipAdapters = [],
  requireAdapters = [],
  config = null,
} = {}) {
  const baseList = PROFILE_DEFAULTS[profile];
  if (!baseList) {
    throw new ConfigValidationError(`Unknown profile "${profile}"`);
  }

  const selected = new Set(baseList);
  const cfg = config || {};

  if (cfg.adapters) {
    for (const [id, entry] of Object.entries(cfg.adapters)) {
      if (!ALL_KNOWN_ADAPTER_IDS.has(id)) {
        throw new ConfigValidationError(`Unknown adapter "${id}" in .kaira-audit.json`);
      }
      if (entry.enabled === true) selected.add(id);
      if (entry.enabled === false) selected.delete(id);
    }
  }

  const { with: cfgWith = [], skip: cfgSkip = [], require: cfgRequire = [] } = cfg;
  const allWith = [...cfgWith, ...(withAdapters || [])];
  const allSkip = [...cfgSkip, ...(skipAdapters || [])];
  const allRequire = [...cfgRequire, ...(requireAdapters || [])];

  for (const id of [...allWith, ...allRequire]) {
    if (!ALL_KNOWN_ADAPTER_IDS.has(id)) {
      throw new ConfigValidationError(`Unknown adapter "${id}"`);
    }
    selected.add(id);
  }
  for (const id of allSkip) {
    selected.delete(id);
  }

  return {
    selected: Array.from(selected),
    required: new Set(allRequire),
  };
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
  const toolVersion = options.toolVersion || '0.1.0';

  const repoConfig = await loadRepoConfig(repoRoot, { configPath: options.configPath });
  const profile = options.profile || repoConfig.profile || 'fast';
  const excludePatterns = [...(repoConfig.exclude || []), ...(options.excludePatterns || [])];
  const archetypes = options.archetypes || repoConfig.archetypes;
  const failOn = options.failOn || repoConfig.failOn || 'error';

  const { selected, required } = selectAdapters({
    profile,
    withAdapters: options.withAdapters,
    skipAdapters: options.skipAdapters,
    requireAdapters: options.requireAdapters,
    config: repoConfig,
  });
  const selectedSet = new Set(selected);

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
  let executionError = false;
  let partialHistory = false;

  // 1. Built-in graph-ast adapter
  if (selectedSet.has('graph-ast')) {
    const graphRes = await graphAstAdapter.run({
      repoRoot,
      excludePatterns,
      archetypes,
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
  if (selectedSet.has('secrets')) {
    const secretFiles = readWorkingTreeFilesForSecrets(repoRoot, excludePatterns);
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
  if (selectedSet.has('floor-guard')) {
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

  // 3b. Built-in git-forensics adapter
  if (selectedSet.has('git-forensics')) {
    const gfRes = await gitForensicsAdapter.run({
      repoRoot,
      workingTreeSecretsActive: selectedSet.has('secrets'),
      forensics: repoConfig.forensics,
      maxCommits: options.maxCommits,
      allRefs: options.allRefs,
    });
    if (gfRes.partialHistory) partialHistory = true;
    rawRuns.push({
      adapterId: 'git-forensics',
      toolName: 'kaira-audit/git-forensics',
      executionSuccessful: true,
      notifications: gfRes.notifications || [],
      findings: gfRes.findings || [],
    });
  }

  // 4. External static/SAST/dependency adapters
  const repoFilePaths = collectRepoFiles(repoRoot, { excludePatterns }).map((f) => f.path);
  const findBin = options.binaryFinder || ((bin) => findBinaryOnPath(bin, { pathEnv: options.pathEnv }));
  const execCmd = options.commandRunner || runExternalCommand;

  for (const adapter of EXTERNAL_ADAPTERS) {
    if (!selectedSet.has(adapter.id)) continue;
    const isRequired = required.has(adapter.id);
    const adapterCfg = repoConfig.adapters[adapter.id] || {};
    const eligibility = adapter.detectEligibility(repoRoot, repoFilePaths, adapterCfg);

    if (!eligibility.eligible) {
      if (isRequired) {
        executionError = true;
        rawRuns.push({
          adapterId: adapter.id,
          toolName: `kaira-audit/${adapter.id}`,
          executionSuccessful: false,
          notifications: [{ level: 'error', message: `Required adapter ${adapter.id} is not eligible: ${eligibility.reason}` }],
          findings: [],
        });
      }
      continue;
    }

    let binaryPath = null;
    for (const bin of adapter.binaries) {
      binaryPath = findBin(bin);
      if (binaryPath) break;
    }

    if (!binaryPath) {
      if (isRequired) {
        executionError = true;
        rawRuns.push({
          adapterId: adapter.id,
          toolName: `kaira-audit/${adapter.id}`,
          executionSuccessful: false,
          notifications: [{ level: 'error', message: `Required adapter ${adapter.id} binary not found on PATH` }],
          findings: [],
        });
      } else {
        rawRuns.push({
          adapterId: adapter.id,
          toolName: `kaira-audit/${adapter.id}`,
          executionSuccessful: true,
          notifications: [{ level: 'note', message: `${adapter.id} binary not found on PATH (optional); skipped` }],
          findings: [],
        });
      }
      continue;
    }

    const cmd = adapter.buildCommand(repoRoot, eligibility);
    const timeoutMs = adapterCfg.timeoutMs || adapter.defaultTimeoutMs || 30000;
    const res = await execCmd(binaryPath, cmd.args, {
      cwd: repoRoot,
      env: cmd.env,
      timeoutMs,
    });

    const okCodes = cmd.okExitCodes || [0, 1];
    if (res.timedOut || !okCodes.includes(res.exitCode)) {
      const msg = res.timedOut
        ? `Adapter ${adapter.id} timed out after ${timeoutMs}ms`
        : `Adapter ${adapter.id} failed with exit code ${res.exitCode}`;
      if (isRequired) {
        executionError = true;
        rawRuns.push({
          adapterId: adapter.id,
          toolName: `kaira-audit/${adapter.id}`,
          executionSuccessful: false,
          notifications: [{ level: 'error', message: msg }],
          findings: [],
        });
      } else {
        rawRuns.push({
          adapterId: adapter.id,
          toolName: `kaira-audit/${adapter.id}`,
          executionSuccessful: false,
          notifications: [{ level: 'warning', message: `${msg} (optional); skipped` }],
          findings: [],
        });
      }
      continue;
    }

    const normalized = adapter.normalize(res.stdout, res.stderr, { repoRoot });
    rawRuns.push({
      adapterId: adapter.id,
      toolName: `kaira-audit/${adapter.id}`,
      executionSuccessful: true,
      notifications: [],
      findings: normalized,
    });
  }

  if (selectedSet.has('second-opinion')) {
    const llmCfg = repoConfig.llm || {};
    const graphFiles = (graph?.files || []).map((f) => ({
      path: f.path,
      loc: f.loc || 0,
      riskScore: f.riskScore || (blastByFile && blastByFile[f.path]?.dependentsCount) || 0,
    }));
    const llmRes = await runSecondOpinionAdapter({
      repoRoot,
      files: graphFiles,
      graphSummary: {
        totalFiles: graph?.files?.length || 0,
        totalEdges: graph?.edges?.length || 0,
      },
      preset: options.llmPreset || llmCfg.preset || 'codex',
      minConfidence: options.llmMinConfidence || llmCfg.minConfidence || 'medium',
      topK: options.llmTopK || llmCfg.topK || 10,
      cacheDir: options.llmCacheDir || null,
      cacheTtlDays: llmCfg.cacheTtlDays,
      noCache: Boolean(options.noCache),
      dryRun: Boolean(options.llmDryRun),
      llmBin: options.llmBin || null,
      ...(options.llmCommandRunner ? { commandRunner: options.llmCommandRunner } : {}),
    });
    rawRuns.push({
      adapterId: 'second-opinion',
      toolName: 'kaira-audit/second-opinion',
      executionSuccessful: llmRes.status !== 'error',
      notifications: (llmRes.warnings || []).map((w) => ({ level: 'warning', message: w })),
      findings: (llmRes.findings || []).map((f) => ({
        ...f,
        path: f.file || f.path || '',
        adapterId: 'second-opinion',
        advisory: true,
      })),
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
      partialHistory,
    },
  });

  const policy = evaluatePolicy(allFindings, {
    failOn,
    expiredWaivers: allExpiredWaivers,
  });

  let baselineUpdated = false;
  if (options.updateBaseline && !executionError) {
    const baselineTarget = options.baselinePath
      ? resolve(repoRoot, options.baselinePath)
      : join(repoRoot, DEFAULT_BASELINE_FILE);
    const nextDoc = buildBaselineDocument(allFindings);
    await writeBaselineFile(baselineTarget, nextDoc);
    baselineUpdated = true;
  }

  let finalExitCode = executionError ? 2 : policy.exitCode;
  if (options.updateBaseline && !executionError) {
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
