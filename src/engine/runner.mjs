import { execFile } from 'node:child_process';
import fs from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { assertNoSymlinkEscape } from './fs/atomic.mjs';
import { resolveDefaultLlmCacheDir } from './llm-cache.mjs';
import {
  HARDENED_GIT_ENV,
  HARDENED_GIT_PREFIX,
  buildScrubbedEnv,
  runHardenedGit,
  spawnHardenedGit,
  spawnStreamingCommand,
} from './process-utils.mjs';

export {
  HARDENED_GIT_ENV,
  HARDENED_GIT_PREFIX,
  buildScrubbedEnv,
  spawnHardenedGit,
  spawnStreamingCommand,
};
import { agentSurfaceAdapter } from './adapters/agent-surface.mjs';
import { astGrepAdapter } from './adapters/ast-grep.mjs';
import { banditAdapter } from './adapters/bandit.mjs';
import { clippyAdapter } from './adapters/clippy.mjs';
import { floorGuardAdapter } from './adapters/floor-guard.mjs';
import { gitForensicsAdapter, readHeadTree } from './adapters/git-forensics.mjs';
import { deduplicateGitleaksFindings, gitleaksAdapter } from './adapters/gitleaks.mjs';
import { graphAstAdapter } from './adapters/graph-ast.mjs';
import { hygieneComplianceAdapter } from './adapters/hygiene-compliance.mjs';
import { mypyAdapter } from './adapters/mypy.mjs';
import { osvScannerAdapter } from './adapters/osv-scanner.mjs';
import { ruffAdapter } from './adapters/ruff.mjs';
import { runSecondOpinionAdapter } from './adapters/second-opinion.mjs';
import { semgrepAdapter } from './adapters/semgrep.mjs';
import { unicodeSmuggleAdapter } from './adapters/unicode-smuggle.mjs';
import { writeAuditBundle } from './bundle.mjs';
import { ConfigValidationError, loadKairaIgnorePatterns, loadRepoConfig } from './config.mjs';
import { buildCoverageLedger } from './coverage-ledger.mjs';
import { findBinaryOnPath } from './doctor.mjs';
import { assignFingerprints } from './fingerprints.mjs';
import { collectRepoFiles } from './fs/collect.mjs';
import { isOversized } from './graph/parsers.mjs';
import { CONFIG_JSON_LIMITS, readJsonFileSafeSync } from './json-safety.mjs';
import { readCoverageLedgerFile } from './ledger-validator.mjs';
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
import { writeJunitReport } from './reporters/junit.mjs';
import { writeMarkdownReport } from './reporters/markdown.mjs';
import { buildSarifLog } from './sarif.mjs';
import { scoreFinding } from './scoring.mjs';

const VALID_SCAN_FORMATS = new Set(['sarif', 'json', 'markdown', 'junit']);

function normalizeScanFormats(formats) {
  if (!formats) return ['sarif'];
  const list = Array.isArray(formats) ? formats : String(formats).split(',');
  const out = [];
  for (const raw of list) {
    const fmt = String(raw || '').trim().toLowerCase();
    if (!fmt) continue;
    if (!VALID_SCAN_FORMATS.has(fmt)) {
      throw new ConfigValidationError(`Invalid --format "${fmt}": expected sarif, json, markdown, or junit`);
    }
    if (!out.includes(fmt)) out.push(fmt);
  }
  return out.length > 0 ? out : ['sarif'];
}

function resolveReportTargetPath(format, outDir, reportOut, hasBothMarkdownAndJunit) {
  const defaultName = format === 'markdown' ? 'report.md' : 'junit.xml';
  if (!reportOut) return join(outDir, defaultName);
  const resolved = resolve(reportOut);
  if (!hasBothMarkdownAndJunit && (resolved.endsWith('.md') || resolved.endsWith('.xml'))) {
    return resolved;
  }
  if (format === 'markdown' && resolved.endsWith('.md')) return resolved;
  if (format === 'junit' && resolved.endsWith('.xml')) return resolved;
  return resolved.endsWith('.md') || resolved.endsWith('.xml')
    ? join(outDir, defaultName)
    : join(resolved, defaultName);
}

const execFileAsync = promisify(execFile);

export const EXTERNAL_ADAPTERS = [
  astGrepAdapter,
  ruffAdapter,
  banditAdapter,
  mypyAdapter,
  clippyAdapter,
  osvScannerAdapter,
  semgrepAdapter,
  gitleaksAdapter,
];

const EXTERNAL_BY_ID = new Map(EXTERNAL_ADAPTERS.map((a) => [a.id, a]));
const ALL_KNOWN_ADAPTER_IDS = new Set([
  'graph-ast',
  'secrets',
  'unicode-smuggle',
  'agent-surface',
  'hygiene-compliance',
  'floor-guard',
  'git-forensics',
  'second-opinion',
  ...EXTERNAL_BY_ID.keys(),
]);

const PROFILE_DEFAULTS = {
  fast: ['graph-ast', 'secrets', 'unicode-smuggle', 'agent-surface', 'floor-guard', 'ast-grep', 'ruff'],
  deep: ['graph-ast', 'secrets', 'unicode-smuggle', 'agent-surface', 'hygiene-compliance', 'floor-guard', 'ast-grep', 'ruff', 'bandit', 'mypy', 'clippy', 'osv-scanner', 'semgrep', 'gitleaks'],
  forensics: ['graph-ast', 'secrets', 'unicode-smuggle', 'agent-surface', 'floor-guard', 'ast-grep', 'ruff', 'git-forensics', 'gitleaks'],
  llm: ['graph-ast', 'secrets', 'unicode-smuggle', 'agent-surface', 'floor-guard', 'ast-grep', 'ruff', 'second-opinion'],
};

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
  const cliWith = withAdapters || [];
  const cliSkip = skipAdapters || [];
  const cliRequire = requireAdapters || [];

  const allWith = [...cfgWith, ...cliWith];
  const allRequire = [...cfgRequire, ...cliRequire];
  const requiredSet = new Set(allRequire);
  const cliRequireSet = new Set(cliRequire);

  for (const id of [...allWith, ...allRequire]) {
    if (!ALL_KNOWN_ADAPTER_IDS.has(id)) {
      throw new ConfigValidationError(`Unknown adapter "${id}"`);
    }
    selected.add(id);
  }
  for (const id of cfgSkip) {
    if (!requiredSet.has(id)) {
      selected.delete(id);
    }
  }
  for (const id of cliSkip) {
    if (cliRequireSet.has(id)) {
      throw new ConfigValidationError(`Conflicting CLI flags: --skip ${id} cannot be combined with --require ${id}`);
    }
    selected.delete(id);
    requiredSet.delete(id);
  }

  return {
    selected: Array.from(selected),
    required: requiredSet,
  };
}

function readFilePrefix(filePath, maxBytes = 512) {
  let fd;
  try {
    fd = fs.openSync(filePath, 'r');
    const buf = Buffer.alloc(maxBytes);
    const bytesRead = fs.readSync(fd, buf, 0, maxBytes, 0);
    return buf.subarray(0, bytesRead).toString('utf8');
  } catch (err) {
    void err;
    return '';
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch (closeErr) {
        void closeErr;
      }
    }
  }
}

function collectEntrypoints(repoRoot, graphFiles) {
  const entrypoints = new Set();
  const pkgPath = join(repoRoot, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = readJsonFileSafeSync(pkgPath, { ...CONFIG_JSON_LIMITS, label: 'package.json' });
      const addPath = (p) => {
        if (typeof p === 'string' && p.trim()) {
          entrypoints.add(p.trim().replace(/^\.\//, '').replace(/\\/g, '/'));
        }
      };
      addPath(pkg.main);
      if (typeof pkg.bin === 'string') addPath(pkg.bin);
      else if (pkg.bin && typeof pkg.bin === 'object') {
        for (const v of Object.values(pkg.bin)) addPath(v);
      }
      if (typeof pkg.exports === 'string') addPath(pkg.exports);
      else if (pkg.exports && typeof pkg.exports === 'object') {
        for (const v of Object.values(pkg.exports)) {
          if (typeof v === 'string') addPath(v);
          else if (v && typeof v === 'object') {
            addPath(v.import || v.default || v.require);
          }
        }
      }
    } catch (err) {
      void err;
    }
  }
  for (const f of graphFiles || []) {
    if (!f || !f.path) continue;
    const norm = f.path.replace(/\\/g, '/');
    if (norm.endsWith('.py') || norm.startsWith('bin/') || norm.startsWith('cli/')) {
      const head = readFilePrefix(join(repoRoot, norm), 512);
      if (head.startsWith('#!') || /@(?:app|router)\.(?:get|post|put|delete|patch|route)\b/.test(head)) {
        entrypoints.add(norm);
      }
    }
  }
  return entrypoints;
}

function readWorkingTreeFilesForSecrets(repoRoot, excludePatterns, functionsByPath = null) {
  const entries = collectRepoFiles(repoRoot, {
    excludePatterns: excludePatterns || [],
  });
  const out = [];
  for (const entry of entries) {
    if (isOversized(entry.size)) continue;
    let buf;
    try {
      buf = fs.readFileSync(entry.fullPath);
    } catch (err) {
      void err;
      continue;
    }
    if (buf.includes(0)) continue;
    const content = buf.toString('utf8');
    const functions = functionsByPath && functionsByPath.get(entry.path) ? functionsByPath.get(entry.path) : [];
    out.push({ path: entry.path, content, functions });
  }
  return out;
}

export async function runAudit(options = {}) {
  const repoRoot = resolve(options.repoRoot || process.cwd());
  const outDir = resolve(options.outDir || join(repoRoot, '.kaira-audit'));
  if (!options.outDir) {
    await assertNoSymlinkEscape(repoRoot, outDir);
  }
  const toolVersion = options.toolVersion || '1.1.0';
  const formats = normalizeScanFormats(options.formats);

  const repoConfig = await loadRepoConfig(repoRoot, { configPath: options.configPath });
  const profile = options.profile || repoConfig.profile || 'fast';
  const kairaIgnore = loadKairaIgnorePatterns(repoRoot);
  const excludePatterns = [...kairaIgnore, ...(repoConfig.exclude || []), ...(options.excludePatterns || [])];
  const excludeRules = Array.isArray(options.excludeRules)
    ? options.excludeRules.map((r) => String(r || '').trim()).filter(Boolean)
    : [];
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

  const priorLedger = options.priorLedgerPath
    ? await readCoverageLedgerFile(resolve(repoRoot, options.priorLedgerPath), {
        label: 'prior coverage-ledger.json',
      })
    : null;

  const rawRuns = [];
  let graph = { files: [], connections: [], cycles: [], stats: { files: 0 } };
  let blastByFile = {};
  let functionsByPath = new Map();
  let executionError = false;
  let partialHistory = false;
  const surfaceCuesSet = new Set();
  let agentSurfaceFiles = [];

  if (selectedSet.has('graph-ast')) {
    const graphRes = await graphAstAdapter.run({
      repoRoot,
      excludePatterns,
      archetypes,
    });
    graph = graphRes.graph;
    blastByFile = graphRes.analysis.blastByFile || {};
    functionsByPath = graphRes.analysis.functionsByPath || new Map();
    rawRuns.push({
      adapterId: 'graph-ast',
      toolName: 'kaira-audit/graph-ast',
      executionSuccessful: true,
      notifications: graphRes.notifications || [],
      findings: graphRes.findings || [],
    });
  }

  if (selectedSet.has('secrets')) {
    const secretFiles = readWorkingTreeFilesForSecrets(repoRoot, excludePatterns, functionsByPath);
    const secretFindings = scanWorkingTreeSecrets(secretFiles);
    rawRuns.push({
      adapterId: 'secrets',
      toolName: 'kaira-audit/secrets',
      executionSuccessful: true,
      notifications: [],
      findings: secretFindings,
    });
  }

  if (selectedSet.has('unicode-smuggle')) {
    const uniRes = await unicodeSmuggleAdapter.run({
      repoRoot,
      excludePatterns,
    });
    rawRuns.push({
      adapterId: 'unicode-smuggle',
      toolName: 'kaira-audit/unicode-smuggle',
      executionSuccessful: true,
      notifications: uniRes.notifications || [],
      findings: uniRes.findings || [],
    });
  }

  if (selectedSet.has('agent-surface')) {
    const agentRes = await agentSurfaceAdapter.run({
      repoRoot,
      excludePatterns,
    });
    for (const cue of agentRes.surfaceCues || []) {
      surfaceCuesSet.add(cue);
    }
    agentSurfaceFiles = agentRes.discoveredFiles || [];
    rawRuns.push({
      adapterId: 'agent-surface',
      toolName: 'kaira-audit/agent-surface',
      executionSuccessful: true,
      notifications: agentRes.notifications || [],
      findings: agentRes.findings || [],
    });
  }

  if (selectedSet.has('hygiene-compliance')) {
    const hcRes = await hygieneComplianceAdapter.run({
      repoRoot,
      excludePatterns,
    });
    rawRuns.push({
      adapterId: 'hygiene-compliance',
      toolName: 'kaira-audit/hygiene-compliance',
      executionSuccessful: true,
      notifications: hcRes.notifications || [],
      findings: hcRes.findings || [],
    });
  }

  let floorGuardFallback = false;
  if (selectedSet.has('floor-guard')) {
    const fgRes = await floorGuardAdapter.run({
      repoRoot,
      baseRef: options.baseRef,
      floorGuardBin: options.floorGuardBin,
      forceFallback: options.forceFloorGuardFallback,
    });
    if (fgRes.delegated === false) floorGuardFallback = true;
    const fgRequiredFail = Boolean(fgRes.failed && required.has('floor-guard'));
    if (fgRequiredFail) executionError = true;
    rawRuns.push({
      adapterId: 'floor-guard',
      toolName: 'kaira-audit/floor-guard',
      executionSuccessful: !fgRes.failed,
      skipped: Boolean(fgRes.skipped || (fgRes.failed && !fgRequiredFail)),
      notifications: fgRes.notifications || [],
      findings: fgRes.findings || [],
    });
  }

  let headBlobOids = null;
  let headCommitSha = null;
  let headFilePaths = null;
  if (selectedSet.has('git-forensics')) {
    const gfAdapterCfg = (repoConfig.adapters && repoConfig.adapters['git-forensics']) || {};
    const forensicsOpts = {
      ...(gfAdapterCfg.timeoutMs ? { softTimeoutMs: gfAdapterCfg.timeoutMs } : {}),
      ...(repoConfig.forensics || {}),
    };
    const gfRes = await gitForensicsAdapter.run({
      repoRoot,
      workingTreeSecretsActive: selectedSet.has('secrets'),
      forensics: forensicsOpts,
      maxCommits: options.maxCommits,
      allRefs: options.allRefs,
    });
    headBlobOids = gfRes.headBlobOids || null;
    headFilePaths = gfRes.headFilePaths || null;
    if (gfRes.partialHistory) partialHistory = true;
    const gfRequiredFail = Boolean((gfRes.skippedNonGit || gfRes.failed) && required.has('git-forensics'));
    if (gfRequiredFail) executionError = true;
    rawRuns.push({
      adapterId: 'git-forensics',
      toolName: 'kaira-audit/git-forensics',
      executionSuccessful: !gfRes.failed && !gfRequiredFail,
      skipped: Boolean(gfRes.skippedNonGit || (gfRes.failed && !gfRequiredFail)),
      notifications: gfRes.notifications || [],
      findings: gfRes.findings || [],
    });
  }

  if (profile === 'forensics' && selectedSet.has('gitleaks')) {
    const headRevRes = await runHardenedGit(['rev-parse', '--verify', 'HEAD'], repoRoot, 5000);
    if (headRevRes && headRevRes.exitCode === 0) {
      const rev = (headRevRes.stdout || '').trim();
      if (rev) headCommitSha = rev;
    }
    if (!(headBlobOids instanceof Set) || !(headFilePaths instanceof Set)) {
      const headTree = await readHeadTree(repoRoot);
      headBlobOids = new Set(headTree.headBlobs.keys());
      headFilePaths = headTree.headFilePaths;
    }
  }

  const repoFilePaths = collectRepoFiles(repoRoot, { excludePatterns }).map((f) => f.path);
  const findBin = options.binaryFinder || ((bin) => findBinaryOnPath(bin, { pathEnv: options.pathEnv, excludeDir: repoRoot }));
  const execCmd = options.commandRunner || runExternalCommand;
  const externalContext = {
    repoRoot,
    profile,
    maxCommits: options.maxCommits ?? repoConfig.forensics?.maxCommits,
    headBlobOids,
    headCommitSha,
    headFilePaths,
  };

  for (const adapter of EXTERNAL_ADAPTERS) {
    if (!selectedSet.has(adapter.id)) continue;
    const isRequired = required.has(adapter.id);
    const adapterCfg = repoConfig.adapters[adapter.id] || {};
    const eligibility = adapter.detectEligibility(repoRoot, repoFilePaths, adapterCfg, externalContext);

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
          skipped: true,
          notifications: [{ level: 'note', message: `${adapter.id} binary not found on PATH (optional); skipped` }],
          findings: [],
        });
      }
      continue;
    }

    const cmd = adapter.buildCommand(repoRoot, eligibility, externalContext);
    const timeoutMs = adapterCfg.timeoutMs || adapter.defaultTimeoutMs || 30000;
    const res = await execCmd(binaryPath, cmd.args, {
      cwd: repoRoot,
      env: cmd.env,
      timeoutMs,
    });

    const okCodes = cmd.okExitCodes || [0, 1];
    const emptyErrorExit =
      res.exitCode !== 0 &&
      !(res.stdout && res.stdout.trim()) &&
      Boolean(res.stderr && res.stderr.trim());
    if (res.timedOut || !okCodes.includes(res.exitCode) || emptyErrorExit) {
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

    let normalized;
    try {
      normalized = adapter.normalize(res.stdout, res.stderr, externalContext);
      if (adapter.id === 'gitleaks') {
        const secretFindings = rawRuns.find((r) => r.adapterId === 'secrets')?.findings || [];
        const gitForensicsFindings = rawRuns.find((r) => r.adapterId === 'git-forensics')?.findings || [];
        normalized = deduplicateGitleaksFindings(normalized, {
          secretFindings,
          gitForensicsFindings,
          profile,
        });
      }
    } catch (parseErr) {
      const msg = `Adapter ${adapter.id} output parse error: ${parseErr.message}`;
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
    rawRuns.push({
      adapterId: adapter.id,
      toolName: `kaira-audit/${adapter.id}`,
      executionSuccessful: true,
      notifications: [],
      findings: normalized,
    });
  }

  const entrypoints = collectEntrypoints(repoRoot, graph?.files || []);
  const resolvedArchetypes = Array.isArray(graph?.archetypes?.archetypes)
    ? graph.archetypes.archetypes
    : Array.isArray(archetypes)
      ? archetypes
      : [];
  const resolvedSurfaceCues = Array.from(surfaceCuesSet);
  let llmMetaResult = null;
  let llmRunResult = null;

  if (selectedSet.has('second-opinion')) {
    const llmCfg = repoConfig.llm || {};
    const llmAdapterCfg = (repoConfig.adapters && repoConfig.adapters['second-opinion']) || {};
    const graphFiles = (graph?.files || []).map((f) => ({
      path: f.path,
      lines: f.lines || 0,
      blastScore: (blastByFile && blastByFile[f.path]?.score) || 0,
    }));
    const topHubs = [...graphFiles]
      .sort((a, b) => b.blastScore - a.blastScore || a.path.localeCompare(b.path))
      .slice(0, 10)
      .map((h) => ({ path: h.path, blastScore: h.blastScore }));
    const existingFindings = rawRuns
      .flatMap((r) => r.findings || [])
      .slice(0, 50)
      .map((f) => ({ ruleId: f.ruleId, file: f.path, line: f.line || 1 }));

    const llmRes = await runSecondOpinionAdapter({
      repoRoot,
      files: graphFiles,
      excludePatterns,
      baseRef: options.baseRef || null,
      graphSummary: {
        totalFiles: graph?.files?.length || 0,
        totalEdges: graph?.connections?.length || 0,
        archetypes: resolvedArchetypes,
        surfaceCues: resolvedSurfaceCues,
        entrypoints: Array.from(entrypoints).slice(0, 20),
        topHubs,
        existingFindings,
      },
      archetypes: resolvedArchetypes,
      surfaceCues: resolvedSurfaceCues,
      agentSurfaceFiles,
      preset: options.llmPreset || llmCfg.preset || 'diff',
      verifierPreset: options.llmVerifierPreset || llmCfg.verifierPreset || null,
      maxCalls: options.llmMaxCalls !== undefined ? options.llmMaxCalls : llmCfg.maxCalls,
      verifierBatchSize: options.llmVerifierBatchSize,
      minConfidence: options.llmMinConfidence || llmCfg.minConfidence || 'medium',
      topK: options.llmTopK || llmCfg.topK || 8,
      cacheDir: options.llmCacheDir || resolveDefaultLlmCacheDir(repoRoot),
      cacheTtlDays: llmCfg.cacheTtlDays,
      noCache: Boolean(options.noCache),
      dryRun: Boolean(options.llmDryRun),
      llmBin: options.llmBin || null,
      ...(llmAdapterCfg.timeoutMs ? { timeoutMs: llmAdapterCfg.timeoutMs } : {}),
      ...(options.llmCommandRunner ? { commandRunner: options.llmCommandRunner } : {}),
    });
    llmRunResult = llmRes;
    llmMetaResult = llmRes.llmMeta || null;
    const llmRequiredFail = Boolean(required.has('second-opinion') && llmRes.status !== 'ok');
    if (llmRequiredFail) executionError = true;
    const llmNotifs = (llmRes.warnings || []).map((w) => ({
      level: llmRequiredFail ? 'error' : llmRes.status === 'skipped' ? 'note' : 'warning',
      message: w,
    }));
    if (llmRes.dryRun && llmMetaResult) {
      llmNotifs.push({
        level: 'note',
        message: `second-opinion dry-run: scope=${llmMetaResult.scopeMode}, bytes=${llmMetaResult.packetBytes}, files=${llmMetaResult.sentFileCount}, cache=${llmMetaResult.cacheHit ? 'hit' : 'miss'}`,
      });
    }
    rawRuns.push({
      adapterId: 'second-opinion',
      toolName: 'kaira-audit/second-opinion',
      executionSuccessful: !llmRequiredFail && llmRes.status !== 'error',
      skipped: llmRes.status === 'skipped' || Boolean(llmRes.dryRun),
      notifications: llmNotifs,
      findings: (llmRes.findings || []).map((f) => ({
        ...f,
        path: f.file || f.path || '',
        adapterId: 'second-opinion',
        advisory: true,
      })),
    });
  }

  for (const pat of excludeRules) {
    if (pat === '*') {
      throw new ConfigValidationError('Invalid --exclude-rules "*": bare wildcard is not allowed; specify a rule ID or non-empty prefix*.');
    }
  }
  const matchesExcludedRule = (ruleId) => {
    for (const pat of excludeRules) {
      if (pat === ruleId) return true;
      if (pat.endsWith('*') && pat.length > 1 && String(ruleId || '').startsWith(pat.slice(0, -1))) return true;
    }
    return false;
  };

  const allFindings = [];
  const processedRuns = rawRuns.map((run) => {
    const filteredRaw =
      excludeRules.length > 0
        ? (run.findings || []).filter((f) => !matchesExcludedRule(f.ruleId))
        : run.findings || [];
    const redacted = filteredRaw.map((f) => redactFinding({ ...f, adapterId: run.adapterId }));
    const fingerprinted = assignFingerprints(redacted);
    const scored = fingerprinted.map((f) => ({
      ...f,
      scoring: scoreFinding(f, blastByFile, { entrypoints }),
    }));
    const { findings: ratcheted, expiredWaivers } = applyBaselineAndWaivers(scored, {
      baseline,
      waivers,
      todayUtc: options.todayUtc,
    });
    for (const item of ratcheted) {
      allFindings.push(item);
    }
    return {
      ...run,
      findings: ratcheted,
      expiredWaivers,
    };
  });

  const allExpiredWaivers = processedRuns.flatMap((r) => r.expiredWaivers || []);
  const sarifLog = buildSarifLog({ runs: processedRuns, toolVersion });

  const executedAdapters = [];
  const failedAdapters = [];
  for (const run of processedRuns) {
    if (run.executionSuccessful === false) failedAdapters.push(run.adapterId);
    else if (!run.skipped) executedAdapters.push(run.adapterId);
  }

  const coverageLedger = await buildCoverageLedger({
    repoRoot,
    profile,
    graph,
    entrypoints,
    agentSurfaceFiles,
    repoFilePaths,
    archetypes: resolvedArchetypes,
    surfaceCues: resolvedSurfaceCues,
    findings: allFindings,
    executedAdapters,
    failedAdapters,
    floorGuardFallback,
    priorLedger,
    llmResult: llmRunResult,
  });

  const bundle = await writeAuditBundle(outDir, {
    sarifLog,
    graph,
    coverageLedger,
    manifestMeta: {
      toolVersion,
      repo: basename(repoRoot),
      profile,
      baselineRef: baseline ? baseline.path : null,
      partialHistory,
    },
  });

  const failOnConfirmedLlm = Boolean(options.failOnConfirmedLlm || repoConfig.llm?.failOnConfirmed);
  const policy = evaluatePolicy(allFindings, {
    failOn,
    failOnConfirmedLlm,
    expiredWaivers: allExpiredWaivers,
  });

  const reports = {};
  const wantMarkdown = formats.includes('markdown');
  const wantJunit = formats.includes('junit');
  const bothReports = wantMarkdown && wantJunit;
  if (wantMarkdown) {
    const mdTarget = resolveReportTargetPath('markdown', outDir, options.reportOut, bothReports);
    await writeMarkdownReport(mdTarget, {
      sarifLog,
      manifest: bundle.manifest,
      coverageLedger,
    });
    reports.markdown = mdTarget;
  }
  if (wantJunit) {
    const junitTarget = resolveReportTargetPath('junit', outDir, options.reportOut, bothReports);
    await writeJunitReport(junitTarget, {
      sarifLog,
      manifest: bundle.manifest,
      policy: { failOn, failOnConfirmedLlm, expiredWaivers: policy.expiredWaivers },
    });
    reports.junit = junitTarget;
  }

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
    coverageLedger,
    manifest: bundle.manifest,
    policy,
    baselineUpdated,
    formats,
    reports,
    surfaceCues: Array.from(surfaceCuesSet),
    ...(llmMetaResult ? { llmMeta: llmMetaResult, llmDryRun: Boolean(options.llmDryRun) } : {}),
  };
}
