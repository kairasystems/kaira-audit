#!/usr/bin/env node

import { realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_BASELINE_FILE,
  ENGINE_VERSION,
  PRIORITY_TRANSPARENCY_LABEL,
  buildBaselineDocument,
  getBaselineStatus,
  getCapabilitiesPayload,
  loadBaseline,
  loadExternalSarifReports,
  runAudit,
  runCiInit,
  runDoctor,
  writeBaselineFile,
} from '../src/engine/index.mjs';
import { startViewerServer } from '../src/viewer/server.mjs';

const KNOWN_COMMANDS = new Set(['scan', 'view', 'baseline', 'doctor', 'ci']);
const CLI_VERSION = ENGINE_VERSION;

export function formatHelp(command = null) {
  if (command === 'doctor') {
    return [
      'Usage: kaira-audit doctor [dir] [--json]',
      '',
      'Verify Node >=18 runtime, vendored assets/WASMs, git, and optional PATH adapters.',
      '',
      'Options:',
      '  --json       Emit machine-readable JSON report',
      '  -h, --help   Show this help message',
    ].join('\n');
  }
  if (command === 'scan') {
    return [
      'Usage: kaira-audit scan [dir] [options]',
      '',
      'Run a deterministic, secret-safe audit and emit an immutable 4-file Audit Bundle.',
      '',
      'Options:',
      '  --profile <fast|deep|forensics|llm>  Execution profile (default: fast)',
      '  --out <dir>                          Output bundle directory (default: <dir>/.kaira-audit)',
      '  --baseline <path>                    Explicit baseline (.kaira-audit.baseline.json or SARIF)',
      '  --no-baseline                        Disable baseline comparison',
      '  --update-baseline                    Ratchet-down .kaira-audit.baseline.json',
      '  --prior-ledger <path>                Carry forward SHA-256 coverage state from prior ledger',
      '  --waivers <path>                     Explicit waivers file path',
      '  --fail-on <error|warning|note|none>  Policy fail threshold (default: error)',
      '  --with <adapter>                     Enable optional adapter (repeatable)',
      '  --skip <adapter>                     Skip adapter (repeatable)',
      '  --require <adapter>                  Fail closed (exit 2) if adapter unavailable/fails',
      '  --archetype <list>                   Comma-separated repo archetype override',
      '  --base <ref>                         Git base ref for floor-guard diff',
      '  --max-commits <n>                    Cap git-forensics commit traversal',
      '  --all-refs                           Scan all git refs in git-forensics',
      '  --llm-bin <path>                     Trusted host path to second-opinion.mjs',
      '  --cache-dir <dir>                    Override LLM advisory cache directory',
      '  --no-cache                           Bypass LLM advisory cache',
      '  --llm-dry-run                        Build scrubbed LLM packet without invoking model',
      '  --fail-on-confirmed-llm              Exit 1 on unsuppressed confirmed LLM findings',
      '  --format <list>                      Comma-separated outputs: sarif,json,markdown,junit',
      '  --exclude-rules <csv>                Exclude exact rule IDs or prefix* patterns',
      '  --report-out <path>                  Override output path for markdown/junit reports',
      '  --json                               Emit machine-readable JSON summary',
    ].join('\n');
  }
  if (command === 'view') {
    return [
      'Usage: kaira-audit view [bundle-dir] [--reports <dir>] [--port <port>] [--no-open]',
      '',
      'Start a read-only loopback (127.0.0.1) Viewer Session for an Audit Bundle.',
    ].join('\n');
  }
  if (command === 'baseline') {
    return [
      'Usage: kaira-audit baseline <status|update|prune> [dir] [--baseline <path>] [--waivers <path>] [--reports <dir>] [--json]',
      '',
      'Inspect or maintain .kaira-audit.baseline.json and .kaira-audit.waivers.json.',
    ].join('\n');
  }
  if (command === 'ci') {
    return [
      'Usage: kaira-audit ci init [dir] [--platform forgejo|github|both] [--profile fast|deep|forensics] [--force] [--json]',
      '',
      'Scaffold Forgejo-first CI workflow templates for Kaira Audit.',
    ].join('\n');
  }
  return [
    `kaira-audit v${CLI_VERSION} — Graph-backed SARIF audit workbench`,
    '',
    'Usage: kaira-audit <command> [options]',
    '',
    'Commands:',
    '  scan [dir]                       Run deterministic audit and emit .kaira-audit/ bundle',
    '  view [bundle-dir]                Inspect an Audit Bundle in the read-only localhost UI',
    '  baseline <status|update|prune>   Manage baseline ratchet and expiring waivers',
    '  ci init [dir]                    Scaffold Forgejo-first CI workflow templates',
    '  doctor [dir]                     Verify Node >=18, vendored WASMs, git, and PATH adapters',
    '',
    'Global options:',
    '  --capabilities   Print kaira-spoke/v1 capability JSON and exit 0',
    '  -h, --help       Show usage information',
    '  -v, --version    Show version number',
  ].join('\n');
}

function takeOptionValue(rest, idx, flag) {
  const next = rest[idx + 1];
  if (next === undefined || next.startsWith('-')) {
    return { error: `Option ${flag} requires a value` };
  }
  return { value: next, nextIdx: idx + 1 };
}

const VALID_FAIL_ON_CLI = new Set(['error', 'warning', 'note', 'none']);
const VALID_SCAN_FORMATS_CLI = new Set(['sarif', 'json', 'markdown', 'junit']);

function parseScanArgs(rest) {
  const opts = {
    targetDir: '.',
    profile: null,
    outDir: null,
    baselinePath: null,
    noBaseline: false,
    updateBaseline: false,
    priorLedger: null,
    waiversPath: null,
    failOn: null,
    withAdapters: [],
    skipAdapters: [],
    requireAdapters: [],
    archetypes: null,
    baseRef: null,
    maxCommits: undefined,
    allRefs: false,
    llmBin: null,
    cacheDir: null,
    noCache: false,
    llmDryRun: false,
    failOnConfirmedLlm: false,
    formats: ['sarif'],
    excludeRules: [],
    reportOut: null,
    json: false,
  };
  let positionalSeen = false;
  for (let i = 0; i < rest.length; i++) {
    const tok = rest[i];
    if (tok === '--json') opts.json = true;
    else if (tok === '--no-baseline') opts.noBaseline = true;
    else if (tok === '--update-baseline') opts.updateBaseline = true;
    else if (tok === '--all-refs') opts.allRefs = true;
    else if (tok === '--no-cache') opts.noCache = true;
    else if (tok === '--llm-dry-run') opts.llmDryRun = true;
    else if (tok === '--fail-on-confirmed-llm') opts.failOnConfirmedLlm = true;
    else if (
      [
        '--profile',
        '--out',
        '--baseline',
        '--prior-ledger',
        '--waivers',
        '--fail-on',
        '--with',
        '--skip',
        '--require',
        '--archetype',
        '--base',
        '--max-commits',
        '--llm-bin',
        '--cache-dir',
        '--format',
        '--exclude-rules',
        '--report-out',
      ].includes(tok)
    ) {
      const taken = takeOptionValue(rest, i, tok);
      if (taken.error) return { kind: 'error', message: taken.error };
      i = taken.nextIdx;
      const val = taken.value;
      if (tok === '--profile') opts.profile = val;
      else if (tok === '--out') opts.outDir = val;
      else if (tok === '--baseline') opts.baselinePath = val;
      else if (tok === '--prior-ledger') opts.priorLedger = val;
      else if (tok === '--waivers') opts.waiversPath = val;
      else if (tok === '--fail-on') {
        if (!VALID_FAIL_ON_CLI.has(val.toLowerCase())) {
          return { kind: 'error', message: `Invalid --fail-on value: ${val}` };
        }
        opts.failOn = val.toLowerCase();
      } else if (tok === '--with') opts.withAdapters.push(...val.split(','));
      else if (tok === '--skip') opts.skipAdapters.push(...val.split(','));
      else if (tok === '--require') opts.requireAdapters.push(...val.split(','));
      else if (tok === '--archetype') opts.archetypes = val.split(',');
      else if (tok === '--base') opts.baseRef = val;
      else if (tok === '--max-commits') {
        const n = Number(val);
        if (!Number.isInteger(n) || n < 0) return { kind: 'error', message: `Invalid --max-commits: ${val}` };
        opts.maxCommits = n;
      } else if (tok === '--llm-bin') opts.llmBin = val;
      else if (tok === '--cache-dir') opts.cacheDir = val;
      else if (tok === '--format') {
        const parts = val.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
        if (parts.length === 0 || parts.some((p) => !VALID_SCAN_FORMATS_CLI.has(p))) {
          return { kind: 'error', message: `Invalid --format value: ${val}` };
        }
        opts.formats = parts;
      } else if (tok === '--exclude-rules') {
        opts.excludeRules.push(...val.split(',').map((s) => s.trim()).filter(Boolean));
      } else if (tok === '--report-out') opts.reportOut = val;
    } else if (tok.startsWith('-')) return { kind: 'error', message: `Unknown option for scan: ${tok}` };
    else if (!positionalSeen) {
      opts.targetDir = tok;
      positionalSeen = true;
    } else {
      return { kind: 'error', message: `Unexpected argument for scan: ${tok}` };
    }
  }
  return { kind: 'command', command: 'scan', ...opts };
}

function parseBaselineArgs(rest) {
  const action = rest[0];
  if (!action || !['status', 'update', 'prune'].includes(action)) {
    return { kind: 'error', message: `baseline requires subcommand <status|update|prune>` };
  }
  const opts = { targetDir: '.', baselinePath: null, waiversPath: null, reportsDir: null, json: false };
  let positionalSeen = false;
  for (let i = 1; i < rest.length; i++) {
    const tok = rest[i];
    if (tok === '--json') opts.json = true;
    else if (tok === '--baseline' || tok === '--waivers' || tok === '--reports') {
      const taken = takeOptionValue(rest, i, tok);
      if (taken.error) return { kind: 'error', message: taken.error };
      i = taken.nextIdx;
      if (tok === '--baseline') opts.baselinePath = taken.value;
      else if (tok === '--waivers') opts.waiversPath = taken.value;
      else opts.reportsDir = taken.value;
    } else if (tok.startsWith('-')) return { kind: 'error', message: `Unknown option for baseline: ${tok}` };
    else if (!positionalSeen) {
      opts.targetDir = tok;
      positionalSeen = true;
    } else {
      return { kind: 'error', message: `Unexpected argument for baseline: ${tok}` };
    }
  }
  return { kind: 'command', command: 'baseline', action, ...opts };
}

function parseViewArgs(rest) {
  const opts = { bundleDir: '.kaira-audit', reportsDir: null, port: 4173, open: true };
  let positionalSeen = false;
  for (let i = 0; i < rest.length; i++) {
    const tok = rest[i];
    if (tok === '--no-open') opts.open = false;
    else if (tok === '--reports') {
      const taken = takeOptionValue(rest, i, tok);
      if (taken.error) return { kind: 'error', message: taken.error };
      i = taken.nextIdx;
      opts.reportsDir = taken.value;
    } else if (tok === '--port') {
      const taken = takeOptionValue(rest, i, tok);
      if (taken.error) return { kind: 'error', message: taken.error };
      i = taken.nextIdx;
      const n = Number(taken.value);
      if (!Number.isInteger(n) || n < 0 || n > 65535) {
        return { kind: 'error', message: `Invalid port for view: ${taken.value}` };
      }
      opts.port = n;
    } else if (tok.startsWith('-')) {
      return { kind: 'error', message: `Unknown option for view: ${tok}` };
    } else if (!positionalSeen) {
      opts.bundleDir = tok;
      positionalSeen = true;
    } else {
      return { kind: 'error', message: `Unexpected argument for view: ${tok}` };
    }
  }
  return { kind: 'command', command: 'view', ...opts };
}

function parseCiArgs(rest) {
  const action = rest[0];
  if (action !== 'init') {
    return { kind: 'error', message: 'ci requires subcommand <init>' };
  }
  const opts = { targetDir: '.', platform: null, profile: 'fast', force: false, json: false };
  let positionalSeen = false;
  for (let i = 1; i < rest.length; i++) {
    const tok = rest[i];
    if (tok === '--force') opts.force = true;
    else if (tok === '--json') opts.json = true;
    else if (tok === '--platform' || tok === '--profile') {
      const taken = takeOptionValue(rest, i, tok);
      if (taken.error) return { kind: 'error', message: taken.error };
      i = taken.nextIdx;
      if (tok === '--platform') opts.platform = taken.value.toLowerCase();
      else opts.profile = taken.value.toLowerCase();
    } else if (tok.startsWith('-')) {
      return { kind: 'error', message: `Unknown option for ci init: ${tok}` };
    } else if (!positionalSeen) {
      opts.targetDir = tok;
      positionalSeen = true;
    } else {
      return { kind: 'error', message: `Unexpected argument for ci init: ${tok}` };
    }
  }
  return { kind: 'command', command: 'ci', action, ...opts };
}

export function parseCliArgs(argv) {
  const args = argv.slice(2);
  if (args.length === 0) {
    return { kind: 'help', command: null };
  }
  const first = args[0];
  if (first === '-h' || first === '--help' || first === 'help') {
    const topic = args[1] && KNOWN_COMMANDS.has(args[1]) ? args[1] : null;
    return { kind: 'help', command: topic };
  }
  if (first === '-v' || first === '--version') {
    return { kind: 'version' };
  }
  if (first === '--capabilities') {
    return { kind: 'capabilities' };
  }
  if (first.startsWith('-')) {
    return { kind: 'error', message: `Unknown option: ${first}` };
  }
  if (!KNOWN_COMMANDS.has(first)) {
    return { kind: 'error', message: `Unknown command: ${first}` };
  }

  const command = first;
  const rest = args.slice(1);
  if (rest.includes('-h') || rest.includes('--help')) {
    return { kind: 'help', command };
  }

  if (command === 'doctor') {
    let json = false;
    let targetDir = '.';
    let positionalSeen = false;
    for (const token of rest) {
      if (token === '--json') {
        json = true;
      } else if (token.startsWith('-')) {
        return { kind: 'error', message: `Unknown option for doctor: ${token}` };
      } else if (!positionalSeen) {
        targetDir = token;
        positionalSeen = true;
      } else {
        return { kind: 'error', message: `Unexpected argument for doctor: ${token}` };
      }
    }
    return { kind: 'command', command, targetDir, json };
  }

  if (command === 'scan') return parseScanArgs(rest);
  if (command === 'view') return parseViewArgs(rest);
  if (command === 'baseline') return parseBaselineArgs(rest);
  if (command === 'ci') return parseCiArgs(rest);
  return { kind: 'command', command, rest };
}

export function formatDoctorReport(report) {
  const { node, vendor, git, adapters, secondOpinion } = report.checks;
  const lines = [
    `kaira-audit doctor (${report.ok ? 'OK' : 'FAILED'})`,
    `  node:   ${node.ok ? 'ok' : 'FAIL'} (v${node.version}, required ${node.required})`,
    `  vendor: ${vendor.ok ? 'ok' : 'FAIL'} (${vendor.assetCount} assets, ${vendor.wasmCount} WASMs)`,
    `  git:    ${git.found ? `found (${git.path})` : 'missing (optional for fast, required for forensics)'}`,
    '  optional adapters:',
    ...adapters.map(
      (a) => `    - ${a.id}: ${a.found ? `found (${a.path})` : 'missing (optional)'}`
    ),
    `  second-opinion: ${secondOpinion.found ? `found (${secondOpinion.path})` : 'missing (optional)'}`,
  ];
  if (vendor.missingAssets.length > 0) {
    lines.push(`  missing vendor assets: ${vendor.missingAssets.join(', ')}`);
  }
  if (vendor.hashMismatches.length > 0) {
    lines.push(`  hash mismatches: ${vendor.hashMismatches.join(', ')}`);
  }
  return lines.join('\n');
}

function formatScanSummary(result) {
  const s = result.manifest.summary;
  const lines = [
    `kaira-audit scan (${result.exitCode === 0 ? 'PASS' : 'FAIL'}) — profile: ${result.manifest.profile}`,
    `  priority: ${PRIORITY_TRANSPARENCY_LABEL}`,
    `  bundle:   ${result.bundle.outDir}`,
    `  findings: total=${s.total}, errors=${s.errors}, warnings=${s.warnings}, notes=${s.notes}, suppressed=${s.suppressed}`,
  ];
  if (s.coverage) {
    const c = s.coverage;
    lines.push(
      `  coverage: total=${c.total}, covered=${c.covered}, candidate=${c.candidate}, planned=${c.planned}, blocked=${c.blocked}, not_applicable=${c.not_applicable}`
    );
  }
  if (result.llmDryRun && result.llmMeta) {
    const m = result.llmMeta;
    lines.push(
      `  llm-dry:  scope=${m.scopeMode}, bytes=${m.packetBytes}, files=${m.sentFileCount}, cache=${m.cacheHit ? 'hit' : 'miss'}`
    );
  }
  if (!result.llmDryRun && result.llmMeta && result.llmMeta.verdicts) {
    const v = result.llmMeta.verdicts;
    lines.push(
      `  llm:      confirmed=${v.confirmed}, needs_validation=${v.needs_validation}, rejected=${v.rejected}, calls=${result.llmMeta.callsUsed || 0}/${result.llmMeta.maxCalls || 3}`
    );
  }
  if (result.reports && Object.keys(result.reports).length > 0) {
    lines.push(
      `  reports:  ${Object.entries(result.reports)
        .map(([k, v]) => `${k}=${v}`)
        .join(', ')}`
    );
  }
  if (result.baselineUpdated) {
    lines.push('  baseline: updated (ratchet-down applied)');
  }
  for (const reason of result.policy.reasons) {
    lines.push(`  policy:   ${reason}`);
  }
  return lines.join('\n');
}

export async function runCli(argv, io = { stdout: process.stdout, stderr: process.stderr }) {
  const parsed = parseCliArgs(argv);
  if (parsed.kind === 'help') {
    io.stdout.write(formatHelp(parsed.command) + '\n');
    return 0;
  }
  if (parsed.kind === 'version') {
    io.stdout.write(`kaira-audit ${CLI_VERSION}\n`);
    return 0;
  }
  if (parsed.kind === 'capabilities') {
    io.stdout.write(JSON.stringify(getCapabilitiesPayload(CLI_VERSION), null, 2) + '\n');
    return 0;
  }
  if (parsed.kind === 'error') {
    io.stderr.write(`kaira-audit: ${parsed.message}\nRun "kaira-audit --help" for usage.\n`);
    return 2;
  }

  try {
    if (parsed.command === 'doctor') {
      const report = await runDoctor();
      io.stdout.write(
        parsed.json ? JSON.stringify(report, null, 2) + '\n' : formatDoctorReport(report) + '\n'
      );
      return report.exitCode;
    }

    if (parsed.command === 'scan') {
      const result = await runAudit({
        repoRoot: parsed.targetDir,
        outDir: parsed.outDir || undefined,
        profile: parsed.profile || undefined,
        baselinePath: parsed.baselinePath || undefined,
        noBaseline: parsed.noBaseline,
        updateBaseline: parsed.updateBaseline,
        priorLedgerPath: parsed.priorLedger ? resolve(parsed.priorLedger) : undefined,
        waiversPath: parsed.waiversPath || undefined,
        failOn: parsed.failOn || undefined,
        withAdapters: parsed.withAdapters,
        skipAdapters: parsed.skipAdapters,
        requireAdapters: parsed.requireAdapters,
        archetypes: parsed.archetypes || undefined,
        baseRef: parsed.baseRef || undefined,
        maxCommits: parsed.maxCommits,
        allRefs: parsed.allRefs,
        llmBin: parsed.llmBin || undefined,
        llmCacheDir: parsed.cacheDir || undefined,
        noCache: parsed.noCache,
        llmDryRun: parsed.llmDryRun,
        failOnConfirmedLlm: parsed.failOnConfirmedLlm,
        formats: parsed.formats,
        excludeRules: parsed.excludeRules,
        reportOut: parsed.reportOut || undefined,
        toolVersion: CLI_VERSION,
      });
      if (parsed.json || parsed.formats.includes('json')) {
        io.stdout.write(
          JSON.stringify(
            {
              exitCode: result.exitCode,
              outDir: result.bundle.outDir,
              reports: result.reports,
              manifest: result.manifest,
              policy: { reasons: result.policy.reasons },
              ...(result.llmMeta ? { llmMeta: result.llmMeta } : {}),
            },
            null,
            2
          ) + '\n'
        );
      } else {
        io.stdout.write(formatScanSummary(result) + '\n');
      }
      return result.exitCode;
    }

    if (parsed.command === 'ci' && parsed.action === 'init') {
      const ciRes = await runCiInit({
        repoRoot: parsed.targetDir,
        platform: parsed.platform,
        profile: parsed.profile,
        force: parsed.force,
      });
      io.stdout.write(
        parsed.json
          ? JSON.stringify(ciRes, null, 2) + '\n'
          : `kaira-audit ci init (${ciRes.platform}) — profile: ${ciRes.profile}\n  written: ${ciRes.written.join(', ')}\n`
      );
      return 0;
    }

    if (parsed.command === 'view') {
      const { server } = await startViewerServer({
        bundleDir: resolve(parsed.bundleDir),
        reportsDir: parsed.reportsDir ? resolve(parsed.reportsDir) : null,
        port: parsed.port,
        open: parsed.open,
        io,
      });
      await new Promise((resolveStop) => {
        const stop = () => {
          server.close(() => resolveStop());
        };
        process.once('SIGINT', stop);
        process.once('SIGTERM', stop);
      });
      return 0;
    }

    if (parsed.command === 'baseline') {
      const repoRoot = resolve(parsed.targetDir);
      if (parsed.action === 'status') {
        const status = await getBaselineStatus(repoRoot, {
          baselinePath: parsed.baselinePath || undefined,
          waiversPath: parsed.waiversPath || undefined,
        });
        io.stdout.write(
          parsed.json
            ? JSON.stringify(status, null, 2) + '\n'
            : [
                `kaira-audit baseline status (${status.exitCode === 0 ? 'OK' : 'EXPIRED WAIVERS'})`,
                `  baseline: ${status.baselineExists ? `${status.baselineEntryCount} entries (${status.baselinePath})` : 'none'}`,
                `  waivers:  ${status.activeWaiverCount} active, ${status.expiredWaiverCount} expired`,
              ].join('\n') + '\n'
        );
        return status.exitCode;
      }
      if (parsed.action === 'update') {
        const result = await runAudit({
          repoRoot,
          baselinePath: parsed.baselinePath || undefined,
          waiversPath: parsed.waiversPath || undefined,
          updateBaseline: true,
          toolVersion: CLI_VERSION,
        });
        const reportsDir = parsed.reportsDir ? resolve(parsed.reportsDir) : join(repoRoot, '.kaira', 'reports');
        const extSarif = await loadExternalSarifReports(reportsDir);
        if (extSarif.findings.length > 0 && result.baselineUpdated) {
          const target = parsed.baselinePath ? resolve(repoRoot, parsed.baselinePath) : join(repoRoot, DEFAULT_BASELINE_FILE);
          const currentBase = await loadBaseline(repoRoot, { baselinePath: parsed.baselinePath || undefined });
          const existingEntries = currentBase?.kind === 'baseline' ? currentBase.entries : [];
          const extDoc = buildBaselineDocument(extSarif.findings);
          const seen = new Set(existingEntries.map((e) => e.fingerprint));
          const mergedEntries = [...existingEntries];
          for (const e of extDoc.entries) {
            if (!seen.has(e.fingerprint)) {
              seen.add(e.fingerprint);
              mergedEntries.push(e);
            }
          }
          await writeBaselineFile(target, { ...buildBaselineDocument([]), entries: mergedEntries });
        }
        io.stdout.write(
          parsed.json
            ? JSON.stringify({ exitCode: result.exitCode, baselineUpdated: result.baselineUpdated, manifest: result.manifest }, null, 2) + '\n'
            : formatScanSummary(result) + '\n'
        );
        return result.exitCode;
      }
      if (parsed.action === 'prune') {
        const existing = await loadBaseline(repoRoot, { baselinePath: parsed.baselinePath || undefined });
        if (!existing) {
          io.stdout.write(
            parsed.json
              ? JSON.stringify({ pruned: false, kept: 0, total: 0 }, null, 2) + '\n'
              : 'kaira-audit baseline prune: no baseline file found.\n'
          );
          return 0;
        }
        if (existing.kind === 'sarif') {
          io.stderr.write('kaira-audit baseline prune: refusing to overwrite a SARIF baseline in-place.\n');
          return 2;
        }
        const result = await runAudit({
          repoRoot,
          baselinePath: parsed.baselinePath || undefined,
          waiversPath: parsed.waiversPath || undefined,
          toolVersion: CLI_VERSION,
        });
        if (result.exitCode === 2) {
          io.stderr.write('kaira-audit baseline prune: aborted because one or more required adapters failed.\n');
          return 2;
        }
        const activeFps = new Set();
        for (const run of result.sarifLog.runs) {
          for (const r of run.results) {
            if (r.partialFingerprints?.['kaira/v1']) activeFps.add(r.partialFingerprints['kaira/v1']);
          }
        }
        const reportsDir = parsed.reportsDir ? resolve(parsed.reportsDir) : join(repoRoot, '.kaira', 'reports');
        const extSarif = await loadExternalSarifReports(reportsDir);
        for (const f of extSarif.findings) {
          if (f.fingerprint) activeFps.add(f.fingerprint);
        }
        const prunedEntries = existing.entries.filter((e) => activeFps.has(e.fingerprint));
        const target = parsed.baselinePath ? resolve(repoRoot, parsed.baselinePath) : join(repoRoot, DEFAULT_BASELINE_FILE);
        await writeBaselineFile(target, {
          ...buildBaselineDocument([]),
          entries: prunedEntries,
        });
        io.stdout.write(
          parsed.json
            ? JSON.stringify({ pruned: true, kept: prunedEntries.length, total: existing.entries.length, path: target }, null, 2) + '\n'
            : `kaira-audit baseline prune: kept ${prunedEntries.length}/${existing.entries.length} entries.\n`
        );
        return 0;
      }
    }
  } catch (err) {
    const code = typeof err.exitCode === 'number' ? err.exitCode : 2;
    io.stderr.write(`kaira-audit: ${err.message}\n`);
    return code;
  }
  return 0;
}

function isMainModule() {
  if (!process.argv[1]) return false;
  try {
    const entryPath = realpathSync(resolve(process.argv[1]));
    const selfPath = realpathSync(fileURLToPath(import.meta.url));
    return process.platform === 'win32'
      ? entryPath.toLowerCase() === selfPath.toLowerCase()
      : entryPath === selfPath;
  } catch {
    return false;
  }
}

if (isMainModule()) {
  const code = await runCli(process.argv);
  process.exit(code);
}
