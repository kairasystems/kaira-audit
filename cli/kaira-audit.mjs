#!/usr/bin/env node

import { realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ENGINE_VERSION, runDoctor } from '../src/engine/index.mjs';

const KNOWN_COMMANDS = new Set(['scan', 'view', 'baseline', 'doctor']);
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
      'Usage: kaira-audit scan [dir] [--profile fast|deep|forensics|llm] [--out <dir>]',
      '',
      'Run a deterministic, secret-safe audit and emit an immutable 3-file Audit Bundle.',
    ].join('\n');
  }
  if (command === 'view') {
    return [
      'Usage: kaira-audit view [bundle-dir] [--port <port>] [--no-open]',
      '',
      'Start a read-only loopback (127.0.0.1) Viewer Session for an Audit Bundle.',
    ].join('\n');
  }
  if (command === 'baseline') {
    return [
      'Usage: kaira-audit baseline <status|update|prune> [dir]',
      '',
      'Inspect or maintain .kaira-audit.baseline.json and .kaira-audit.waivers.json.',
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
    '  doctor [dir]                     Verify Node >=18, vendored WASMs, git, and PATH adapters',
    '',
    'Global options:',
    '  -h, --help       Show usage information',
    '  -v, --version    Show version number',
  ].join('\n');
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
  if (parsed.kind === 'error') {
    io.stderr.write(`kaira-audit: ${parsed.message}\nRun "kaira-audit --help" for usage.\n`);
    return 2;
  }

  if (parsed.command === 'doctor') {
    const report = await runDoctor();
    if (parsed.json) {
      io.stdout.write(JSON.stringify(report, null, 2) + '\n');
    } else {
      io.stdout.write(formatDoctorReport(report) + '\n');
    }
    return report.exitCode;
  }

  io.stderr.write(
    `kaira-audit: "${parsed.command}" is unavailable in this bootstrap build; run "kaira-audit doctor" or "kaira-audit --help".\n`
  );
  return 2;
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
