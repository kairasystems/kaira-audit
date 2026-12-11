import fs from 'node:fs';
import { join } from 'node:path';

import { CONFIG_JSON_LIMITS, JsonSafetyError, parseJsonSafe } from '../json-safety.mjs';
import { toRepoPosix } from './shared.mjs';

export const clippyAdapter = {
  id: 'clippy',
  kind: 'external',
  profiles: ['deep'],
  binaries: ['cargo'],
  defaultTimeoutMs: 120000,
  detectEligibility(repoRoot, files = [], _adapterCfg = {}, context = {}) {
    const hasCargo = files.includes('Cargo.toml') || fs.existsSync(join(repoRoot, 'Cargo.toml'));
    if (!hasCargo) {
      return { eligible: false, reason: 'no Cargo.toml found' };
    }
    const execTriggers = ['build.rs', '.cargo/config.toml', '.cargo/config'];
    const hasExecTrigger = execTriggers.some(
      (rel) => files.includes(rel) || files.some((f) => f.endsWith(`/${rel}`)) || fs.existsSync(join(repoRoot, rel))
    );
    if (hasExecTrigger && context?.allowBuildScripts !== true) {
      return {
        eligible: false,
        reason: 'skipped: Cargo build.rs or .cargo/config.toml present (untrusted build script execution blocked)',
      };
    }
    const cargoTomlPath = join(repoRoot, 'Cargo.toml');
    if (context?.allowBuildScripts !== true && fs.existsSync(cargoTomlPath)) {
      try {
        const lst = fs.lstatSync(cargoTomlPath);
        if (lst.isSymbolicLink() || !lst.isFile() || lst.size > 512 * 1024) {
          return { eligible: false, reason: 'skipped: Cargo.toml is symlinked or oversized' };
        }
        const cargoText = fs.readFileSync(cargoTomlPath, 'utf8');
        if (
          /\bproc-macro\s*=\s*true\b/i.test(cargoText) ||
          /^\s*build\s*=\s*["']/m.test(cargoText) ||
          /^\s*\[workspace\]/m.test(cargoText)
        ) {
          return {
            eligible: false,
            reason: 'skipped: Cargo.toml declares proc-macro, custom build script, or workspace',
          };
        }
      } catch (err) {
        void err;
        return { eligible: false, reason: 'skipped: Cargo.toml is unreadable' };
      }
    }
    return { eligible: true, reason: 'found Cargo.toml' };
  },
  buildCommand() {
    return {
      args: ['clippy', '--offline', '--message-format=json', '--quiet', '--all-targets'],
      okExitCodes: [0, 101],
    };
  },
  normalize(stdout, _stderr, context = {}) {
    if (!stdout || !stdout.trim()) return [];
    const findings = [];
    for (const rawLine of stdout.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      let entry;
      try {
        entry = parseJsonSafe(line, { ...CONFIG_JSON_LIMITS, label: 'clippy' });
      } catch (err) {
        if (err instanceof JsonSafetyError && err.code !== 'SYNTAX') throw err;
        continue;
      }
      if (entry.reason !== 'compiler-message' || !entry.message) continue;
      const msg = entry.message;
      if (msg.level === 'note' || msg.level === 'help') continue;
      const span = (msg.spans || []).find((s) => s.is_primary) || (msg.spans || [])[0];
      if (!span || !span.file_name) continue;
      const level = msg.level === 'error' ? 'error' : msg.level === 'warning' ? 'warning' : 'note';
      findings.push({
        adapterId: 'clippy',
        ruleId: `clippy/${msg.code?.code || 'diagnostic'}`,
        level,
        category: 'quality',
        path: toRepoPosix(span.file_name, context.repoRoot),
        line: span.line_start || 1,
        column: span.column_start || 1,
        message: msg.message || 'clippy diagnostic',
        snippet: null,
      });
    }
    return findings;
  },
};
