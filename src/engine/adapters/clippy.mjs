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
  detectEligibility(repoRoot, files = []) {
    const hasCargo = files.includes('Cargo.toml') || fs.existsSync(join(repoRoot, 'Cargo.toml'));
    return hasCargo
      ? { eligible: true, reason: 'found Cargo.toml' }
      : { eligible: false, reason: 'no Cargo.toml found' };
  },
  buildCommand() {
    return {
      args: ['clippy', '--message-format=json', '--quiet', '--all-targets'],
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
        if (err instanceof JsonSafetyError) throw err;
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
