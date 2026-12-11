import os from 'node:os';
import { CONFIG_JSON_LIMITS, JsonSafetyError, parseJsonSafe } from '../json-safety.mjs';
import { toRepoPosix } from './shared.mjs';

const MYPY_MARKERS = new Set(['pyproject.toml', 'mypy.ini', '.mypy.ini', 'setup.cfg']);

export const mypyAdapter = {
  id: 'mypy',
  kind: 'external',
  profiles: ['deep'],
  binaries: ['mypy'],
  defaultTimeoutMs: 120000,
  detectEligibility(_repoRoot, files = []) {
    const hit = files.find((f) => MYPY_MARKERS.has(f) || f.endsWith('.py'));
    return hit
      ? { eligible: true, reason: `Python marker ${hit}` }
      : { eligible: false, reason: 'no Python files or mypy config found' };
  },
  buildCommand() {
    return {
      args: ['--config-file', os.devNull, '--no-site-packages', '--output', 'json', '--no-error-summary', '--hide-error-context', '.'],
      okExitCodes: [0, 1],
    };
  },
  normalize(stdout, _stderr, context = {}) {
    if (!stdout || !stdout.trim()) return [];
    const findings = [];
    for (const rawLine of stdout.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      let item;
      try {
        item = parseJsonSafe(line, { ...CONFIG_JSON_LIMITS, label: 'mypy' });
      } catch (err) {
        if (err instanceof JsonSafetyError && err.code !== 'SYNTAX') throw err;
        continue;
      }
      const sev = String(item.severity || 'error').toLowerCase();
      const level = sev === 'error' ? 'error' : sev === 'warning' ? 'warning' : 'note';
      findings.push({
        adapterId: 'mypy',
        ruleId: `mypy/${item.code || 'type-error'}`,
        level,
        category: 'quality',
        path: toRepoPosix(item.file, context.repoRoot),
        line: item.line || 1,
        column: item.column || 1,
        message: item.message || 'mypy type error',
        snippet: null,
      });
    }
    return findings;
  },
};
