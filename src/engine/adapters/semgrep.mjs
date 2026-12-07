import fs from 'node:fs';
import { join } from 'node:path';
import { toRepoPosix } from './shared.mjs';

const CODE_RE = /\.(?:js|mjs|cjs|ts|tsx|jsx|py|go|rs|java|rb|php)$/i;

export const semgrepAdapter = {
  id: 'semgrep',
  kind: 'external',
  profiles: ['deep'],
  binaries: ['semgrep'],
  defaultTimeoutMs: 120000,
  detectEligibility(repoRoot, files = []) {
    for (const cfg of ['.semgrep.yml', '.semgrep.yaml']) {
      if (fs.existsSync(join(repoRoot, cfg))) {
        return { eligible: true, reason: `found ${cfg}`, configArg: cfg };
      }
    }
    const codeHit = files.find((f) => CODE_RE.test(f));
    return codeHit
      ? { eligible: true, reason: `code file ${codeHit}`, configArg: 'auto' }
      : { eligible: false, reason: 'no supported source files found' };
  },
  buildCommand(_repoRoot, eligibility = {}) {
    return {
      args: ['scan', '--config', eligibility.configArg || 'auto', '--json', '--quiet', '--metrics=off', '.'],
      okExitCodes: [0, 1],
    };
  },
  normalize(stdout, _stderr, context = {}) {
    if (!stdout || !stdout.trim()) return [];
    let parsed;
    try {
      parsed = JSON.parse(stdout);
    } catch (err) {
      void err;
      throw new Error('Malformed JSON output from semgrep');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Unexpected JSON shape from semgrep: expected object');
    }
    return (parsed.results || []).map((item) => {
      const sev = String(item?.extra?.severity || 'WARNING').toUpperCase();
      const level = sev === 'ERROR' ? 'error' : sev === 'WARNING' ? 'warning' : 'note';
      return {
        adapterId: 'semgrep',
        ruleId: `semgrep/${item.check_id || 'rule'}`,
        level,
        category: 'security',
        path: toRepoPosix(item.path, context.repoRoot),
        line: item?.start?.line || 1,
        column: item?.start?.col || 1,
        message: item?.extra?.message || `Semgrep finding ${item.check_id || ''}`,
        snippet: item?.extra?.lines || null,
      };
    });
  },
};
