import fs from 'node:fs';
import { join } from 'node:path';
import { toRepoPosix } from './shared.mjs';

const CONFIG_CANDIDATES = [
  'sgconfig.yml',
  'sgconfig.yaml',
  'scripts/ast-grep/sgconfig.yml',
  '.ast-grep/sgconfig.yml',
];

export const astGrepAdapter = {
  id: 'ast-grep',
  kind: 'external',
  profiles: ['fast', 'deep'],
  binaries: ['ast-grep', 'sg'],
  defaultTimeoutMs: 30000,
  detectEligibility(repoRoot, _files, adapterConfig = {}) {
    const candidates = adapterConfig.configPath
      ? [adapterConfig.configPath, ...CONFIG_CANDIDATES]
      : CONFIG_CANDIDATES;
    for (const rel of candidates) {
      if (fs.existsSync(join(repoRoot, rel))) {
        return { eligible: true, reason: `found ${rel}`, configPath: rel };
      }
    }
    return { eligible: false, reason: 'no sgconfig.yml found' };
  },
  buildCommand(repoRoot, eligibility = {}) {
    const configPath = eligibility.configPath || 'sgconfig.yml';
    const targets = [];
    if (configPath === 'scripts/ast-grep/sgconfig.yml') {
      if (fs.existsSync(join(repoRoot, 'src'))) targets.push('src');
      if (fs.existsSync(join(repoRoot, 'cli'))) targets.push('cli');
    }
    if (targets.length === 0) targets.push('.');
    return {
      args: ['scan', '--config', configPath, '--json', ...targets],
      okExitCodes: [0, 1],
    };
  },
  normalize(stdout, _stderr, context = {}) {
    if (!stdout || !stdout.trim()) return [];
    let items;
    try {
      items = JSON.parse(stdout);
    } catch (err) {
      void err;
      throw new Error('Malformed JSON output from ast-grep');
    }
    if (!Array.isArray(items)) {
      throw new Error('Unexpected JSON shape from ast-grep: expected array');
    }
    return items.map((item) => {
      const sev = String(item.severity || 'warning').toLowerCase();
      const level = sev === 'error' ? 'error' : sev === 'warning' ? 'warning' : 'note';
      return {
        adapterId: 'ast-grep',
        ruleId: `ast-grep/${item.ruleId || 'rule'}`,
        level,
        category: 'security',
        path: toRepoPosix(item.file, context.repoRoot),
        line: (item.range?.start?.line ?? 0) + 1,
        column: (item.range?.start?.column ?? 0) + 1,
        message: item.message || `ast-grep rule ${item.ruleId || 'violation'}`,
        snippet: item.lines || item.text || null,
      };
    });
  },
};
