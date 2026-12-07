import { isAbsolute, relative } from 'node:path';

const MYPY_MARKERS = new Set(['pyproject.toml', 'mypy.ini', '.mypy.ini', 'setup.cfg']);

function toRepoPosix(filePath, repoRoot) {
  if (!filePath) return '';
  const rel = isAbsolute(filePath) && repoRoot ? relative(repoRoot, filePath) : filePath;
  return String(rel).replace(/\\/g, '/').replace(/^\.\//, '');
}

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
      args: ['--output', 'json', '--no-error-summary', '--hide-error-context', '.'],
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
        item = JSON.parse(line);
      } catch {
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
