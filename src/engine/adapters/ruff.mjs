import { isAbsolute, relative } from 'node:path';

const PY_MARKERS = new Set(['pyproject.toml', 'ruff.toml', '.ruff.toml', 'requirements.txt']);

function toRepoPosix(filePath, repoRoot) {
  if (!filePath) return '';
  const rel = isAbsolute(filePath) && repoRoot ? relative(repoRoot, filePath) : filePath;
  return String(rel).replace(/\\/g, '/').replace(/^\.\//, '');
}

function mapRuffLevel(code) {
  const c = String(code || '');
  if (/^(?:S|E9|F821|F822)/.test(c)) return 'error';
  if (/^(?:F|B|C9)/.test(c)) return 'warning';
  return 'note';
}

export const ruffAdapter = {
  id: 'ruff',
  kind: 'external',
  profiles: ['fast', 'deep'],
  binaries: ['ruff'],
  defaultTimeoutMs: 30000,
  detectEligibility(_repoRoot, files = []) {
    const hit = files.find((f) => PY_MARKERS.has(f) || f.endsWith('.py'));
    return hit
      ? { eligible: true, reason: `Python marker ${hit}` }
      : { eligible: false, reason: 'no Python files or markers found' };
  },
  buildCommand() {
    return {
      args: ['check', '--output-format', 'json', '--no-fix', '.'],
      okExitCodes: [0, 1],
    };
  },
  normalize(stdout, _stderr, context = {}) {
    if (!stdout || !stdout.trim()) return [];
    let items;
    try {
      items = JSON.parse(stdout);
    } catch {
      return [];
    }
    if (!Array.isArray(items)) return [];
    return items.map((item) => ({
      adapterId: 'ruff',
      ruleId: `ruff/${item.code || 'lint'}`,
      level: mapRuffLevel(item.code),
      category: /^S/.test(String(item.code || '')) ? 'security' : 'quality',
      path: toRepoPosix(item.filename, context.repoRoot),
      line: item.location?.row || 1,
      column: item.location?.column || 1,
      message: item.message || `Ruff diagnostic ${item.code || ''}`,
      snippet: null,
    }));
  },
};
