import { parseAdapterJson, toRepoPosix } from './shared.mjs';

const PY_REQ_RE = /(?:^|\/)requirements[^/]*\.txt$/;
const PY_EXACT_MARKERS = new Set(['pyproject.toml', 'setup.py']);

function mapBanditLevel(severity) {
  const s = String(severity || '').toUpperCase();
  if (s === 'HIGH') return 'error';
  if (s === 'LOW') return 'note';
  return 'warning';
}

export const banditAdapter = {
  id: 'bandit',
  kind: 'external',
  profiles: ['deep'],
  binaries: ['bandit'],
  defaultTimeoutMs: 45000,
  detectEligibility(_repoRoot, files = []) {
    const hit = files.find((f) => PY_EXACT_MARKERS.has(f) || PY_REQ_RE.test(f) || f.endsWith('.py'));
    return hit
      ? { eligible: true, reason: `Python marker ${hit}` }
      : { eligible: false, reason: 'no Python files or markers found' };
  },
  buildCommand() {
    return {
      args: ['-f', 'json', '-q', '-r', '.', '-x', '.git,node_modules,.venv,vendor'],
      okExitCodes: [0, 1],
    };
  },
  normalize(stdout, _stderr, context = {}) {
    const parsed = parseAdapterJson(stdout, 'bandit', 'object');
    if (!parsed || !Array.isArray(parsed.results)) return [];
    return parsed.results.map((item) => {
      const testId = String(item?.test_id || 'B000').trim() || 'B000';
      return {
        adapterId: 'bandit',
        ruleId: `bandit/${testId}`,
        ruleName: item?.test_name || testId,
        level: mapBanditLevel(item?.issue_severity),
        category: 'security',
        path: toRepoPosix(item?.filename || '', context.repoRoot),
        line: Number.isInteger(item?.line_number) && item.line_number > 0 ? item.line_number : 1,
        column: Number.isInteger(item?.col_offset) && item.col_offset > 0 ? item.col_offset : 1,
        message: item?.issue_text || `Bandit finding ${testId}`,
        snippet: null,
      };
    });
  },
};
