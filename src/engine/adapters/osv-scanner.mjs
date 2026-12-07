import { isAbsolute, relative } from 'node:path';

const LOCKFILES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'Cargo.lock',
  'poetry.lock',
  'requirements.txt',
  'go.sum',
  'Gemfile.lock',
  'composer.lock',
  'pom.xml',
]);

function toRepoPosix(filePath, repoRoot) {
  if (!filePath) return '';
  const rel = isAbsolute(filePath) && repoRoot ? relative(repoRoot, filePath) : filePath;
  return String(rel).replace(/\\/g, '/').replace(/^\.\//, '');
}

function mapOsvLevel(severity) {
  const s = String(severity || '').toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH') return 'error';
  if (s === 'MODERATE' || s === 'MEDIUM') return 'warning';
  return 'note';
}

export const osvScannerAdapter = {
  id: 'osv-scanner',
  kind: 'external',
  profiles: ['deep'],
  binaries: ['osv-scanner'],
  defaultTimeoutMs: 120000,
  detectEligibility(_repoRoot, files = []) {
    const hit = files.find((f) => LOCKFILES.has(f.split('/').pop()));
    return hit
      ? { eligible: true, reason: `found lockfile/manifest ${hit}` }
      : { eligible: false, reason: 'no dependency lockfiles found' };
  },
  buildCommand() {
    return {
      args: ['scan', 'source', '--format', 'json', '-r', '.'],
      okExitCodes: [0, 1],
    };
  },
  normalize(stdout, _stderr, context = {}) {
    if (!stdout || !stdout.trim()) return [];
    let parsed;
    try {
      parsed = JSON.parse(stdout);
    } catch {
      return [];
    }
    const findings = [];
    for (const res of parsed.results || []) {
      const sourcePath = toRepoPosix(res?.source?.path || 'dependencies', context.repoRoot);
      for (const pkgEntry of res.packages || []) {
        const pkgName = pkgEntry?.package?.name || 'unknown';
        const pkgVer = pkgEntry?.package?.version || '';
        for (const vuln of pkgEntry.vulnerabilities || []) {
          findings.push({
            adapterId: 'osv-scanner',
            ruleId: `osv-scanner/${vuln.id || 'vuln'}`,
            level: mapOsvLevel(vuln?.database_specific?.severity),
            category: 'dependency',
            path: sourcePath,
            line: 1,
            message: `${pkgName}@${pkgVer}: ${vuln.summary || vuln.id || 'Known vulnerability'}`,
            snippet: null,
          });
        }
      }
    }
    return findings;
  },
};
