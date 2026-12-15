import fs from 'node:fs';
import { join, resolve } from 'node:path';
import { assertNoSymlinkEscape, writeFileAtomic } from './fs/atomic.mjs';
import { escapeDiagnosticText } from './json-safety.mjs';

const VALID_PLATFORMS = new Set(['forgejo', 'github', 'both']);
const VALID_PROFILES = new Set(['fast', 'deep', 'forensics']);

export class CiInitError extends Error {
  constructor(message) {
    super(escapeDiagnosticText(message));
    this.name = 'CiInitError';
    this.exitCode = 2;
  }
}

/**
 * Detects the default CI platform, preferring Forgejo unless only .github/ exists.
 */
export function detectCiPlatform(repoRoot = '.') {
  const root = resolve(repoRoot);
  const hasForgejo = fs.existsSync(join(root, '.forgejo'));
  const hasGithub = fs.existsSync(join(root, '.github'));
  if (hasGithub && !hasForgejo) return 'github';
  return 'forgejo';
}

/**
 * Renders a pinned-Node, zero-private-IP CI workflow YAML for Forgejo or GitHub Actions.
 */
export function renderWorkflowYaml({ platform = 'forgejo', profile = 'fast' } = {}) {
  if (platform !== 'forgejo' && platform !== 'github') {
    throw new CiInitError(`Unsupported CI platform "${platform}"`);
  }
  if (!VALID_PROFILES.has(profile)) {
    throw new CiInitError(`Invalid CI profile "${profile}": expected fast, deep, or forensics`);
  }

  const label = platform === 'forgejo' ? 'Forgejo Actions' : 'GitHub Actions';
  return [
    `# Kaira Audit CI Workflow (${label})`,
    'name: Kaira Audit',
    '',
    'on:',
    '  push:',
    '    branches: [main]',
    '  pull_request:',
    '',
    'permissions:',
    '  contents: read',
    '',
    'jobs:',
    '  kaira-audit:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - name: Checkout repository',
    '        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1',
    ...(profile === 'forensics' ? ['        with:', '          fetch-depth: 0'] : []),
    '',
    '      - name: Set up Node.js (>=18)',
    '        uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0',
    '        with:',
    "          node-version: '20'",
    '',
    '      # Prerequisite: ensure kaira-audit CLI is provisioned on PATH (or via internal registry/release artifact)',
    '      - name: Verify Kaira Audit runtime',
    '        run: kaira-audit doctor',
    '',
    '      - name: Run Kaira Audit scan',
    `        run: kaira-audit scan . --profile ${profile} --format sarif,markdown,junit --fail-on error`,
    '',
    '      - name: Upload redacted Audit Bundle',
    '        if: always()',
    '        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2',
    '        with:',
    '          name: kaira-audit-bundle',
    '          path: .kaira-audit/',
  ].join('\n') + '\n';
}

/**
 * Scaffolds Forgejo-first CI workflow files, failing closed (exit 2) if targets exist without force.
 */
export async function runCiInit({
  repoRoot = '.',
  platform = null,
  profile = 'fast',
  force = false,
} = {}) {
  const root = resolve(repoRoot);
  if (platform !== null && platform !== undefined && !VALID_PLATFORMS.has(platform)) {
    throw new CiInitError(`Invalid --platform "${platform}": expected forgejo, github, or both`);
  }
  if (!VALID_PROFILES.has(profile)) {
    throw new CiInitError(`Invalid --profile "${profile}": expected fast, deep, or forensics`);
  }

  const resolvedPlatforms =
    platform === 'both'
      ? ['forgejo', 'github']
      : [platform || detectCiPlatform(root)];

  const targets = resolvedPlatforms.map((plat) => ({
    platform: plat,
    relPath: plat === 'forgejo' ? '.forgejo/workflows/kaira-audit.yml' : '.github/workflows/kaira-audit.yml',
    absPath:
      plat === 'forgejo'
        ? join(root, '.forgejo', 'workflows', 'kaira-audit.yml')
        : join(root, '.github', 'workflows', 'kaira-audit.yml'),
  }));

  if (!force) {
    for (const target of targets) {
      if (fs.existsSync(target.absPath)) {
        throw new CiInitError(
          `Workflow file already exists at ${target.relPath}; pass --force to overwrite`
        );
      }
    }
  }

  const written = [];
  for (const target of targets) {
    try {
      await assertNoSymlinkEscape(root, target.absPath);
    } catch (err) {
      throw new CiInitError(`Unsafe CI workflow target path ${target.relPath}: ${err.message}`);
    }
    const yaml = renderWorkflowYaml({ platform: target.platform, profile });
    await writeFileAtomic(target.absPath, yaml);
    written.push(target.absPath);
  }

  return {
    platform: platform || resolvedPlatforms[0],
    platforms: resolvedPlatforms,
    profile,
    written,
  };
}
