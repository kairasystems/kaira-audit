import { CONFIG_JSON_LIMITS, parseJsonSafe } from '../json-safety.mjs';
import { isTestFile } from './parsers.mjs';

const VALID_ARCHETYPES = new Set(['cli', 'web-frontend', 'backend-service', 'library']);

const FRONTEND_DEPS = [
  'react', 'preact', 'vue', 'svelte', 'next', 'nuxt', 'vite', '@angular/core', 'solid-js', 'astro',
];
const BACKEND_DEPS = [
  'express', 'fastify', 'koa', 'hono', '@nestjs/core', 'restify', 'polka',
];

function parseJsonSafeLocal(content) {
  if (!content) return null;
  try {
    return parseJsonSafe(content, { ...CONFIG_JSON_LIMITS, label: 'package.json' });
  } catch (err) {
    void err;
    return null;
  }
}

function detectFromScope(files) {
  const labels = new Set();
  const pkgFile = files.find((f) => /(^|\/)package\.json$/.test(f.path) && !f.path.includes('node_modules/'));
  const pkg = pkgFile ? parseJsonSafeLocal(pkgFile.content) : null;

  if (pkg) {
    const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}), ...(pkg.peerDependencies || {}) };
    if (pkg.bin && (typeof pkg.bin === 'string' || Object.keys(pkg.bin).length > 0)) {
      labels.add('cli');
    }
    if (FRONTEND_DEPS.some((d) => Object.prototype.hasOwnProperty.call(allDeps, d))) {
      labels.add('web-frontend');
    }
    if (BACKEND_DEPS.some((d) => Object.prototype.hasOwnProperty.call(allDeps, d))) {
      labels.add('backend-service');
    }
    if (pkg.exports || (pkg.main && !labels.has('web-frontend'))) {
      labels.add('library');
    }
  }

  for (const f of files) {
    const p = String(f.path || '').replace(/\\/g, '/').toLowerCase();
    if (isTestFile(p) || /(^|\/)fixtures\//.test(p)) continue;
    const content = f.content || '';

    if (/(^|\/)(cli|bin)\//.test(p) || content.startsWith('#!/usr/bin/env')) {
      labels.add('cli');
    }
    if (/\.(jsx|tsx|vue|svelte)$/.test(p)) {
      labels.add('web-frontend');
    }
    if (/(^|\/)(routes|controllers|api|endpoints|server)\//.test(p)) {
      labels.add('backend-service');
    }
    if (/(^|\/)cargo\.toml$/.test(p)) {
      if (/\[\[bin\]\]/.test(content)) labels.add('cli');
      if (/\[lib\]/.test(content)) labels.add('library');
      if (/\b(axum|actix-web|rocket|warp)\b/.test(content)) labels.add('backend-service');
    }
    if (/(^|\/)(pyproject\.toml|requirements\.txt)$/.test(p)) {
      if (/\[project\.scripts\]|\[tool\.poetry\.scripts\]/.test(content)) labels.add('cli');
      if (/\b(fastapi|flask|django|starlette|uvicorn)\b/i.test(content)) labels.add('backend-service');
      if (/\[build-system\]/.test(content) && !labels.has('cli')) labels.add('library');
    }
  }

  return Array.from(labels).sort((a, b) => a.localeCompare(b));
}

export function detectArchetypes(repoRoot, files, options = {}) {
  if (Array.isArray(options.archetypes) && options.archetypes.length > 0) {
    const normalized = Array.from(
      new Set(options.archetypes.map((a) => String(a).trim().toLowerCase()).filter((a) => VALID_ARCHETYPES.has(a)))
    ).sort((a, b) => a.localeCompare(b));
    return { archetypes: normalized, byPackage: {}, source: 'override' };
  }

  const normalizedFiles = (files || []).map((f) => ({
    ...f,
    path: String(f.path || '').replace(/\\/g, '/'),
  }));

  const rootPkgFiles = normalizedFiles.filter((f) => f.path === 'package.json');
  const rootPkg = rootPkgFiles.length > 0 ? parseJsonSafeLocal(rootPkgFiles[0].content) : null;
  const hasWorkspaces =
    Boolean(rootPkg && rootPkg.workspaces) ||
    normalizedFiles.some((f) => f.path === 'pnpm-workspace.yaml') ||
    normalizedFiles.some((f) => f.path === 'Cargo.toml' && /\[workspace\]/.test(f.content || ''));

  const byPackage = Object.create(null);
  if (hasWorkspaces) {
    const subManifests = normalizedFiles.filter(
      (f) => f.path.includes('/') && /(?:^|\/)(package\.json|Cargo\.toml|pyproject\.toml)$/.test(f.path)
    );
    const pkgRoots = Array.from(
      new Set(subManifests.map((f) => f.path.slice(0, f.path.lastIndexOf('/'))))
    ).sort((a, b) => a.localeCompare(b));

    for (const pkgRoot of pkgRoots) {
      const prefix = pkgRoot + '/';
      const scoped = normalizedFiles
        .filter((f) => f.path.startsWith(prefix))
        .map((f) => ({ ...f, path: f.path.slice(prefix.length) }));
      byPackage[pkgRoot] = detectFromScope(scoped);
    }
  }

  const rootLabels = detectFromScope(normalizedFiles);
  return {
    archetypes: rootLabels,
    byPackage,
    source: 'auto',
  };
}

export function resolveFileArchetypes(filePath, archetypeInfo) {
  if (!archetypeInfo) return [];
  const p = String(filePath || '').replace(/\\/g, '/');
  const byPackage = archetypeInfo.byPackage || {};
  const matchingRoots = Object.keys(byPackage)
    .filter((root) => p === root || p.startsWith(root + '/'))
    .sort((a, b) => b.length - a.length);
  if (matchingRoots.length > 0 && byPackage[matchingRoots[0]].length > 0) {
    return byPackage[matchingRoots[0]];
  }
  return archetypeInfo.archetypes || [];
}
