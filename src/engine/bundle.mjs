import { createHash } from 'node:crypto';
import { mkdir, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { assertSecretSafePayload } from './redaction.mjs';
import { PRIORITY_MODEL, PRIORITY_TRANSPARENCY_LABEL } from './scoring.mjs';

export const BUNDLE_SCHEMA_VERSION = 1;

function sha256(str) {
  return createHash('sha256').update(str, 'utf8').digest('hex');
}

function summarizeSarif(sarifLog) {
  let total = 0;
  let errors = 0;
  let warnings = 0;
  let notes = 0;
  let suppressed = 0;

  for (const run of sarifLog.runs || []) {
    for (const res of run.results || []) {
      total += 1;
      if (Array.isArray(res.suppressions) && res.suppressions.length > 0) {
        suppressed += 1;
      }
      if (res.level === 'error') errors += 1;
      else if (res.level === 'warning') warnings += 1;
      else notes += 1;
    }
  }
  return { total, errors, warnings, notes, suppressed };
}

async function writeAtomic(targetPath, content) {
  const tmpPath = `${targetPath}.${process.pid}.${Date.now()}.tmp`;
  await writeFile(tmpPath, content, 'utf8');
  await rename(tmpPath, targetPath);
}

export async function writeAuditBundle(outDir, { sarifLog, graph, manifestMeta = {} }) {
  const sanitizedGraph = {
    ...graph,
    files: (graph?.files || []).map((f) => ({ ...f, content: null })),
  };

  // Fail-closed pre-write leak guard BEFORE creating directory or touching disk
  assertSecretSafePayload(sarifLog, 'findings.sarif.json');
  assertSecretSafePayload(sanitizedGraph, 'graph.json');

  const sarifText = JSON.stringify(sarifLog, null, 2) + '\n';
  const graphText = JSON.stringify(sanitizedGraph, null, 2) + '\n';

  const manifest = {
    schemaVersion: BUNDLE_SCHEMA_VERSION,
    toolVersion: manifestMeta.toolVersion || '0.1.0',
    generatedAt: manifestMeta.generatedAt || new Date().toISOString(),
    repo: manifestMeta.repo || '',
    profile: manifestMeta.profile || 'fast',
    baselineRef: manifestMeta.baselineRef || null,
    partialHistory: Boolean(manifestMeta.partialHistory),
    priorityModel: PRIORITY_MODEL,
    priorityLabel: PRIORITY_TRANSPARENCY_LABEL,
    artifacts: {
      sarif: { path: 'findings.sarif.json', sha256: sha256(sarifText) },
      graph: { path: 'graph.json', sha256: sha256(graphText) },
    },
    summary: summarizeSarif(sarifLog),
  };

  assertSecretSafePayload(manifest, 'manifest.json');
  const manifestText = JSON.stringify(manifest, null, 2) + '\n';

  await mkdir(outDir, { recursive: true });
  const sarifPath = join(outDir, 'findings.sarif.json');
  const graphPath = join(outDir, 'graph.json');
  const manifestPath = join(outDir, 'manifest.json');

  await writeAtomic(sarifPath, sarifText);
  await writeAtomic(graphPath, graphText);
  await writeAtomic(manifestPath, manifestText);

  return {
    outDir,
    files: {
      manifest: manifestPath,
      sarif: sarifPath,
      graph: graphPath,
    },
    manifest,
  };
}
