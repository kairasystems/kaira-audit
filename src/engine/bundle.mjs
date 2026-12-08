import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { writeFileAtomic } from './fs/atomic.mjs';
import { assertSafeIdentifier } from './json-safety.mjs';
import { assertValidCoverageLedger } from './ledger-validator.mjs';
import { assertSecretSafePayload, scrubDeep } from './redaction.mjs';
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

export async function writeAuditBundle(outDir, { sarifLog, graph, coverageLedger = null, manifestMeta = {} }) {
  if (manifestMeta.repo) {
    assertSafeIdentifier(String(manifestMeta.repo), 'manifestMeta.repo');
  }
  const sanitizedGraph = {
    ...graph,
    files: (graph?.files || []).map((f) => ({ ...f, content: null })),
  };

  // Fail-closed pre-write leak & schema guard BEFORE creating directory or touching disk
  assertSecretSafePayload(sarifLog, 'findings.sarif.json');
  assertSecretSafePayload(sanitizedGraph, 'graph.json');
  if (coverageLedger !== null && coverageLedger !== undefined) {
    assertValidCoverageLedger(coverageLedger, 'coverage-ledger.json');
  }

  const sarifText = JSON.stringify(sarifLog, null, 2) + '\n';
  const graphText = JSON.stringify(sanitizedGraph, null, 2) + '\n';
  const ledgerText =
    coverageLedger !== null && coverageLedger !== undefined
      ? JSON.stringify(coverageLedger, null, 2) + '\n'
      : null;

  const artifacts = {
    sarif: { path: 'findings.sarif.json', sha256: sha256(sarifText) },
    graph: { path: 'graph.json', sha256: sha256(graphText) },
  };
  const summary = summarizeSarif(sarifLog);
  if (ledgerText !== null) {
    artifacts.coverageLedger = { path: 'coverage-ledger.json', sha256: sha256(ledgerText) };
    summary.coverage = { ...coverageLedger.summary };
  }

  const manifest = {
    schemaVersion: BUNDLE_SCHEMA_VERSION,
    toolVersion: manifestMeta.toolVersion || '1.0.0',
    generatedAt: manifestMeta.generatedAt || new Date().toISOString(),
    repo: manifestMeta.repo || '',
    profile: manifestMeta.profile || 'fast',
    baselineRef: manifestMeta.baselineRef || null,
    partialHistory: Boolean(manifestMeta.partialHistory),
    priorityModel: PRIORITY_MODEL,
    priorityLabel: PRIORITY_TRANSPARENCY_LABEL,
    artifacts,
    summary,
  };

  const safeManifest = scrubDeep(manifest);
  assertSecretSafePayload(safeManifest, 'manifest.json');
  const manifestText = JSON.stringify(safeManifest, null, 2) + '\n';

  const sarifPath = join(outDir, 'findings.sarif.json');
  const graphPath = join(outDir, 'graph.json');
  const manifestPath = join(outDir, 'manifest.json');
  const ledgerPath = join(outDir, 'coverage-ledger.json');

  await writeFileAtomic(sarifPath, sarifText);
  await writeFileAtomic(graphPath, graphText);
  if (ledgerText !== null) {
    await writeFileAtomic(ledgerPath, ledgerText);
  }
  await writeFileAtomic(manifestPath, manifestText);

  return {
    outDir,
    files: {
      manifest: manifestPath,
      sarif: sarifPath,
      graph: graphPath,
      ...(ledgerText !== null ? { coverageLedger: ledgerPath } : {}),
    },
    manifest: safeManifest,
  };
}
