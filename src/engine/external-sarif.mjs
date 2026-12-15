import fs from 'node:fs';
import { join, resolve } from 'node:path';
import { pathIsInsideRoot } from './fs/atomic.mjs';
import { ARTIFACT_JSON_LIMITS, readJsonFileSafe } from './json-safety.mjs';
import { assertSecretSafePayload } from './redaction.mjs';

const MAX_EXTERNAL_SARIF_FILES = 32;
const SARIF_FILE_RE = /\.sarif(?:\.json)?$/i;

export function discoverExternalSarifFiles(reportsDir) {
  if (!reportsDir) return [];
  const root = resolve(reportsDir);
  let realRoot;
  try {
    const st = fs.lstatSync(root);
    if (st.isSymbolicLink() || !st.isDirectory()) return [];
    realRoot = fs.realpathSync(root);
  } catch (err) {
    void err;
    return [];
  }

  let entries;
  try {
    entries = fs.readdirSync(realRoot, { withFileTypes: true });
  } catch (err) {
    void err;
    return [];
  }

  const found = [];
  for (const entry of entries) {
    if (!entry.isFile() || entry.isSymbolicLink()) continue;
    if (!SARIF_FILE_RE.test(entry.name)) continue;
    const candidate = join(realRoot, entry.name);
    let realFile;
    try {
      const lst = fs.lstatSync(candidate);
      if (lst.isSymbolicLink() || !lst.isFile()) continue;
      realFile = fs.realpathSync(candidate);
    } catch (err) {
      void err;
      continue;
    }
    if (!pathIsInsideRoot(realRoot, realFile)) continue;
    found.push(realFile);
  }

  found.sort();
  return found.slice(0, MAX_EXTERNAL_SARIF_FILES);
}

export async function loadExternalSarifReports(reportsDir) {
  const files = discoverExternalSarifFiles(reportsDir);
  const runs = [];
  const findings = [];
  const loadedFiles = [];

  for (const filePath of files) {
    let parsed;
    try {
      parsed = await readJsonFileSafe(filePath, {
        ...ARTIFACT_JSON_LIMITS,
        label: filePath,
      });
    } catch (err) {
      void err;
      continue;
    }
    if (!parsed || parsed.version !== '2.1.0' || !Array.isArray(parsed.runs)) {
      continue;
    }
    assertSecretSafePayload(parsed, filePath);
    loadedFiles.push(filePath);
    for (const run of parsed.runs) {
      if (!run || typeof run !== 'object') continue;
      runs.push(run);
      const toolId = run?.tool?.driver?.properties?.kaira?.adapterId || run?.tool?.driver?.name || 'external-sarif';
      for (const res of run.results || []) {
        const fp = res?.partialFingerprints?.['kaira/v1'] || '';
        const uri = res?.locations?.[0]?.physicalLocation?.artifactLocation?.uri || '';
        findings.push({
          fingerprint: fp,
          adapterId: toolId,
          ruleId: res?.ruleId || 'unknown',
          path: uri,
          level: res?.level || 'warning',
          message: res?.message?.text || '',
          external: true,
        });
      }
    }
  }

  return { files: loadedFiles, runs, findings };
}

function summarizeSarifRuns(runs) {
  let total = 0;
  let errors = 0;
  let warnings = 0;
  let notes = 0;
  let suppressed = 0;
  for (const run of runs || []) {
    for (const res of run.results || []) {
      total += 1;
      if (Array.isArray(res.suppressions) && res.suppressions.length > 0) suppressed += 1;
      if (res.level === 'error') errors += 1;
      else if (res.level === 'warning') warnings += 1;
      else notes += 1;
    }
  }
  return { total, errors, warnings, notes, suppressed };
}

export async function mergeExternalSarifIntoBundle(bundle, reportsDir) {
  const ext = await loadExternalSarifReports(reportsDir);
  if (ext.runs.length === 0) return bundle;

  const mergedRuns = [...(bundle.sarif?.runs || []), ...ext.runs];
  const mergedSummary = {
    ...(bundle.manifest?.summary || {}),
    ...summarizeSarifRuns(mergedRuns),
  };

  return {
    ...bundle,
    sarif: {
      ...(bundle.sarif || { version: '2.1.0' }),
      runs: mergedRuns,
    },
    manifest: {
      ...(bundle.manifest || {}),
      summary: mergedSummary,
      externalReports: ext.files,
    },
  };
}
