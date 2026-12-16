import fs from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { pathIsInsideRoot } from './fs/atomic.mjs';
import { ARTIFACT_JSON_LIMITS, readJsonFileSafe } from './json-safety.mjs';
import { assertSecretSafePayload } from './redaction.mjs';

const MAX_EXTERNAL_SARIF_FILES = 32;
const SARIF_FILE_RE = /\.sarif(?:\.json)?$/i;

export function discoverExternalSarifFiles(reportsDir, { strict = false } = {}) {
  if (!reportsDir) return [];
  const root = resolve(reportsDir);
  let realRoot;
  try {
    const st = fs.lstatSync(root);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      if (strict) throw new Error(`Reports path is not a regular directory: ${reportsDir}`);
      return [];
    }
    realRoot = fs.realpathSync(root);
  } catch (err) {
    if (!strict && err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) return [];
    throw err;
  }

  let entries;
  try {
    entries = fs.readdirSync(realRoot, { withFileTypes: true });
  } catch (err) {
    if (!strict && err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) return [];
    throw err;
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
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) continue;
      throw err;
    }
    if (!pathIsInsideRoot(realRoot, realFile)) continue;
    found.push(realFile);
  }

  found.sort();
  return found.slice(0, MAX_EXTERNAL_SARIF_FILES);
}

export async function loadExternalSarifReports(reportsDir, { strict = false } = {}) {
  const files = discoverExternalSarifFiles(reportsDir, { strict });
  const runs = [];
  const findings = [];
  const loadedFiles = [];
  const errors = [];

  for (const filePath of files) {
    let parsed;
    try {
      parsed = await readJsonFileSafe(filePath, {
        ...ARTIFACT_JSON_LIMITS,
        label: filePath,
      });
    } catch (err) {
      errors.push({ file: basename(filePath), message: err.message });
      if (strict) throw err;
      continue;
    }
    if (!parsed || parsed.version !== '2.1.0' || !Array.isArray(parsed.runs)) {
      const msg = `Invalid SARIF 2.1.0 file: ${basename(filePath)}`;
      errors.push({ file: basename(filePath), message: msg });
      if (strict) throw new Error(msg);
      continue;
    }
    assertSecretSafePayload(parsed, filePath);
    loadedFiles.push(basename(filePath));
    for (const run of parsed.runs) {
      if (!run || typeof run !== 'object') continue;
      runs.push(run);
      const toolId = run?.tool?.driver?.properties?.kaira?.adapterId || run?.tool?.driver?.name || 'external-sarif';
      for (const res of run.results || []) {
        const fp = res?.partialFingerprints?.['kaira/v1'] || '';
        const uri = res?.locations?.[0]?.physicalLocation?.artifactLocation?.uri || '';
        const kairaMeta = res?.properties?.kaira || {};
        const suppressed = Array.isArray(res?.suppressions) && res.suppressions.length > 0;
        findings.push({
          fingerprint: fp,
          adapterId: toolId,
          ruleId: res?.ruleId || 'unknown',
          path: uri,
          level: res?.level || 'warning',
          message: res?.message?.text || '',
          category: typeof kairaMeta.category === 'string' ? kairaMeta.category : undefined,
          in_head: Boolean(kairaMeta.in_head),
          advisory: Boolean(kairaMeta.advisory),
          suppressed,
          external: true,
        });
      }
    }
  }

  return { files: loadedFiles, runs, findings, errors };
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

export async function mergeExternalSarifIntoBundle(bundle, reportsDir, { strict = false } = {}) {
  const ext = await loadExternalSarifReports(reportsDir, { strict });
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
