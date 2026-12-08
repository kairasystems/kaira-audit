import { writeFileAtomic } from '../fs/atomic.mjs';
import { escapeDiagnosticText } from '../json-safety.mjs';
import { assertSecretSafePayload } from '../redaction.mjs';

/**
 * Escapes XML attribute/element text after control/directional code-point sanitization.
 */
export function escapeXml(value) {
  return escapeDiagnosticText(String(value ?? ''))
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

const LEVEL_RANK = { error: 3, warning: 2, note: 1 };

function isPolicyFailureResult(res, level, policy) {
  const kairaProps = res?.properties?.kaira;
  const isAdvisory = Boolean(kairaProps?.advisory);
  if (isAdvisory) {
    return Boolean(policy?.failOnConfirmedLlm && kairaProps?.verdict === 'confirmed');
  }
  if (!policy || !policy.failOn) {
    return level === 'error' || level === 'warning';
  }
  const failOn = String(policy.failOn).toLowerCase();
  if (failOn === 'none') return false;
  return (LEVEL_RANK[level] || 0) >= (LEVEL_RANK[failOn] || LEVEL_RANK.error);
}

/**
 * Renders a JUnit XML report exclusively from post-redaction SARIF and Manifest objects.
 */
export function renderJunitReport({ sarifLog, manifest, policy = null } = {}) {
  assertSecretSafePayload({ sarifLog, manifest }, 'junit.xml input');

  const runs = Array.isArray(sarifLog?.runs) ? sarifLog.runs : [];
  let totalTests = 0;
  let totalFailures = 0;
  let totalErrors = 0;
  let totalSkipped = 0;
  const suiteBlocks = [];

  for (const run of runs) {
    const adapterId = run?.tool?.driver?.properties?.kaira?.adapterId || run?.tool?.driver?.name || 'unknown';
    const suiteName = `kaira-audit/${adapterId}`;
    const results = Array.isArray(run?.results) ? run.results : [];
    const execOk = run?.invocations?.[0]?.executionSuccessful !== false;

    if (results.length === 0) {
      totalTests += 1;
      if (!execOk) totalErrors += 1;
      const body = execOk
        ? `    <testcase classname="${escapeXml(adapterId)}" name="${escapeXml(adapterId)}/clean" />`
        : [
            `    <testcase classname="${escapeXml(adapterId)}" name="${escapeXml(adapterId)}/execution">`,
            `      <error message="Adapter execution failed" type="execution_error" />`,
            '    </testcase>',
          ].join('\n');
      suiteBlocks.push(
        `  <testsuite name="${escapeXml(suiteName)}" tests="1" failures="0" errors="${execOk ? 0 : 1}" skipped="0">\n${body}\n  </testsuite>`
      );
      continue;
    }

    let suiteFailures = 0;
    let suiteErrors = 0;
    let suiteSkipped = 0;
    const cases = [];

    for (const res of results) {
      const ruleId = res?.ruleId || 'unknown';
      const level = res?.level || 'warning';
      const pl = res?.locations?.[0]?.physicalLocation;
      const uri = pl?.artifactLocation?.uri || 'unknown';
      const line = pl?.region?.startLine || 1;
      const msg = res?.message?.text || ruleId;
      const suppressed = Array.isArray(res?.suppressions) && res.suppressions.length > 0;
      const caseName = `${ruleId} (${uri}:${line})`;

      if (suppressed) {
        suiteSkipped += 1;
        const reason = res.suppressions[0]?.justification || 'suppressed';
        cases.push(
          `    <testcase classname="${escapeXml(adapterId)}" name="${escapeXml(caseName)}">\n      <skipped message="${escapeXml(reason)}" />\n    </testcase>`
        );
      } else if (isPolicyFailureResult(res, level, policy)) {
        suiteFailures += 1;
        cases.push(
          `    <testcase classname="${escapeXml(adapterId)}" name="${escapeXml(caseName)}">\n      <failure message="${escapeXml(msg)}" type="${escapeXml(level)}">${escapeXml(msg)}</failure>\n    </testcase>`
        );
      } else {
        cases.push(
          `    <testcase classname="${escapeXml(adapterId)}" name="${escapeXml(caseName)}">\n      <system-out>${escapeXml(msg)}</system-out>\n    </testcase>`
        );
      }
    }

    totalTests += results.length;
    totalFailures += suiteFailures;
    totalErrors += suiteErrors;
    totalSkipped += suiteSkipped;

    suiteBlocks.push(
      `  <testsuite name="${escapeXml(suiteName)}" tests="${results.length}" failures="${suiteFailures}" errors="${suiteErrors}" skipped="${suiteSkipped}">\n${cases.join('\n')}\n  </testsuite>`
    );
  }

  const expiredWaivers = Array.isArray(policy?.expiredWaivers) ? policy.expiredWaivers : [];
  if (expiredWaivers.length > 0) {
    const waiverCases = expiredWaivers.map((w) => {
      const fp = String(w?.fingerprint || 'unknown').slice(0, 16);
      const msg = `Expired waiver (${fp}) expired on ${w?.expires || 'unknown'}`;
      return `    <testcase classname="policy" name="${escapeXml(`expired-waiver (${fp})`)}">\n      <failure message="${escapeXml(msg)}" type="expired_waiver">${escapeXml(msg)}</failure>\n    </testcase>`;
    });
    totalTests += expiredWaivers.length;
    totalFailures += expiredWaivers.length;
    suiteBlocks.push(
      `  <testsuite name="kaira-audit/policy" tests="${expiredWaivers.length}" failures="${expiredWaivers.length}" errors="0" skipped="0">\n${waiverCases.join('\n')}\n  </testsuite>`
    );
  }

  const xml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuites name="kaira-audit" tests="${totalTests}" failures="${totalFailures}" errors="${totalErrors}" skipped="${totalSkipped}">`,
    ...suiteBlocks,
    '</testsuites>',
  ].join('\n') + '\n';

  assertSecretSafePayload(xml, 'junit.xml');
  return xml;
}

/**
 * Renders and atomically writes a leak-checked JUnit XML report.
 */
export async function writeJunitReport(filePath, reportInput) {
  const xml = renderJunitReport(reportInput);
  await writeFileAtomic(filePath, xml);
  return filePath;
}
