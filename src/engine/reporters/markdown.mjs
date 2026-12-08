import { writeFileAtomic } from '../fs/atomic.mjs';
import { escapeDiagnosticText } from '../json-safety.mjs';
import { assertSecretSafePayload } from '../redaction.mjs';
import { PRIORITY_TRANSPARENCY_LABEL } from '../scoring.mjs';

const MAX_TABLE_ROWS = 100;

function escapeMarkdownCell(value) {
  return escapeDiagnosticText(String(value ?? ''))
    .replace(/[\r\n]+/g, ' ')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '\\`')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .trim();
}

function collectReportFindings(sarifLog) {
  const rows = [];
  for (const run of sarifLog?.runs || []) {
    const adapterId = run?.tool?.driver?.properties?.kaira?.adapterId || run?.tool?.driver?.name || 'unknown';
    for (const res of run?.results || []) {
      const pl = res?.locations?.[0]?.physicalLocation;
      const uri = pl?.artifactLocation?.uri || '';
      const line = pl?.region?.startLine || 1;
      const kaira = res?.properties?.kaira || {};
      const suppressed = Array.isArray(res?.suppressions) && res.suppressions.length > 0;
      rows.push({
        adapterId,
        ruleId: res?.ruleId || 'unknown',
        level: res?.level || 'warning',
        location: uri ? `${uri}:${line}` : String(line),
        priorityScore: typeof kaira.priorityScore === 'number' ? kaira.priorityScore : 0,
        priorityTier: kaira.priorityTier || 'low',
        suppressed,
        message: res?.message?.text || '',
      });
    }
  }
  rows.sort((a, b) => b.priorityScore - a.priorityScore || a.ruleId.localeCompare(b.ruleId));
  return rows;
}

/**
 * Renders a Markdown summary report exclusively from post-redaction bundle objects.
 */
export function renderMarkdownReport({ sarifLog, manifest, coverageLedger = null } = {}) {
  assertSecretSafePayload({ sarifLog, manifest, coverageLedger }, 'report.md input');

  const repoName = escapeDiagnosticText(manifest?.repo || 'repository');
  const profile = escapeDiagnosticText(manifest?.profile || 'fast');
  const toolVersion = escapeDiagnosticText(manifest?.toolVersion || '0.1.0');
  const generatedAt = escapeDiagnosticText(manifest?.generatedAt || '');
  const summary = manifest?.summary || { total: 0, errors: 0, warnings: 0, notes: 0, suppressed: 0 };
  const coverage = coverageLedger?.summary || summary.coverage || null;

  const lines = [
    `# Kaira Audit Report (${repoName})`,
    '',
    `- **Profile:** \`${profile}\``,
    `- **Tool Version:** \`${toolVersion}\``,
    ...(generatedAt ? [`- **Generated At:** \`${generatedAt}\``] : []),
    `- **Findings:** total=${summary.total}, errors=${summary.errors}, warnings=${summary.warnings}, notes=${summary.notes}, suppressed=${summary.suppressed}`,
    `- **Priority Model:** ${escapeDiagnosticText(PRIORITY_TRANSPARENCY_LABEL)}`,
  ];

  if (coverage) {
    lines.push(
      `- **Coverage Ledger (${escapeDiagnosticText(coverageLedger?.completeness || 'partial')}):** total=${coverage.total}, covered=${coverage.covered}, candidate=${coverage.candidate}, planned=${coverage.planned}, blocked=${coverage.blocked}, not_applicable=${coverage.not_applicable}`
    );
  }

  const rows = collectReportFindings(sarifLog);
  lines.push('');
  if (rows.length === 0) {
    lines.push('No findings reported.');
  } else {
    lines.push('## Findings', '');
    lines.push('| Level | Rule | Location | Priority | Status | Message |');
    lines.push('|---|---|---|---|---|---|');
    const shown = rows.slice(0, MAX_TABLE_ROWS);
    for (const row of shown) {
      const status = row.suppressed ? 'suppressed' : 'active';
      lines.push(
        `| ${escapeMarkdownCell(row.level)} | \`${escapeMarkdownCell(row.ruleId)}\` | \`${escapeMarkdownCell(row.location)}\` | ${row.priorityScore} (${escapeMarkdownCell(row.priorityTier)}) | ${status} | ${escapeMarkdownCell(row.message)} |`
      );
    }
    if (rows.length > MAX_TABLE_ROWS) {
      lines.push('', `_Showing top ${MAX_TABLE_ROWS} of ${rows.length} findings._`);
    }
  }

  const markdown = lines.join('\n') + '\n';
  assertSecretSafePayload(markdown, 'report.md');
  return markdown;
}

/**
 * Renders and atomically writes a leak-checked Markdown report.
 */
export async function writeMarkdownReport(filePath, reportInput) {
  const markdown = renderMarkdownReport(reportInput);
  await writeFileAtomic(filePath, markdown);
  return filePath;
}
