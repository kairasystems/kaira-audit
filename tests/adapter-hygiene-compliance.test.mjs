import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import {
  PreWriteLeakGuardError,
  assertSecretSafePayload,
  buildBaselineDocument,
  buildSarifLog,
  evaluatePolicy,
  hygieneComplianceAdapter,
  isPiiFinding,
  isSecretFinding,
  isValidIban,
  isValidLuhn,
  redactFinding,
  runAudit,
  scanHygieneCompliance,
  selectAdapters,
} from '../src/engine/index.mjs';
import { scrubPiiString } from '../src/engine/adapters/hygiene-compliance.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');

function makeSyntheticPii() {
  return {
    email: ['alice.person', 'private-domain.org'].join('@'),
    placeholderEmail: ['dev', 'example.com'].join('@'),
    noreplyEmail: ['12345+bot', 'users.noreply.github.com'].join('@'),
    validIban: ['DE89', '3704', '0044', '0532', '0130', '00'].join(''),
    invalidIban: ['DE00', '3704', '0044', '0532', '0130', '00'].join(''),
    ssn: ['123', '45', '6789'].join('-'),
    validCard: ['4532', '0151', '1283', '0366'].join(''),
    invalidCard: ['4532', '0151', '1283', '0367'].join(''),
  };
}

test('isPiiFinding, redactFinding, buildSarifLog, and assertSecretSafePayload enforce zero-snippet evidence-only PII contract', () => {
  const pii = makeSyntheticPii();

  const rawFinding = {
    adapterId: 'hygiene-compliance',
    ruleId: 'pii/personal-email',
    ruleName: 'Personal Email Address',
    category: 'pii',
    level: 'warning',
    path: 'src/users.js',
    line: 4,
    column: 12,
    assignmentLhs: 'CONTACT_EMAIL',
    message: `Raw email ${pii.email}`,
    snippet: `const CONTACT_EMAIL = "${pii.email}";`,
    fixes: [{ description: 'remove' }],
    contextRegion: { snippet: { text: pii.email } },
    rawMatch: pii.email,
  };

  assert.equal(isPiiFinding(rawFinding), true);
  assert.equal(isSecretFinding(rawFinding), false);

  const redacted = redactFinding(rawFinding);
  assert.equal(redacted.category, 'pii');
  assert.equal(redacted.snippet, null);
  assert.equal(redacted.assignmentLhs, 'CONTACT_EMAIL');
  assert.equal(redacted.fixes, undefined);
  assert.equal(redacted.contextRegion, undefined);
  assert.equal(redacted.rawMatch, undefined);
  assert.equal(redacted.message.includes(pii.email), false);
  assert.match(redacted.message, /\(content redacted\)$/);

  const sarif = buildSarifLog({
    runs: [{ adapterId: 'hygiene-compliance', executionSuccessful: true, findings: [redacted] }],
  });
  const serialized = JSON.stringify(sarif);
  assert.equal(serialized.includes(pii.email), false);
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.region.snippet, undefined);

  assert.throws(
    () =>
      assertSecretSafePayload(
        {
          runs: [
            {
              results: [
                {
                  ruleId: 'pii/personal-email',
                  properties: { kaira: { category: 'pii' } },
                  locations: [{ physicalLocation: { artifactLocation: { uri: 'a.js' }, region: { startLine: 1, snippet: { text: 'leak' } } } }],
                },
              ],
            },
          ],
        },
        'pii-test'
      ),
    (err) => err instanceof PreWriteLeakGuardError && err.exitCode === 2
  );
});

test('isValidIban, isValidLuhn, and scanHygieneCompliance detect PII and SPDX/attribution issues with zero raw PII bytes', () => {
  const pii = makeSyntheticPii();

  assert.equal(isValidIban(pii.validIban), true);
  assert.equal(isValidIban(pii.invalidIban), false);
  assert.equal(isValidLuhn(pii.validCard), true);
  assert.equal(isValidLuhn(pii.invalidCard), false);

  const findings = scanHygieneCompliance([
    {
      path: 'src/customer.js',
      content: [
        `const CONTACT = "${pii.email}";`,
        `const IGNORED_1 = "${pii.placeholderEmail}";`,
        `const IGNORED_2 = "${pii.noreplyEmail}";`,
        `const IBAN_OK = "${pii.validIban}";`,
        `const IBAN_BAD = "${pii.invalidIban}";`,
        `const TAX_ID = "${pii.ssn}";`,
        `const CARD_OK = "${pii.validCard}";`,
        `const CARD_BAD = "${pii.invalidCard}";`,
      ].join('\n'),
    },
    {
      path: 'package.json',
      content: JSON.stringify({ name: 'demo', version: '1.0.0', license: 'INVALID-LICENSE-XYZ' }),
    },
    {
      path: 'vendor/manifest.json',
      content: '{"version":1,"assets":[]}',
    },
  ]);

  const serialized = JSON.stringify(findings);
  for (const val of [pii.email, pii.validIban, pii.ssn, pii.validCard]) {
    assert.equal(serialized.includes(val), false, `raw PII must never appear in findings: ${val}`);
  }

  const ruleIds = new Set(findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('pii/personal-email'));
  assert.ok(ruleIds.has('pii/iban'));
  assert.ok(ruleIds.has('pii/ssn'));
  assert.ok(ruleIds.has('pii/payment-card'));
  assert.ok(ruleIds.has('compliance/spdx-license'));
  assert.ok(ruleIds.has('compliance/missing-license-file'));
  assert.ok(ruleIds.has('compliance/missing-third-party-notices'));

  assert.equal(findings.filter((f) => f.ruleId === 'pii/personal-email').length, 1);
  assert.equal(findings.filter((f) => f.ruleId === 'pii/iban').length, 1);
  assert.equal(findings.filter((f) => f.ruleId === 'pii/payment-card').length, 1);

  for (const f of findings) {
    assert.equal(f.level, 'warning');
    if (f.category === 'pii') {
      assert.equal(f.snippet, null);
    }
  }
});

test('category: "pii" findings can be ratcheted in .kaira-audit.baseline.json while in_head secrets stay non-baselineable', () => {
  const piiFinding = redactFinding({
    adapterId: 'hygiene-compliance',
    ruleId: 'pii/ssn',
    ruleName: 'US Social Security Number',
    category: 'pii',
    level: 'warning',
    path: 'src/hr.js',
    line: 2,
    fingerprint: 'fp-pii-1',
    snippet: null,
  });
  const secretFinding = redactFinding({
    adapterId: 'secrets',
    ruleId: 'secret/aws-access-key',
    ruleName: 'AWS Access Key ID',
    category: 'secret',
    level: 'error',
    path: 'src/aws.js',
    line: 1,
    in_head: true,
    fingerprint: 'fp-sec-1',
    snippet: null,
  });

  const baselineDoc = buildBaselineDocument([piiFinding, secretFinding]);
  assert.equal(baselineDoc.entries.length, 1);
  assert.equal(baselineDoc.entries[0].fingerprint, 'fp-pii-1');

  const unchangedPii = { ...piiFinding, baselineState: 'unchanged', suppressed: false };
  const policyPass = evaluatePolicy([unchangedPii], { failOn: 'warning' });
  assert.equal(policyPass.exitCode, 0);

  const policyFailSecret = evaluatePolicy([unchangedPii, { ...secretFinding, baselineState: 'unchanged', suppressed: false }], {
    failOn: 'error',
  });
  assert.equal(policyFailSecret.exitCode, 1);
  assert.equal(policyFailSecret.unwaivedInHeadSecrets.length, 1);
});

test('hygieneComplianceAdapter runs in deep profile and emits zero findings on kaira-audit repo', async (t) => {
  const deep = selectAdapters({ profile: 'deep' });
  assert.ok(deep.selected.includes('hygiene-compliance'));
  const fast = selectAdapters({ profile: 'fast' });
  assert.equal(fast.selected.includes('hygiene-compliance'), false);
  const fastWith = selectAdapters({ profile: 'fast', withAdapters: ['hygiene-compliance'] });
  assert.ok(fastWith.selected.includes('hygiene-compliance'));

  assert.equal(hygieneComplianceAdapter.id, 'hygiene-compliance');

  const outDir = await mkdtemp(join(tmpdir(), 'kaira-hygiene-self-'));
  t.after(() => rm(outDir, { recursive: true, force: true }));

  const res = await runAudit({
    repoRoot,
    outDir,
    profile: 'fast',
    withAdapters: ['hygiene-compliance'],
    skipAdapters: ['ast-grep', 'ruff'],
  });
  assert.equal(res.exitCode, 0);
  const run = res.sarifLog.runs.find((r) => r.tool.driver.properties.kaira.adapterId === 'hygiene-compliance');
  assert.ok(run, 'expected hygiene-compliance SARIF run');
  assert.equal(run.results.length, 0, `unexpected findings on self-scan: ${JSON.stringify(run.results)}`);
});

test('hygieneComplianceAdapter.run detects vendor/ on disk and flags missing THIRD_PARTY_NOTICES.md', async (t) => {
  const repo = await mkdtemp(join(tmpdir(), 'kaira-hygiene-vendor-'));
  t.after(() => rm(repo, { recursive: true, force: true }));
  await mkdir(join(repo, 'vendor'), { recursive: true });
  await writeFile(join(repo, 'vendor', 'lib.js'), 'export const v = 1;\n', 'utf8');
  await writeFile(join(repo, 'package.json'), JSON.stringify({ name: 'demo', license: 'MIT' }), 'utf8');
  await writeFile(join(repo, 'LICENSE'), 'MIT License\n', 'utf8');

  const res = await hygieneComplianceAdapter.run({ repoRoot: repo });
  assert.ok(
    res.findings.some((f) => f.ruleId === 'compliance/missing-third-party-notices'),
    `expected missing-third-party-notices, got: ${JSON.stringify(res.findings)}`
  );
});

test('scanHygieneCompliance validates Cargo.toml/pyproject.toml SPDX and flags LICENSE mismatch', () => {
  const mismatchFindings = scanHygieneCompliance([
    { path: 'package.json', content: JSON.stringify({ name: 'demo', license: 'Apache-2.0' }) },
    { path: 'Cargo.toml', content: '[package]\nname = "demo"\nlicense = "BOGUS-SPDX"\n' },
    { path: 'pyproject.toml', content: '[project]\nname = "demo"\nversion = "0.1.0"\n' },
    { path: 'LICENSE', content: 'MIT License\nPermission is hereby granted, free of charge, to any person...\n' },
  ]);
  assert.ok(mismatchFindings.some((f) => f.ruleId === 'compliance/license-mismatch' && f.path === 'package.json'));
  assert.ok(mismatchFindings.some((f) => f.ruleId === 'compliance/spdx-license' && f.path === 'Cargo.toml'));
  assert.ok(mismatchFindings.some((f) => f.ruleId === 'compliance/spdx-license' && f.path === 'pyproject.toml'));

  const matchingFindings = scanHygieneCompliance([
    { path: 'package.json', content: JSON.stringify({ name: 'demo', license: 'MIT' }) },
    { path: 'LICENSE', content: 'MIT License\nPermission is hereby granted, free of charge, to any person...\n' },
  ]);
  assert.equal(matchingFindings.length, 0);
});

test('grouped IBAN with spaces is detected by scanHygieneCompliance and scrubbed by scrubPiiString', () => {
  const groupedIban = ['DE89', '3704', '0044', '0532', '0130', '00'].join(' ');
  const findings = scanHygieneCompliance([
    { path: 'src/payout.js', content: `export const acct = "${groupedIban}";\n` },
  ]);
  assert.ok(findings.some((f) => f.ruleId === 'pii/iban'));
  const scrubbed = scrubPiiString(`iban=${groupedIban}`);
  assert.equal(scrubbed.includes('3704'), false);
  assert.equal(scrubbed.includes('[REDACTED:pii/iban]'), true);
});
