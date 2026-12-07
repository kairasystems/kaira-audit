import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  PreWriteLeakGuardError,
  assertSecretSafePayload,
  isSecretFinding,
  redactFinding,
  scanWorkingTreeSecrets,
  scrubDeep,
  scrubString,
} from '../src/engine/redaction.mjs';
import { assignFingerprints } from '../src/engine/fingerprints.mjs';
import {
  BaselineConfigError,
  applyBaselineAndWaivers,
  buildBaselineDocument,
  evaluatePolicy,
  loadBaseline,
  loadWaivers,
} from '../src/engine/ratchet.mjs';

function makeSyntheticSecrets() {
  return {
    aws: 'AKIA' + 'IOSFODNN7EXAMPLE',
    github: 'ghp_' + 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8',
    stripe: 'sk_live_' + '0123456789abcdef0123456789',
    pem: '-----BEGIN RSA ' + 'PRIVATE KEY-----',
  };
}

test('scanWorkingTreeSecrets emits evidence-only findings with zero secret bytes, prefixes, or snippets', () => {
  const s = makeSyntheticSecrets();
  const files = [
    {
      path: 'src/config.js',
      content: [
        `export const AWS_KEY = "${s.aws}";`,
        `export const GH_TOKEN = "${s.github}";`,
        `export const STRIPE = "${s.stripe}";`,
        `export const KEY = "${s.pem}";`,
      ].join('\n'),
      functions: [],
    },
  ];

  const findings = scanWorkingTreeSecrets(files);
  assert.equal(findings.length, 4);
  const serialized = JSON.stringify(findings);
  for (const raw of Object.values(s)) {
    assert.equal(serialized.includes(raw), false, 'raw secret must never appear in findings');
    assert.equal(serialized.includes(raw.slice(0, 10)), false, 'secret prefix must never appear in findings');
  }
  for (const f of findings) {
    assert.equal(f.category, 'secret');
    assert.equal(f.in_head, true);
    assert.equal(f.snippet, null);
    assert.equal(f.level, 'error');
    assert.match(f.message, /\(content redacted\)$/);
  }
  assert.equal(findings[0].assignmentLhs, 'AWS_KEY');
});

test('redactFinding strips secret snippets/fixes and scrubs accidental secrets in non-secret snippets capped at 160 chars', () => {
  const s = makeSyntheticSecrets();
  const secretFinding = redactFinding({
    adapterId: 'semgrep',
    ruleId: 'secret/stripe-key',
    ruleName: 'Stripe Live Key',
    category: 'secret',
    level: 'error',
    path: 'src/pay.js',
    line: 12,
    message: `Leaked ${s.stripe}`,
    snippet: `const k = "${s.stripe}";`,
    fixes: [{ description: 'remove' }],
    contextRegion: { snippet: { text: s.stripe } },
  });
  assert.equal(isSecretFinding(secretFinding), true);
  assert.equal(secretFinding.snippet, null);
  assert.equal(secretFinding.fixes, undefined);
  assert.equal(secretFinding.contextRegion, undefined);
  assert.equal(secretFinding.message.includes(s.stripe), false);

  const longLine = 'const x = "' + s.github + '"; ' + 'a'.repeat(200);
  const nonSecret = redactFinding({
    adapterId: 'graph-ast',
    ruleId: 'graph-ast/dynamic-eval',
    category: 'security',
    level: 'warning',
    path: 'src/app.js',
    line: 5,
    message: `eval near ${s.aws}`,
    snippet: longLine,
  });
  assert.equal(nonSecret.message.includes(s.aws), false);
  assert.match(nonSecret.message, /\[REDACTED:aws-access-key\]/);
  assert.equal(nonSecret.snippet.includes(s.github), false);
  assert.ok(nonSecret.snippet.length <= 160);

  assert.equal(scrubString(`token=${s.stripe}`).includes(s.stripe), false);
  const deep = scrubDeep({ nested: [{ msg: s.aws }] });
  assert.equal(deep.nested[0].msg.includes(s.aws), false);
});

test('assertSecretSafePayload fails closed (exitCode 2) on retained secret snippet or leaked raw secret without printing secret', () => {
  const s = makeSyntheticSecrets();

  const badSarifWithSnippet = {
    version: '2.1.0',
    runs: [
      {
        results: [
          {
            ruleId: 'secret/aws-access-key',
            properties: { kaira: { category: 'secret' } },
            locations: [{ physicalLocation: { region: { startLine: 1, snippet: { text: 'oops' } } } }],
          },
        ],
      },
    ],
  };
  assert.throws(
    () => assertSecretSafePayload(badSarifWithSnippet, 'findings.sarif.json'),
    (err) => err instanceof PreWriteLeakGuardError && err.exitCode === 2
  );

  const badPayloadWithRawSecret = {
    summary: `raw leak ${s.github}`,
  };
  assert.throws(
    () => assertSecretSafePayload(badPayloadWithRawSecret, 'manifest.json'),
    (err) => err instanceof PreWriteLeakGuardError && err.exitCode === 2 && !err.message.includes(s.github)
  );
});

test('assignFingerprints survives line shifts and hashes zero secret bytes', () => {
  const f1 = assignFingerprints([
    {
      adapterId: 'graph-ast',
      ruleId: 'graph-ast/dynamic-eval',
      category: 'security',
      path: 'src/app.js',
      line: 10,
      enclosingSymbol: 'run',
      snippet: '  return   eval(x);  ',
    },
  ])[0];
  const f1Shifted = assignFingerprints([
    {
      adapterId: 'graph-ast',
      ruleId: 'graph-ast/dynamic-eval',
      category: 'security',
      path: 'src/app.js',
      line: 15,
      enclosingSymbol: 'run',
      snippet: 'return eval(x);',
    },
  ])[0];
  assert.equal(f1.fingerprint, f1Shifted.fingerprint);
  assert.equal(f1.fingerprint.length, 64);

  // Working-tree secret fingerprint must not depend on raw secret value or line number
  const secA = assignFingerprints([
    {
      adapterId: 'secrets',
      ruleId: 'secret/aws-access-key',
      category: 'secret',
      in_head: true,
      path: 'src/cfg.js',
      line: 4,
      enclosingSymbol: null,
      assignmentLhs: 'AWS_KEY',
    },
  ])[0];
  const secB = assignFingerprints([
    {
      adapterId: 'secrets',
      ruleId: 'secret/aws-access-key',
      category: 'secret',
      in_head: true,
      path: 'src/cfg.js',
      line: 9,
      enclosingSymbol: null,
      assignmentLhs: 'AWS_KEY',
    },
  ])[0];
  assert.equal(secA.fingerprint, secB.fingerprint);

  // Git-history secret hashes blob_oid
  const hist = assignFingerprints([
    {
      adapterId: 'git-forensics',
      ruleId: 'secret/aws-access-key',
      category: 'secret',
      in_head: false,
      blob_oid: 'abc123def456',
      path: 'src/old.js',
      line: 1,
    },
  ])[0];
  assert.equal(hist.fingerprint.length, 64);
  assert.notEqual(hist.fingerprint, secA.fingerprint);
});

test('baseline auto-load, ratchet-down, in_head secret refusal, and expiring waivers enforce ADR 0003', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'kaira-ratchet-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const findings = assignFingerprints([
    {
      adapterId: 'graph-ast',
      ruleId: 'graph-ast/sql-injection',
      category: 'security',
      level: 'error',
      path: 'src/db.js',
      line: 3,
      snippet: 'db.query(sql + id)',
    },
    {
      adapterId: 'secrets',
      ruleId: 'secret/aws-access-key',
      category: 'secret',
      level: 'error',
      in_head: true,
      path: 'src/cfg.js',
      line: 1,
      assignmentLhs: 'AWS_KEY',
    },
    {
      adapterId: 'git-forensics',
      ruleId: 'secret/github-token',
      category: 'secret',
      level: 'error',
      in_head: false,
      blob_oid: 'deadbeef',
      path: 'src/old.js',
      line: 1,
    },
  ]);

  // Write slim baseline containing only the SQL finding + a stale fixed finding
  await writeFile(
    join(dir, '.kaira-audit.baseline.json'),
    JSON.stringify({
      schemaVersion: 1,
      generatedAt: '2026-01-01T00:00:00.000Z',
      entries: [
        { fingerprint: findings[0].fingerprint, toolId: 'graph-ast', ruleId: findings[0].ruleId, uri: 'src/db.js', level: 'error' },
        { fingerprint: 'stale-fixed-fingerprint', toolId: 'graph-ast', ruleId: 'old', uri: 'src/old.js', level: 'error' },
      ],
    })
  );

  const baseline = await loadBaseline(dir);
  assert.ok(baseline.fingerprints.has(findings[0].fingerprint));

  // Wildcard waiver on secret must NOT waive secret; exact fingerprint waiver DOES waive it
  await writeFile(
    join(dir, '.kaira-audit.waivers.json'),
    JSON.stringify({
      schemaVersion: 1,
      waivers: [
        { ruleId: 'secret/aws-access-key', uri: 'src/**', reason: 'wildcard attempt', owner: '@dev', expires: '2099-01-01' },
      ],
    })
  );
  const wildcardWaivers = await loadWaivers(dir);
  const resWildcard = applyBaselineAndWaivers(findings, { baseline, waivers: wildcardWaivers, todayUtc: '2026-12-07' });
  assert.equal(resWildcard.findings[0].baselineState, 'unchanged');
  assert.equal(resWildcard.findings[1].suppressed, false, 'wildcard waiver must never waive a secret');

  // Ratchet-down baseline document excludes unwaived in_head: true secret, includes historical in_head: false secret, and prunes stale
  const nextBaseline = buildBaselineDocument(resWildcard.findings);
  assert.equal(nextBaseline.entries.some((e) => e.fingerprint === findings[0].fingerprint), true);
  assert.equal(nextBaseline.entries.some((e) => e.fingerprint === findings[1].fingerprint), false);
  assert.equal(nextBaseline.entries.some((e) => e.fingerprint === findings[2].fingerprint), true);
  assert.equal(nextBaseline.entries.some((e) => e.fingerprint === 'stale-fixed-fingerprint'), false);

  const policyUnwaived = evaluatePolicy(resWildcard.findings, { failOn: 'error', expiredWaivers: resWildcard.expiredWaivers });
  assert.equal(policyUnwaived.exitCode, 1);

  // Exact fingerprint waiver with future date suppresses in_head secret; expired date reactivates and fails (exitCode 1)
  const activeWaivers = {
    waivers: [
      { fingerprint: findings[1].fingerprint, reason: 'rotating tomorrow', owner: '@sec', expires: '2026-12-31' },
      { fingerprint: findings[2].fingerprint, reason: 'historical rotated', owner: '@sec', expires: '2026-12-31' },
    ],
  };
  const resActive = applyBaselineAndWaivers(findings, { baseline, waivers: activeWaivers, todayUtc: '2026-12-07' });
  assert.equal(resActive.findings[1].suppressed, true);
  assert.equal(evaluatePolicy(resActive.findings, { failOn: 'error', expiredWaivers: resActive.expiredWaivers }).exitCode, 0);

  const resExpired = applyBaselineAndWaivers(findings, { baseline, waivers: activeWaivers, todayUtc: '2027-01-02' });
  assert.equal(resExpired.findings[1].suppressed, false);
  assert.ok(resExpired.expiredWaivers.length >= 1);
  assert.equal(evaluatePolicy(resExpired.findings, { failOn: 'error', expiredWaivers: resExpired.expiredWaivers }).exitCode, 1);

  // Corrupt baseline JSON fails closed with exitCode 2
  await writeFile(join(dir, 'corrupt.json'), '{bad json');
  await assert.rejects(
    loadBaseline(dir, { baselinePath: join(dir, 'corrupt.json') }),
    (err) => err instanceof BaselineConfigError && err.exitCode === 2
  );
});
