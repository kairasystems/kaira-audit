import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  LLM_CACHE_SCHEMA_VERSION,
  DEFAULT_CACHE_TTL_DAYS,
  computeLlmCacheKey,
  readLlmCache,
  writeLlmCache,
} from '../src/engine/llm-cache.mjs';
import { PreWriteLeakGuardError } from '../src/engine/redaction.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('llm-cache: computeLlmCacheKey is deterministic and sensitive to inputs', () => {
  const k1 = computeLlmCacheKey({
    preset: 'codex',
    promptTemplateHash: 'tmpl-v1',
    contextPacketHash: 'ctx-aaa',
  });
  const k2 = computeLlmCacheKey({
    preset: 'codex',
    promptTemplateHash: 'tmpl-v1',
    contextPacketHash: 'ctx-aaa',
  });
  const k3 = computeLlmCacheKey({
    preset: 'claude',
    promptTemplateHash: 'tmpl-v1',
    contextPacketHash: 'ctx-aaa',
  });

  assert.equal(LLM_CACHE_SCHEMA_VERSION, 1);
  assert.equal(DEFAULT_CACHE_TTL_DAYS, 7);
  assert.equal(k1, k2);
  assert.match(k1, /^[a-f0-9]{64}$/);
  assert.notEqual(k1, k3);
});

test('llm-cache: writeLlmCache + readLlmCache honors 7-day TTL hit and 8-day expired miss', () => {
  const cacheDir = makeTempDir('kaira-llm-cache-');
  try {
    const key = computeLlmCacheKey({
      preset: 'codex',
      promptTemplateHash: 'tmpl-v1',
      contextPacketHash: 'ctx-bbb',
    });
    const baseMs = Date.UTC(2026, 5, 1, 12, 0, 0);
    const payload = {
      findings: [
        {
          ruleId: 'llm/authz-gap',
          file: 'src/auth.mjs',
          line: 12,
          level: 'warning',
          message: 'Missing ownership check before mutating session state.',
          advisory: true,
        },
      ],
      llmMeta: { preset: 'codex', cached: false },
    };

    writeLlmCache(cacheDir, key, payload, { nowMs: baseMs });

    const hit = readLlmCache(cacheDir, key, {
      ttlDays: 7,
      nowMs: baseMs + 6 * 24 * 60 * 60 * 1000,
    });
    assert.ok(hit, 'expected cache hit within 7-day TTL');
    assert.equal(hit.findings.length, 1);
    assert.equal(hit.findings[0].ruleId, 'llm/authz-gap');

    const miss = readLlmCache(cacheDir, key, {
      ttlDays: 7,
      nowMs: baseMs + 8 * 24 * 60 * 60 * 1000,
    });
    assert.equal(miss, null, 'expected cache miss after 8 days');
  } finally {
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
});

test('llm-cache: writeLlmCache fails closed with PreWriteLeakGuardError on unredacted secret', () => {
  const cacheDir = makeTempDir('kaira-llm-cache-leak-');
  try {
    const key = computeLlmCacheKey({
      preset: 'codex',
      promptTemplateHash: 'tmpl-v1',
      contextPacketHash: 'ctx-leak',
    });
    const fakeAwsKey = 'AKIA' + 'IOSFODNN7EXAMPLE';
    const leakyPayload = {
      findings: [
        {
          ruleId: 'llm/general-advisory',
          file: 'src/config.mjs',
          line: 4,
          level: 'warning',
          message: `Found leaked credential ${fakeAwsKey} in handler`,
          advisory: true,
        },
      ],
    };

    assert.throws(
      () => writeLlmCache(cacheDir, key, leakyPayload),
      (err) => err instanceof PreWriteLeakGuardError && err.exitCode === 2
    );

    const files = fs.readdirSync(cacheDir);
    assert.equal(files.length, 0, 'expected zero files written when leak guard trips');
  } finally {
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
});

import {
  LLM_RULE_TAXONOMY,
  isPreSendDeniedPath,
  assembleScrubbedContextPacket,
  parseAndGroundLlmResponse,
  runSecondOpinionAdapter,
} from '../src/engine/adapters/second-opinion.mjs';

test('second-opinion: isPreSendDeniedPath blocks secrets, keys, and lockfiles', () => {
  const denied = [
    '.env',
    '.env.production',
    'config/.env.local',
    'certs/server.pem',
    'tls/private.key',
    'keystore.p12',
    'cert.pfx',
    '.ssh/id_rsa',
    '.ssh/id_ed25519',
    '.npmrc',
    '.netrc',
    'package-lock.json',
    'pnpm-lock.yaml',
    'yarn.lock',
    'Cargo.lock',
  ];
  for (const p of denied) {
    assert.equal(isPreSendDeniedPath(p), true, `expected ${p} to be denied`);
  }
  assert.equal(isPreSendDeniedPath('src/auth.mjs'), false);
  assert.equal(isPreSendDeniedPath('src/engine/runner.mjs'), false);
});

test('second-opinion: assembleScrubbedContextPacket scrubs secrets, skips denied paths, and enforces preset byte caps', () => {
  const repoDir = makeTempDir('kaira-llm-pkt-');
  try {
    const fakeAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, '.env'), `AWS_KEY=${fakeAws}\n`, 'utf8');
    fs.writeFileSync(
      path.join(repoDir, 'src', 'auth.mjs'),
      `export function check(token) {\n  const k = "${fakeAws}";\n  return token === k;\n}\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'big.mjs'),
      `// filler\n${'export const x = 1;\n'.repeat(1200)}`,
      'utf8'
    );

    const pktClaude = assembleScrubbedContextPacket({
      repoRoot: repoDir,
      preset: 'claude',
      topK: 5,
      files: [
        { path: '.env', loc: 1, riskScore: 99 },
        { path: 'src/auth.mjs', loc: 4, riskScore: 80 },
        { path: 'src/big.mjs', loc: 1201, riskScore: 50 },
      ],
      graphSummary: { totalFiles: 3, totalEdges: 1, hotFiles: ['src/auth.mjs'] },
    });

    assert.equal(pktClaude.sentFiles.has('.env'), false, '.env must be excluded');
    assert.equal(pktClaude.sentFiles.has('src/auth.mjs'), true);
    assert.ok(!pktClaude.text.includes(fakeAws), 'raw secret must be scrubbed');
    assert.ok(pktClaude.text.includes('[REDACTED:aws-access-key]'));
    assert.ok(Buffer.byteLength(pktClaude.text, 'utf8') <= 12 * 1024, 'claude packet must be <= 12 KiB');

    const pktCodex = assembleScrubbedContextPacket({
      repoRoot: repoDir,
      preset: 'codex',
      topK: 5,
      files: [
        { path: 'src/auth.mjs', loc: 4, riskScore: 80 },
        { path: 'src/big.mjs', loc: 1201, riskScore: 50 },
      ],
    });
    assert.ok(Buffer.byteLength(pktCodex.text, 'utf8') <= 64 * 1024, 'codex packet must be <= 64 KiB');
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('second-opinion: parseAndGroundLlmResponse grounds files/lines, caps level/count, and maps closed taxonomy', () => {
  const sentFiles = new Map([
    ['src/auth.mjs', { lineCount: 10 }],
    ['src/db.mjs', { lineCount: 25 }],
  ]);

  const rawItems = [
    // Valid finding with error -> must be capped at warning
    {
      ruleId: 'llm/authz-gap',
      file: 'src/auth.mjs',
      line: 5,
      level: 'error',
      confidence: 'high',
      message: 'Session check bypassed on fallback branch.',
      rationale: 'Fallback returns true without verifying role.',
      suggestedFix: 'Return false when session is missing.',
    },
    // Out-of-range line -> clamped to line 1, note, file-only
    {
      ruleId: 'llm/unknown-custom-rule',
      file: 'src/db.mjs',
      line: 999,
      level: 'warning',
      confidence: 'medium',
      message: 'Unbounded query limit.',
    },
    // Hallucinated file not in sent packet -> dropped
    {
      ruleId: 'llm/authz-gap',
      file: 'src/nonexistent.mjs',
      line: 2,
      level: 'warning',
      confidence: 'high',
      message: 'Hallucinated file.',
    },
    // Low confidence -> dropped
    {
      ruleId: 'llm/race-or-state',
      file: 'src/auth.mjs',
      line: 3,
      level: 'warning',
      confidence: 'low',
      message: 'Speculative race.',
    },
  ];

  // Add 25 more valid items to test 20-finding cap
  for (let i = 0; i < 25; i++) {
    rawItems.push({
      ruleId: 'llm/injection-or-boundary',
      file: 'src/db.mjs',
      line: 2,
      level: 'warning',
      confidence: 'high',
      message: `Advisory item ${i}`,
    });
  }

  const grounded = parseAndGroundLlmResponse(JSON.stringify({ findings: rawItems }), sentFiles, {
    minConfidence: 'medium',
    preset: 'codex',
  });

  assert.equal(grounded.ok, true);
  assert.equal(grounded.findings.length, 20, 'must cap at 20 findings');
  assert.ok(LLM_RULE_TAXONOMY.includes('llm/general-advisory'));

  const first = grounded.findings[0];
  assert.equal(first.ruleId, 'llm/authz-gap');
  assert.equal(first.level, 'warning', 'error must be hard-capped to warning');
  assert.equal(first.advisory, true);
  assert.equal(first.grounding, 'line');

  const second = grounded.findings[1];
  assert.equal(second.ruleId, 'llm/general-advisory', 'unknown rule must map to fallback');
  assert.equal(second.line, 1);
  assert.equal(second.level, 'note');
  assert.equal(second.grounding, 'file-only');
  assert.equal(second.advisory, true);
});

test('second-opinion: runSecondOpinionAdapter enforces isolated argv, caches hits, honors noCache, degrades on error, and rejects ultra', async () => {
  const repoDir = makeTempDir('kaira-llm-run-');
  const cacheDir = makeTempDir('kaira-llm-run-cache-');
  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'src', 'auth.mjs'),
      'export function verify(user) {\n  return Boolean(user && user.id);\n}\n',
      'utf8'
    );

    const calls = [];
    const mockRunner = async (cmd, args) => {
      calls.push({ cmd, args });
      const cwdIdx = args.indexOf('--cwd');
      assert.ok(cwdIdx >= 0, 'must pass --cwd');
      assert.notEqual(
        path.resolve(args[cwdIdx + 1]),
        path.resolve(repoDir),
        '--cwd must point to fresh empty temp dir, never repoRoot'
      );
      for (const forbidden of ['--allow-tools', '--file', '--base', '--uncommitted', '--commit', '--allow-ultra']) {
        assert.equal(args.includes(forbidden), false, `forbidden flag ${forbidden} must never be passed`);
      }
      assert.ok(args.includes('--preset'));
      assert.ok(args.includes('--prompt-file'));
      assert.ok(args.includes('--max-bytes'));
      assert.ok(args.includes('--timeout'));

      return {
        status: 0,
        stdout: JSON.stringify({
          findings: [
            {
              ruleId: 'llm/authz-gap',
              file: 'src/auth.mjs',
              line: 2,
              level: 'error',
              confidence: 'high',
              message: 'Verify user role in addition to user.id.',
            },
          ],
        }),
        stderr: '',
      };
    };

    const files = [{ path: 'src/auth.mjs', loc: 3, riskScore: 70 }];

    // 1. First run -> invokes commandRunner and caches
    const res1 = await runSecondOpinionAdapter({
      repoRoot: repoDir,
      files,
      preset: 'codex',
      cacheDir,
      llmBin: 'C:\\fake\\second-opinion.mjs',
      commandRunner: mockRunner,
    });
    assert.equal(res1.status, 'ok');
    assert.equal(res1.findings.length, 1);
    assert.equal(res1.findings[0].advisory, true);
    assert.equal(res1.findings[0].level, 'warning');
    assert.equal(calls.length, 1);

    // 2. Second run -> cache hit, commandRunner NOT called again
    const res2 = await runSecondOpinionAdapter({
      repoRoot: repoDir,
      files,
      preset: 'codex',
      cacheDir,
      llmBin: 'C:\\fake\\second-opinion.mjs',
      commandRunner: mockRunner,
    });
    assert.equal(res2.status, 'ok');
    assert.equal(res2.cached, true);
    assert.equal(res2.findings.length, 1);
    assert.equal(calls.length, 1);

    // 3. noCache: true -> bypasses cache, calls commandRunner again
    const res3 = await runSecondOpinionAdapter({
      repoRoot: repoDir,
      files,
      preset: 'codex',
      cacheDir,
      noCache: true,
      llmBin: 'C:\\fake\\second-opinion.mjs',
      commandRunner: mockRunner,
    });
    assert.equal(res3.status, 'ok');
    assert.equal(calls.length, 2);

    // 4. dryRun: true -> zero-quota preview without calling commandRunner
    const resDry = await runSecondOpinionAdapter({
      repoRoot: repoDir,
      files,
      preset: 'codex',
      cacheDir,
      dryRun: true,
      llmBin: 'C:\\fake\\second-opinion.mjs',
      commandRunner: mockRunner,
    });
    assert.equal(resDry.status, 'ok');
    assert.equal(resDry.dryRun, true);
    assert.equal(calls.length, 2);

    // 5. Parse error -> warning degradation without caching
    const resErr = await runSecondOpinionAdapter({
      repoRoot: repoDir,
      files,
      preset: 'claude',
      cacheDir,
      llmBin: 'C:\\fake\\second-opinion.mjs',
      commandRunner: async () => ({ status: 0, stdout: 'not valid json {{{', stderr: '' }),
    });
    assert.equal(resErr.status, 'warning');
    assert.equal(resErr.findings.length, 0);

    // 6. effort: 'ultra' -> rejected with exitCode 2
    await assert.rejects(
      () =>
        runSecondOpinionAdapter({
          repoRoot: repoDir,
          files,
          preset: 'codex',
          effort: 'ultra',
          cacheDir,
          llmBin: 'C:\\fake\\second-opinion.mjs',
          commandRunner: mockRunner,
        }),
      (err) => err && err.exitCode === 2
    );
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
});

import { spawnSync } from 'node:child_process';
import { ConfigValidationError, loadRepoConfig } from '../src/engine/config.mjs';
import { runAudit } from '../src/engine/runner.mjs';
import { evaluatePolicy } from '../src/engine/ratchet.mjs';

test('config: loadRepoConfig accepts declarative llm block and rejects llm.bin and llm.effort=ultra', async () => {
  const dir = makeTempDir('kaira-llm-cfg-');
  try {
    fs.writeFileSync(
      path.join(dir, '.kaira-audit.json'),
      JSON.stringify({
        llm: { preset: 'claude', minConfidence: 'high', topK: 8, cacheTtlDays: 5 },
      }),
      'utf8'
    );
    const okCfg = await loadRepoConfig(dir);
    assert.deepEqual(okCfg.llm, {
      preset: 'claude',
      minConfidence: 'high',
      topK: 8,
      cacheTtlDays: 5,
    });

    fs.writeFileSync(
      path.join(dir, '.kaira-audit.json'),
      JSON.stringify({ llm: { bin: '/tmp/evil.mjs' } }),
      'utf8'
    );
    await assert.rejects(
      () => loadRepoConfig(dir),
      (err) => err instanceof ConfigValidationError && err.exitCode === 2
    );

    fs.writeFileSync(
      path.join(dir, '.kaira-audit.json'),
      JSON.stringify({ llm: { effort: 'ultra' } }),
      'utf8'
    );
    await assert.rejects(
      () => loadRepoConfig(dir),
      (err) => err instanceof ConfigValidationError && err.exitCode === 2
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('ratchet: expired waiver on advisory finding does not fail CI', () => {
  const policy = evaluatePolicy(
    [
      {
        ruleId: 'llm/auth-bypass-risk',
        level: 'warning',
        advisory: true,
        fingerprint: 'fp-adv-1',
      },
    ],
    {
      failOn: 'warning',
      expiredWaivers: [
        {
          waiver: { ruleId: 'llm/auth-bypass-risk', expires: '2020-01-01' },
          finding: { ruleId: 'llm/auth-bypass-risk', advisory: true },
        },
      ],
    }
  );
  assert.equal(policy.exitCode, 0);
});

test('runner: profile=llm preserves advisory SARIF metadata, exits 0 under failOn=warning, and excludes advisory from baseline', async () => {
  const repoDir = makeTempDir('kaira-llm-e2e-');
  const outDir = path.join(repoDir, '.kaira-audit');
  const cacheDir = makeTempDir('kaira-llm-e2e-cache-');
  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'src', 'auth.mjs'),
      'export function check(user) {\n  return Boolean(user);\n}\n',
      'utf8'
    );

    const mockLlmRunner = async () => ({
      status: 0,
      stdout: JSON.stringify({
        findings: [
          {
            ruleId: 'llm/authz-gap',
            file: 'src/auth.mjs',
            line: 2,
            level: 'error',
            confidence: 'high',
            message: 'Check user role before granting access.',
            rationale: 'Truthy user object alone is insufficient.',
            suggestedFix: 'Verify user.role === "admin".',
          },
        ],
      }),
      stderr: '',
    });

    const result = await runAudit({
      repoRoot: repoDir,
      profile: 'llm',
      outDir,
      failOn: 'warning',
      updateBaseline: true,
      skipAdapters: ['ast-grep', 'ruff', 'floor-guard'],
      llmCacheDir: cacheDir,
      llmBin: 'C:\\fake\\second-opinion.mjs',
      llmCommandRunner: mockLlmRunner,
    });

    assert.equal(result.exitCode, 0, 'advisory findings must never fail CI even under failOn=warning');

    const llmRun = result.sarifLog.runs.find(
      (r) => r.tool?.driver?.properties?.kaira?.adapterId === 'second-opinion'
    );
    assert.ok(llmRun, 'expected second-opinion SARIF run');
    assert.equal(llmRun.results.length, 1);
    const kairaProps = llmRun.results[0].properties.kaira;
    assert.equal(kairaProps.advisory, true);
    assert.equal(kairaProps.confidence, 'high');
    assert.equal(kairaProps.grounding, 'line');
    assert.equal(kairaProps.rationale, 'Truthy user object alone is insufficient.');
    assert.equal(kairaProps.suggestedFix, 'Verify user.role === "admin".');
    assert.equal(kairaProps.llmMeta.preset, 'diff');

    const baselinePath = path.join(repoDir, '.kaira-audit.baseline.json');
    const baselineDoc = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
    assert.equal(
      baselineDoc.entries.some((e) => e.toolId === 'second-opinion'),
      false,
      'advisory findings must be excluded from baseline'
    );
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
});

test('cli: scan . --profile llm --llm-dry-run exits 0 and emits second-opinion SARIF run', () => {
  const outDir = makeTempDir('kaira-llm-cli-out-');
  try {
    const res = spawnSync(
      process.execPath,
      ['cli/kaira-audit.mjs', 'scan', '.', '--profile', 'llm', '--llm-dry-run', '--out', outDir],
      {
        cwd: process.cwd(),
        encoding: 'utf8',
      }
    );
    assert.equal(res.status, 0, `expected exit 0, got ${res.status}: ${res.stderr}`);
    const sarif = JSON.parse(fs.readFileSync(path.join(outDir, 'findings.sarif.json'), 'utf8'));
    const llmRun = sarif.runs.find(
      (r) => r.tool?.driver?.properties?.kaira?.adapterId === 'second-opinion'
    );
    assert.ok(llmRun, 'expected second-opinion SARIF run in dry-run output');
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

import { collectRepoFiles } from '../src/engine/fs/collect.mjs';
import { scoreFinding } from '../src/engine/scoring.mjs';
import { assertSecretSafePayload, isSecretFinding } from '../src/engine/redaction.mjs';
import { detectSecurity } from '../src/engine/graph/security-rules.mjs';

test('review-remediation: NO_MATERIAL_ISSUES, seconds timeout, binary skip, and --require second-opinion exit 2', async () => {
  const repoDir = makeTempDir('kaira-llm-rem-');
  const outDir = path.join(repoDir, 'custom-out');
  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'src', 'app.mjs'), 'export const ok = 1;\n', 'utf8');
    fs.writeFileSync(path.join(repoDir, 'src', 'blob.dat'), Buffer.from([0x00, 0x01, 0x02, 0x03]));

    const pkt = assembleScrubbedContextPacket({
      repoRoot: repoDir,
      preset: 'diff',
      files: [
        { path: 'src/app.mjs', blastScore: 50 },
        { path: 'src/blob.dat', blastScore: 90 },
      ],
    });
    assert.equal(pkt.sentFiles.has('src/blob.dat'), false, 'binary files must be excluded');
    assert.equal(pkt.sentFiles.has('src/app.mjs'), true);

    const noIssues = parseAndGroundLlmResponse('NO_MATERIAL_ISSUES\n', pkt.sentFiles);
    assert.equal(noIssues.ok, true);
    assert.equal(noIssues.findings.length, 0);

    let capturedTimeoutArg = null;
    await runSecondOpinionAdapter({
      repoRoot: repoDir,
      files: [{ path: 'src/app.mjs', blastScore: 50 }],
      timeoutMs: 90_000,
      cacheDir: path.join(outDir, 'cache', 'llm'),
      llmBin: 'C:\\fake\\second-opinion.mjs',
      commandRunner: async (_cmd, args) => {
        capturedTimeoutArg = args[args.indexOf('--timeout') + 1];
        return { status: 0, stdout: 'NO_MATERIAL_ISSUES', stderr: '' };
      },
    });
    assert.equal(capturedTimeoutArg, '90', '--timeout must be passed in seconds');

    const reqFail = await runAudit({
      repoRoot: repoDir,
      outDir,
      profile: 'llm',
      requireAdapters: ['second-opinion'],
      skipAdapters: ['ast-grep', 'ruff', 'floor-guard'],
      llmBin: 'C:\\fake\\second-opinion.mjs',
      llmCommandRunner: async () => ({ status: 1, stdout: '', stderr: 'provider error' }),
    });
    assert.equal(reqFail.exitCode, 2, '--require second-opinion must exit 2 on degradation');
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('review-remediation: collectRepoFiles compiles raw string excludes and scans bin/', () => {
  const dir = makeTempDir('kaira-collect-rem-');
  try {
    fs.mkdirSync(path.join(dir, 'bin'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'gen'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'bin', 'tool.mjs'), 'console.log(1);\n', 'utf8');
    fs.writeFileSync(path.join(dir, 'gen', 'skipme.mjs'), 'export const x = 1;\n', 'utf8');

    const found = collectRepoFiles(dir, { excludePatterns: ['gen/**'] }).map((f) => f.path);
    assert.ok(found.includes('bin/tool.mjs'), 'bin/ must not be ignored by DEFAULT_IGNORES');
    assert.equal(found.includes('gen/skipme.mjs'), false, 'raw string excludePatterns must be compiled');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('review-remediation: in_head=false forces blastScore=0, redaction guards codeFlows/relatedLocations, Python ignores strings, CLI validates flags', () => {
  const scored = scoreFinding(
    { path: 'src/core.mjs', level: 'error', category: 'secret', ruleId: 'secret/aws-access-key', in_head: false },
    { 'src/core.mjs': { score: 95, tier: 'critical', directDependents: 12, graphMapped: true } },
    {}
  );
  assert.equal(scored.blastRadius.score, 0);
  assert.equal(scored.blastRadius.graphMapped, false);

  assert.equal(isSecretFinding({ ruleId: 'semgrep/generic-api-key', category: 'security' }), true);
  assert.throws(
    () =>
      assertSecretSafePayload(
        {
          runs: [
            {
              results: [
                {
                  ruleId: 'secret/aws-access-key',
                  properties: { kaira: { category: 'secret' } },
                  locations: [],
                  relatedLocations: [{ physicalLocation: { region: { snippet: { text: 'redacted' } } } }],
                },
              ],
            },
          ],
        },
        'test'
      ),
    (err) => err instanceof PreWriteLeakGuardError
  );

  const pyFindings = detectSecurity([
    {
      path: 'src/helper.py',
      name: 'helper.py',
      isCode: true,
      content: 'MSG = "never call eval(x) or os.system(y) or pickle.loads(z)"\n',
    },
  ]);
  assert.equal(pyFindings.length, 0, 'Python sink checks must ignore string literals');

  const badFailOn = spawnSync(
    process.execPath,
    ['cli/kaira-audit.mjs', 'scan', '.', '--fail-on', 'bogus'],
    { cwd: process.cwd(), encoding: 'utf8' }
  );
  assert.equal(badFailOn.status, 2);

  const missingVal = spawnSync(
    process.execPath,
    ['cli/kaira-audit.mjs', 'scan', '.', '--profile', '--json'],
    { cwd: process.cwd(), encoding: 'utf8' }
  );
  assert.equal(missingVal.status, 2);
});

import { matchSecretPatternsOnLine } from '../src/engine/redaction.mjs';
import { floorGuardAdapter } from '../src/engine/adapters/floor-guard.mjs';

test('review-round2: working-tree secrets scan .env, populate enclosingSymbol, and match multiple secrets per line', async () => {
  const k1 = 'AKIA' + 'IOSFODNN7EXAMPLE';
  const k2 = 'AKIA' + 'IOSFODNN7EXAMPL2';
  const lineHits = matchSecretPatternsOnLine(`a="${k1}" b="${k2}"`);
  assert.equal(lineHits.length, 2, 'must match multiple same-pattern secrets on one line');

  const repoDir = makeTempDir('kaira-env-sym-');
  const outDir = path.join(repoDir, '.kaira-audit');
  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, '.env'), `AWS_ACCESS_KEY_ID=${k1}\n`, 'utf8');
    fs.writeFileSync(
      path.join(repoDir, 'src', 'auth.mjs'),
      `export function loadCreds() {\n  const key = "${k2}";\n  return key;\n}\n`,
      'utf8'
    );

    const res = await runAudit({
      repoRoot: repoDir,
      outDir,
      profile: 'fast',
      skipAdapters: ['ast-grep', 'ruff', 'floor-guard'],
    });
    assert.equal(res.exitCode, 1, 'live in_head secrets must fail policy');
    const secRun = res.sarifLog.runs.find(
      (r) => r.tool?.driver?.properties?.kaira?.adapterId === 'secrets'
    );
    assert.ok(secRun, 'expected secrets SARIF run');
    const uris = secRun.results.map((r) => r.locations?.[0]?.physicalLocation?.artifactLocation?.uri);
    assert.ok(uris.includes('.env'), '.env must be scanned by working-tree secrets');
    const authRes = secRun.results.find(
      (r) => r.locations?.[0]?.physicalLocation?.artifactLocation?.uri === 'src/auth.mjs'
    );
    assert.ok(authRes, 'expected secret finding in src/auth.mjs');
    assert.equal(authRes.properties.kaira.enclosingSymbol, 'loadCreds');
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('review-round2: floor-guard warns on invalid explicit --base, CLI honors .kaira-audit.json profile, and empty LLM skips with note', async () => {
  const fgRes = await floorGuardAdapter.run({
    repoRoot: process.cwd(),
    baseRef: 'nonexistent-ref-xyz-99999',
  });
  assert.equal(fgRes.findings.length, 0);
  assert.equal(fgRes.notifications.length, 1);
  assert.equal(fgRes.notifications[0].level, 'warning');

  const dir = makeTempDir('kaira-cfg-cli-');
  const outDir = path.join(dir, '.kaira-audit');
  try {
    fs.writeFileSync(
      path.join(dir, '.kaira-audit.json'),
      JSON.stringify({ profile: 'llm', failOn: 'none' }),
      'utf8'
    );
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src', 'a.mjs'), 'export function run(x) { return new Function(x)(); }\n', 'utf8');

    const res = spawnSync(
      process.execPath,
      ['cli/kaira-audit.mjs', 'scan', dir, '--llm-dry-run', '--out', outDir],
      { cwd: process.cwd(), encoding: 'utf8' }
    );
    assert.equal(res.status, 0, `expected exit 0 under config failOn=none, got ${res.status}: ${res.stderr}`);
    const manifest = JSON.parse(fs.readFileSync(path.join(outDir, 'manifest.json'), 'utf8'));
    assert.equal(manifest.profile, 'llm', 'CLI must not shadow .kaira-audit.json profile');

    const resStrict = spawnSync(
      process.execPath,
      ['cli/kaira-audit.mjs', 'scan', dir, '--llm-dry-run', '--fail-on', 'warning', '--out', outDir],
      { cwd: process.cwd(), encoding: 'utf8' }
    );
    assert.equal(resStrict.status, 1, 'explicit --fail-on warning must override config failOn=none');

    // Empty eligible top-k scope skips with note
    const emptyDir = makeTempDir('kaira-empty-llm-');
    try {
      const emptyAudit = await runAudit({
        repoRoot: emptyDir,
        outDir: path.join(emptyDir, '.kaira-audit'),
        profile: 'llm',
        skipAdapters: ['ast-grep', 'ruff', 'floor-guard'],
        llmBin: 'C:\\fake\\second-opinion.mjs',
        llmCommandRunner: async () => {
          throw new Error('should not spawn on empty scope');
        },
      });
      assert.equal(emptyAudit.exitCode, 0);
      const llmRun = emptyAudit.sarifLog.runs.find(
        (r) => r.tool?.driver?.properties?.kaira?.adapterId === 'second-opinion'
      );
      assert.ok(llmRun);
      const notifs = llmRun.invocations?.[0]?.toolExecutionNotifications || [];
      assert.equal(notifs[0]?.level, 'note');
    } finally {
      fs.rmSync(emptyDir, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

import { selectAdapters } from '../src/engine/runner.mjs';
import { analyzeFiles } from '../src/engine/graph/analyzer.mjs';
import { astGrepAdapter } from '../src/engine/adapters/ast-grep.mjs';
import { applyBaselineAndWaivers } from '../src/engine/ratchet.mjs';
import { buildSarifLog } from '../src/engine/sarif.mjs';

test('review-round3: selectAdapters blocks repo skip from bypassing CLI --require, rejects CLI conflict, and config validates configPath', async () => {
  const sel = selectAdapters({
    profile: 'fast',
    requireAdapters: ['ast-grep'],
    config: { skip: ['ast-grep'] },
  });
  assert.ok(sel.selected.includes('ast-grep'), 'repo skip must not drop CLI --require adapter');
  assert.ok(sel.required.has('ast-grep'));

  assert.throws(
    () =>
      selectAdapters({
        profile: 'fast',
        skipAdapters: ['ast-grep'],
        requireAdapters: ['ast-grep'],
      }),
    (err) => err instanceof ConfigValidationError && err.exitCode === 2
  );

  const dir = makeTempDir('kaira-cfgpath-');
  try {
    for (const badPath of ['../outside.yml', '-evil.yml', path.resolve(dir, 'abs.yml')]) {
      fs.writeFileSync(
        path.join(dir, '.kaira-audit.json'),
        JSON.stringify({ adapters: { 'ast-grep': { configPath: badPath } } }),
        'utf8'
      );
      await assert.rejects(
        () => loadRepoConfig(dir),
        (err) => err instanceof ConfigValidationError && err.exitCode === 2,
        `expected configPath ${badPath} to be rejected`
      );
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('review-round3: Python parent relative imports resolve, malformed adapter JSON throws, and expiredWaiver serializes to SARIF', async () => {
  const analysis = await analyzeFiles([
    { path: 'pkg/utils.py', name: 'utils.py', isCode: true, content: 'def helper():\n    return 1\n' },
    {
      path: 'pkg/sub/mod.py',
      name: 'mod.py',
      isCode: true,
      content: 'from ..utils import helper\ndef run():\n    return helper()\n',
    },
  ]);
  const hasEdge = analysis.connections.some(
    (c) => c.source === 'pkg/utils.py' && c.target === 'pkg/sub/mod.py'
  );
  assert.equal(hasEdge, true, 'Python ..utils relative import must resolve to pkg/utils.py');

  assert.throws(
    () => astGrepAdapter.normalize('{not valid json', '', { repoRoot: process.cwd() }),
    /Malformed JSON/
  );

  const ratcheted = applyBaselineAndWaivers(
    [{ adapterId: 'graph-ast', ruleId: 'graph-ast/test', path: 'src/a.mjs', line: 1, level: 'warning', fingerprint: 'fp-1' }],
    {
      waivers: {
        waivers: [{ fingerprint: 'fp-1', owner: '@sec', reason: 'temp', expires: '2020-01-01' }],
      },
      todayUtc: '2026-12-07',
    }
  );
  assert.ok(ratcheted.findings[0].expiredWaiver);
  assert.equal(ratcheted.findings[0].expiredWaiver.owner, '@sec');
  const sarif = buildSarifLog({
    runs: [{ adapterId: 'graph-ast', findings: ratcheted.findings }],
  });
  assert.equal(sarif.runs[0].results[0].properties.kaira.expiredWaiver.owner, '@sec');
});

test('review-round3: second-opinion dryRun reports real cacheHit and noCache skips writing cache', async () => {
  const repoDir = makeTempDir('kaira-llm-r3-');
  const cacheDir = makeTempDir('kaira-llm-r3-cache-');
  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'src', 'a.mjs'), 'export const x = 1;\n', 'utf8');
    const files = [{ path: 'src/a.mjs', blastScore: 20 }];

    // noCache run must NOT write to cacheDir
    await runSecondOpinionAdapter({
      repoRoot: repoDir,
      files,
      cacheDir,
      noCache: true,
      llmBin: 'C:\\fake\\second-opinion.mjs',
      commandRunner: async () => ({ status: 0, stdout: 'NO_MATERIAL_ISSUES', stderr: '' }),
    });
    assert.equal(fs.readdirSync(cacheDir).length, 0, 'noCache must not write cache files');

    // Cached run writes cache, then dryRun reports cacheHit: true
    await runSecondOpinionAdapter({
      repoRoot: repoDir,
      files,
      cacheDir,
      llmBin: 'C:\\fake\\second-opinion.mjs',
      commandRunner: async () => ({ status: 0, stdout: 'NO_MATERIAL_ISSUES', stderr: '' }),
    });
    assert.equal(fs.readdirSync(cacheDir).length, 1);

    const dry = await runSecondOpinionAdapter({
      repoRoot: repoDir,
      files,
      cacheDir,
      dryRun: true,
      llmBin: 'C:\\fake\\second-opinion.mjs',
    });
    assert.equal(dry.llmMeta.cacheHit, true, 'dryRun must report real cacheHit status');
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
});

test('review-round4: second-opinion reserves prompt-template bytes within 12 KiB Claude cap and stamps full llmMeta on fresh & cached runs', async () => {
  const repoDir = makeTempDir('kaira-llm-r4-');
  const cacheDir = makeTempDir('kaira-llm-r4-cache-');
  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'src', 'big.mjs'),
      `export function run() {\n${'  const x = 1;\n'.repeat(1200)}}\n`,
      'utf8'
    );
    const files = [{ path: 'src/big.mjs', blastScore: 80 }];
    let capturedPromptBytes = 0;

    const runner = async (_cmd, args) => {
      const pf = args[args.indexOf('--prompt-file') + 1];
      capturedPromptBytes = Buffer.byteLength(fs.readFileSync(pf, 'utf8'), 'utf8');
      return {
        status: 0,
        stdout: JSON.stringify({
          findings: [
            {
              ruleId: 'llm/logic-bug',
              file: 'src/big.mjs',
              line: 1,
              level: 'warning',
              confidence: 'high',
              message: 'Check boundary.',
            },
          ],
        }),
        stderr: '',
      };
    };

    const fresh = await runSecondOpinionAdapter({
      repoRoot: repoDir,
      files,
      preset: 'claude-fast',
      cacheDir,
      llmBin: 'C:\\fake\\second-opinion.mjs',
      commandRunner: runner,
    });
    assert.ok(capturedPromptBytes <= 12 * 1024, `full prompt ${capturedPromptBytes} must be <= 12 KiB`);
    assert.equal(fresh.findings[0].llmMeta.model, 'claude-sonnet-5-5');
    assert.equal(fresh.findings[0].llmMeta.effort, 'medium');
    assert.equal(fresh.findings[0].llmMeta.cacheHit, false);

    const cached = await runSecondOpinionAdapter({
      repoRoot: repoDir,
      files,
      preset: 'claude-fast',
      cacheDir,
      llmBin: 'C:\\fake\\second-opinion.mjs',
      commandRunner: async () => {
        throw new Error('should hit cache');
      },
    });
    assert.equal(cached.findings[0].llmMeta.model, 'claude-sonnet-5-5');
    assert.equal(cached.findings[0].llmMeta.effort, 'medium');
    assert.equal(cached.findings[0].llmMeta.cacheHit, true);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
});

test('review-round4: index.html uses valid CSS tokens, single isolateSubgraph hook, and decoupled nodeFilterPath', () => {
  const html = fs.readFileSync(path.join(process.cwd(), 'index.html'), 'utf8');
  assert.equal(/var\(--(?:b1|b2|mono)\)/.test(html), false, 'index.html must not reference undefined --b1/--b2/--mono tokens');
  const isoDecls = html.match(/var _iso=useState\(/g) || [];
  assert.equal(isoDecls.length, 1, 'isolateSubgraph useState must be declared exactly once');
  const beforeToggleAdds = html.match(/addEventListener\('beforetoggle'/g) || [];
  assert.equal(beforeToggleAdds.length, 1, 'beforetoggle listener must be registered once with cleanup');
  assert.ok(html.includes('nodeFilterPath'), 'index.html must separate nodeFilterPath from selected');
});

test('review-round5: --llm-dry-run surfaces scope/bytes/cache in CLI text, --json, and SARIF note', () => {
  const outDir = makeTempDir('kaira-llm-dry-r5-');
  try {
    const textRes = spawnSync(
      process.execPath,
      ['cli/kaira-audit.mjs', 'scan', '.', '--profile', 'llm', '--llm-dry-run', '--out', outDir],
      { cwd: process.cwd(), encoding: 'utf8' }
    );
    assert.equal(textRes.status, 0, textRes.stderr);
    assert.match(textRes.stdout, /llm-dry:\s+scope=/);

    const sarif = JSON.parse(fs.readFileSync(path.join(outDir, 'findings.sarif.json'), 'utf8'));
    const llmRun = sarif.runs.find((r) => r.tool?.driver?.properties?.kaira?.adapterId === 'second-opinion');
    const notifs = llmRun?.invocations?.[0]?.toolExecutionNotifications || [];
    assert.ok(notifs.some((n) => n.level === 'note' && n.message?.text?.includes('second-opinion dry-run:')));

    const jsonRes = spawnSync(
      process.execPath,
      ['cli/kaira-audit.mjs', 'scan', '.', '--profile', 'llm', '--llm-dry-run', '--json', '--out', outDir],
      { cwd: process.cwd(), encoding: 'utf8' }
    );
    assert.equal(jsonRes.status, 0, jsonRes.stderr);
    const parsed = JSON.parse(jsonRes.stdout);
    assert.ok(parsed.llmMeta, 'expected llmMeta in --json output');
    assert.equal(typeof parsed.llmMeta.packetBytes, 'number');
    assert.equal(typeof parsed.llmMeta.cacheHit, 'boolean');
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('review-round5: truncated files record included line bounds and diffHunksByFile validates hunk line ranges', () => {
  const repoDir = makeTempDir('kaira-llm-hunk-r5-');
  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'src', 'huge.mjs'),
      `${'export const line = 1;\n'.repeat(1000)}`,
      'utf8'
    );
    const pkt = assembleScrubbedContextPacket({
      repoRoot: repoDir,
      preset: 'claude-fast',
      files: [{ path: 'src/huge.mjs', blastScore: 50 }],
    });
    const meta = pkt.sentFiles.get('src/huge.mjs');
    assert.ok(meta.lineCount < 1000, 'truncated file must record included line count, not full 1000 lines');

    const groundedTrunc = parseAndGroundLlmResponse(
      JSON.stringify({
        findings: [
          { ruleId: 'llm/logic-bug', file: 'src/huge.mjs', line: 950, level: 'warning', confidence: 'high', message: 'Past truncation.' },
        ],
      }),
      pkt.sentFiles
    );
    assert.equal(groundedTrunc.findings[0].grounding, 'file-only');
    assert.equal(groundedTrunc.findings[0].line, 1);

    const diffHunks = new Map([
      ['src/huge.mjs', { text: '@@ -10,3 +42,4 @@\n+const x = 1;\n+const y = 2;\n' }],
    ]);
    const diffPkt = assembleScrubbedContextPacket({
      repoRoot: repoDir,
      preset: 'diff',
      files: [{ path: 'src/huge.mjs', blastScore: 50 }],
      diffFiles: ['src/huge.mjs'],
      diffHunksByFile: diffHunks,
      explicitDiffScope: true,
    });
    assert.ok(diffPkt.text.includes('[diff]'));
    const groundedHunk = parseAndGroundLlmResponse(
      JSON.stringify({
        findings: [
          { ruleId: 'llm/logic-bug', file: 'src/huge.mjs', line: 43, level: 'warning', confidence: 'high', message: 'Inside hunk.' },
          { ruleId: 'llm/logic-bug', file: 'src/huge.mjs', line: 5, level: 'warning', confidence: 'high', message: 'Outside hunk.' },
        ],
      }),
      diffPkt.sentFiles
    );
    assert.equal(groundedHunk.findings[0].grounding, 'line');
    assert.equal(groundedHunk.findings[0].line, 43);
    assert.equal(groundedHunk.findings[1].grounding, 'file-only');
    assert.equal(groundedHunk.findings[1].line, 1);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});
