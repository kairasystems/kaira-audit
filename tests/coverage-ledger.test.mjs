import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import test from 'node:test';
import {
  ATTACK_PACKS,
  ATTACK_PACK_BY_ID,
  ATTACK_PACK_IDS,
  buildSarifLog,
  selectApplicableAttackPacks,
  writeAuditBundle,
} from '../src/engine/index.mjs';
import {
  buildCoverageLedger,
  computeStartingPathHashes,
  hashFileSha256,
} from '../src/engine/coverage-ledger.mjs';
import {
  COMPLETENESS_VALUES,
  COVERAGE_STATUSES,
  EVIDENCE_KINDS,
  LEDGER_SCHEMA_VERSION,
  LedgerValidationError,
  PRIOR_STATUSES,
  assertValidCoverageLedger,
  parseAndValidateCoverageLedger,
  readCoverageLedgerFile,
  validateCoverageLedger,
} from '../src/engine/ledger-validator.mjs';
import { JsonSafetyError } from '../src/engine/json-safety.mjs';
import { PreWriteLeakGuardError } from '../src/engine/redaction.mjs';

const VALID_HASH_A = 'a'.repeat(64);
const VALID_HASH_B = 'b'.repeat(64);
const VALID_FP_1 = '1'.repeat(64);

function makeValidLedger(overrides = {}) {
  const unit = {
    coverageId: 'package-and-supply-chain::dependency-and-unicode-boundary::SUPPLY-CHAIN-AND-RELEASE',
    surface: 'package-and-supply-chain',
    trustBoundary: 'dependency-and-unicode-boundary',
    attackClass: 'SUPPLY-CHAIN-AND-RELEASE',
    startingPaths: ['package.json'],
    startingPathHashes: {
      'package.json': VALID_HASH_A,
    },
    status: 'covered',
    evidenceKind: 'static-rules',
    priorStatus: 'new',
    findingFingerprints: [],
    note: 'Static rules evaluated',
  };
  return {
    schemaVersion: LEDGER_SCHEMA_VERSION,
    completeness: 'partial',
    generatedAt: '2026-12-08T00:00:00.000Z',
    profile: 'fast',
    archetypes: ['cli'],
    surfaceCues: [],
    summary: {
      total: 1,
      planned: 0,
      covered: 1,
      candidate: 0,
      blocked: 0,
      not_applicable: 0,
      out_of_scope: 0,
    },
    units: [unit],
    ...overrides,
  };
}

test('attack-pack catalog exposes exact 8 canonical packs and deterministic routing', () => {
  assert.deepEqual(ATTACK_PACK_IDS, [
    'WEB-PROTOCOL-AND-AUTH',
    'CLIENT-SIDE',
    'SUPPLY-CHAIN-AND-RELEASE',
    'AI-AND-LLM',
    'CLOUD-AND-DEPLOYMENT',
    'DATA-ISOLATION-AND-LIFECYCLE',
    'RESOURCE-EXHAUSTION-AND-AVAILABILITY',
    'DESKTOP-MOBILE-AND-LOCAL-IPC',
  ]);
  assert.equal(ATTACK_PACKS.length, 8);
  assert.equal(Object.isFrozen(ATTACK_PACK_IDS), true);
  assert.equal(Object.isFrozen(ATTACK_PACKS), true);
  for (const id of ATTACK_PACK_IDS) {
    assert.ok(ATTACK_PACK_BY_ID[id], `missing pack ${id}`);
  }

  const cliOnly = selectApplicableAttackPacks({
    archetypes: ['cli'],
    surfaceCues: [],
    files: ['cli/app.mjs', 'package.json'],
    agentSurfaceFiles: [],
  });
  const cliIds = cliOnly.applicable.map((p) => p.id);
  assert.ok(cliIds.includes('SUPPLY-CHAIN-AND-RELEASE'));
  assert.ok(cliIds.includes('RESOURCE-EXHAUSTION-AND-AVAILABILITY'));
  assert.ok(cliIds.includes('DATA-ISOLATION-AND-LIFECYCLE'));
  assert.ok(cliIds.includes('DESKTOP-MOBILE-AND-LOCAL-IPC'));
  assert.equal(cliIds.includes('WEB-PROTOCOL-AND-AUTH'), false);
  assert.equal(cliIds.includes('CLIENT-SIDE'), false);
  assert.equal(cliIds.includes('AI-AND-LLM'), false);
  assert.equal(cliIds.includes('CLOUD-AND-DEPLOYMENT'), false);

  const webAndAgent = selectApplicableAttackPacks({
    archetypes: ['backend-service', 'web-frontend'],
    surfaceCues: ['ai-agent'],
    files: ['src/routes/login.ts', 'src/App.tsx', '.forgejo/workflows/ci.yml'],
    agentSurfaceFiles: ['.mcp.json'],
  });
  assert.equal(webAndAgent.applicable.length, 7);
  assert.equal(webAndAgent.notApplicable.length, 1);
  assert.equal(webAndAgent.notApplicable[0].id, 'DESKTOP-MOBILE-AND-LOCAL-IPC');
});

test('ledger-validator enforces closed enums, honesty, summary parity, canonical IDs, POSIX path safety, and secret safety', async (t) => {
  assert.deepEqual(COVERAGE_STATUSES, [
    'planned',
    'covered',
    'candidate',
    'blocked',
    'not_applicable',
    'out_of_scope',
  ]);
  assert.deepEqual(EVIDENCE_KINDS, ['static-rules', 'llm-verified', 'none']);
  assert.deepEqual(PRIOR_STATUSES, [
    'new',
    'prior_covered_same_source',
    'prior_covered_changed_source',
    'prior_confirmed_same_source',
    'prior_confirmed_changed_source',
    'prior_needs_validation',
  ]);
  assert.deepEqual(COMPLETENESS_VALUES, ['partial', 'complete']);

  const valid = makeValidLedger();
  assert.deepEqual(validateCoverageLedger(valid), { valid: true, errors: [] });
  assert.equal(assertValidCoverageLedger(valid, 'coverage-ledger.json'), valid);

  // Dishonest completeness: 'complete' rejected when static-rules or planned/blocked/candidate or empty units
  assert.throws(
    () => assertValidCoverageLedger(makeValidLedger({ completeness: 'complete' })),
    (err) => err instanceof LedgerValidationError && err.exitCode === 2
  );
  assert.throws(
    () =>
      assertValidCoverageLedger(
        makeValidLedger({
          completeness: 'complete',
          units: [
            {
              ...valid.units[0],
              status: 'planned',
              evidenceKind: 'none',
            },
          ],
          summary: {
            total: 1,
            planned: 1,
            covered: 0,
            candidate: 0,
            blocked: 0,
            not_applicable: 0,
            out_of_scope: 0,
          },
        })
      ),
    (err) => err instanceof LedgerValidationError && err.exitCode === 2
  );
  assert.throws(
    () =>
      assertValidCoverageLedger(
        makeValidLedger({
          completeness: 'complete',
          units: [],
          summary: {
            total: 0,
            planned: 0,
            covered: 0,
            candidate: 0,
            blocked: 0,
            not_applicable: 0,
            out_of_scope: 0,
          },
        })
      ),
    (err) => err instanceof LedgerValidationError && err.exitCode === 2
  );

  // Honest complete allowed ONLY when units non-empty and every unit is covered/not_applicable/out_of_scope with llm-verified or none
  const honestComplete = makeValidLedger({
    completeness: 'complete',
    units: [
      {
        ...valid.units[0],
        evidenceKind: 'llm-verified',
        findingFingerprints: [VALID_FP_1],
      },
    ],
  });
  assert.equal(assertValidCoverageLedger(honestComplete), honestComplete);

  // Summary mismatch
  assert.throws(
    () =>
      assertValidCoverageLedger(
        makeValidLedger({
          summary: { ...valid.summary, covered: 0, planned: 1 },
        })
      ),
    (err) => err instanceof LedgerValidationError && err.exitCode === 2
  );

  // Canonical coverageId mismatch & Windows reserved device name
  assert.throws(
    () =>
      assertValidCoverageLedger(
        makeValidLedger({
          units: [{ ...valid.units[0], coverageId: 'wrong::id::SUPPLY-CHAIN-AND-RELEASE' }],
        })
      ),
    (err) => err instanceof LedgerValidationError && err.exitCode === 2
  );
  assert.throws(
    () =>
      assertValidCoverageLedger(
        makeValidLedger({
          units: [
            {
              ...valid.units[0],
              coverageId: 'CON::dependency-and-unicode-boundary::SUPPLY-CHAIN-AND-RELEASE',
              surface: 'CON',
            },
          ],
        })
      ),
    (err) => err instanceof LedgerValidationError && err.exitCode === 2
  );

  // Path safety: traversal, Windows backslash, absolute, drive letter, reserved name, hash mismatch
  for (const badPath of ['../secret.js', 'src\\app.js', '/etc/passwd', 'C:/foo.js', 'src/NUL.js']) {
    assert.throws(
      () =>
        assertValidCoverageLedger(
          makeValidLedger({
            units: [
              {
                ...valid.units[0],
                startingPaths: [badPath],
                startingPathHashes: { [badPath]: VALID_HASH_B },
              },
            ],
          })
        ),
      (err) => err instanceof LedgerValidationError && err.exitCode === 2,
      `expected rejection for bad startingPath ${badPath}`
    );
  }

  // Hash mismatch / invalid digest
  assert.throws(
    () =>
      assertValidCoverageLedger(
        makeValidLedger({
          units: [
            {
              ...valid.units[0],
              startingPaths: ['package.json'],
              startingPathHashes: { 'package.json': 'not-a-sha256' },
            },
          ],
        })
      ),
    (err) => err instanceof LedgerValidationError && err.exitCode === 2
  );

  // Status / evidenceKind consistency
  assert.throws(
    () =>
      assertValidCoverageLedger(
        makeValidLedger({
          units: [{ ...valid.units[0], status: 'covered', evidenceKind: 'none' }],
        })
      ),
    (err) => err instanceof LedgerValidationError && err.exitCode === 2
  );
  assert.throws(
    () =>
      assertValidCoverageLedger(
        makeValidLedger({
          units: [{ ...valid.units[0], status: 'planned', evidenceKind: 'static-rules' }],
          summary: { ...valid.summary, covered: 0, planned: 1 },
        })
      ),
    (err) => err instanceof LedgerValidationError && err.exitCode === 2
  );

  // Invalid fingerprint
  assert.throws(
    () =>
      assertValidCoverageLedger(
        makeValidLedger({
          units: [{ ...valid.units[0], findingFingerprints: ['bad-fp'] }],
        })
      ),
    (err) => err instanceof LedgerValidationError && err.exitCode === 2
  );

  // Pre-write leak guard trips on raw secret inside note
  const rawAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
  assert.throws(
    () =>
      assertValidCoverageLedger(
        makeValidLedger({
          units: [{ ...valid.units[0], note: `leaked ${rawAws}` }],
        })
      ),
    (err) => err instanceof PreWriteLeakGuardError && err.exitCode === 2
  );

  // JSON safety: invalid UTF-8 and depth > 64
  assert.throws(
    () => parseAndValidateCoverageLedger(Buffer.from([0xff, 0xfe])),
    (err) => err instanceof JsonSafetyError && err.exitCode === 2
  );
  const deepText = '['.repeat(70) + '1' + ']'.repeat(70);
  assert.throws(
    () => parseAndValidateCoverageLedger(deepText),
    (err) => err instanceof JsonSafetyError && err.exitCode === 2
  );

  // readCoverageLedgerFile roundtrip + corrupt rejection
  const scratch = await mkdtemp(join(tmpdir(), 'kaira-ledger-val-'));
  t.after(() => rm(scratch, { recursive: true, force: true }));
  const okPath = join(scratch, 'coverage-ledger.json');
  await writeFile(okPath, JSON.stringify(valid));
  const loaded = await readCoverageLedgerFile(okPath);
  assert.equal(loaded.units.length, 1);

  const badFile = join(scratch, 'bad-ledger.json');
  await writeFile(badFile, JSON.stringify({ schemaVersion: 99 }));
  await assert.rejects(
    readCoverageLedgerFile(badFile),
    (err) => err instanceof LedgerValidationError && err.exitCode === 2
  );
});

test('buildCoverageLedger deterministically seeds 8 packs, hashes startingPaths, maps candidates/blocked, and carries forward SHA-256 hashes', async (t) => {
  const repoDir = await mkdtemp(join(tmpdir(), 'kaira-ledger-build-'));
  t.after(() => rm(repoDir, { recursive: true, force: true }));

  await mkdir(join(repoDir, 'cli'), { recursive: true });
  await mkdir(join(repoDir, 'src', 'routes'), { recursive: true });
  await writeFile(join(repoDir, 'package.json'), JSON.stringify({ name: 'demo', bin: './cli/app.mjs' }));
  await writeFile(join(repoDir, 'cli', 'app.mjs'), 'console.log("hi");\n');
  await writeFile(join(repoDir, 'src', 'routes', 'auth.js'), 'export function login() {}\n');
  await writeFile(join(repoDir, '.mcp.json'), JSON.stringify({ mcpServers: { demo: { command: 'node' } } }));

  const expectedPkgSha = createHash('sha256')
    .update(JSON.stringify({ name: 'demo', bin: './cli/app.mjs' }))
    .digest('hex');
  assert.equal(await hashFileSha256(join(repoDir, 'package.json')), expectedPkgSha);

  const hashes = await computeStartingPathHashes(repoDir, ['package.json', 'cli/app.mjs', 'missing.js']);
  assert.deepEqual(Object.keys(hashes).sort(), ['cli/app.mjs', 'package.json']);
  assert.equal(hashes['package.json'], expectedPkgSha);

  const baseCtx = {
    repoRoot: repoDir,
    profile: 'fast',
    generatedAt: '2026-12-08T12:00:00.000Z',
    graph: {
      files: [{ path: 'cli/app.mjs' }, { path: 'src/routes/auth.js' }],
      archetypes: { archetypes: ['cli', 'backend-service'] },
    },
    entrypoints: new Set(['cli/app.mjs']),
    agentSurfaceFiles: ['.mcp.json'],
    repoFilePaths: ['package.json', 'cli/app.mjs', 'src/routes/auth.js', '.mcp.json'],
    surfaceCues: ['ai-agent'],
    findings: [
      {
        adapterId: 'agent-surface',
        ruleId: 'agent-surface/mcp-unpinned-or-remote',
        path: '.mcp.json',
        fingerprint: VALID_FP_1,
      },
    ],
    executedAdapters: ['graph-ast', 'secrets', 'unicode-smuggle', 'agent-surface', 'floor-guard'],
    failedAdapters: [],
  };

  const ledger1 = await buildCoverageLedger(baseCtx);
  const ledger2 = await buildCoverageLedger(baseCtx);
  assert.deepEqual(ledger1, ledger2);
  assert.equal(ledger1.completeness, 'partial');
  assert.equal(ledger1.units.length, 8);
  assertValidCoverageLedger(ledger1, 'ledger1');

  const aiUnit = ledger1.units.find((u) => u.attackClass === 'AI-AND-LLM');
  assert.ok(aiUnit);
  assert.equal(aiUnit.status, 'candidate');
  assert.equal(aiUnit.evidenceKind, 'static-rules');
  assert.deepEqual(aiUnit.findingFingerprints, [VALID_FP_1]);
  assert.deepEqual(aiUnit.startingPaths, ['.mcp.json']);

  const clientUnit = ledger1.units.find((u) => u.attackClass === 'CLIENT-SIDE');
  assert.ok(clientUnit);
  assert.equal(clientUnit.status, 'not_applicable');
  assert.equal(clientUnit.evidenceKind, 'none');

  // Blocked when all static adapters for a pack failed and none ran
  const blockedLedger = await buildCoverageLedger({
    ...baseCtx,
    findings: [],
    executedAdapters: ['graph-ast'],
    failedAdapters: ['agent-surface', 'unicode-smuggle'],
  });
  const blockedAi = blockedLedger.units.find((u) => u.attackClass === 'AI-AND-LLM');
  assert.equal(blockedAi.status, 'blocked');
  assert.equal(blockedAi.evidenceKind, 'none');

  // Carry-forward with prior covered unit -> same source vs changed source
  const supplyUnit = ledger1.units.find((u) => u.attackClass === 'SUPPLY-CHAIN-AND-RELEASE');
  assert.equal(supplyUnit.status, 'covered');
  const carrySame = await buildCoverageLedger({
    ...baseCtx,
    findings: [],
    priorLedger: ledger1,
  });
  const supplySame = carrySame.units.find((u) => u.attackClass === 'SUPPLY-CHAIN-AND-RELEASE');
  assert.equal(supplySame.priorStatus, 'prior_covered_same_source');
  assert.equal(supplySame.status, 'covered');

  const aiSame = carrySame.units.find((u) => u.attackClass === 'AI-AND-LLM');
  assert.equal(aiSame.priorStatus, 'prior_needs_validation');

  // Edit a starting file -> source hash changes -> reopens unit to planned + prior_covered_changed_source
  await writeFile(join(repoDir, 'package.json'), JSON.stringify({ name: 'demo-v2', bin: './cli/app.mjs' }));
  const carryChanged = await buildCoverageLedger({
    ...baseCtx,
    findings: [],
    priorLedger: ledger1,
  });
  const supplyChanged = carryChanged.units.find((u) => u.attackClass === 'SUPPLY-CHAIN-AND-RELEASE');
  assert.equal(supplyChanged.priorStatus, 'prior_covered_changed_source');
  assert.equal(supplyChanged.status, 'planned');
  assert.equal(supplyChanged.evidenceKind, 'none');
});

const execFileAsync = promisify(execFile);
const __ledgerTestDir = dirname(fileURLToPath(import.meta.url));
const repoRootDir = join(__ledgerTestDir, '..');
const cliEntry = join(repoRootDir, 'cli', 'kaira-audit.mjs');

async function runCliForLedger(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [cliEntry, ...args], {
      cwd: repoRootDir,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return {
      code: typeof err.code === 'number' ? err.code : 1,
      stdout: err.stdout || '',
      stderr: err.stderr || '',
    };
  }
}

test('writeAuditBundle emits validated 4-file bundle and fails closed with zero disk writes on corrupt ledger', async (t) => {
  const scratch = await mkdtemp(join(tmpdir(), 'kaira-bundle-ledger-'));
  t.after(() => rm(scratch, { recursive: true, force: true }));

  const sarifLog = buildSarifLog({ toolVersion: '0.1.0', runs: [] });
  const graph = { files: [{ path: 'package.json', content: null }], connections: [], cycles: [], stats: { files: 1 } };
  const validLedger = makeValidLedger();

  const okDir = join(scratch, 'ok-bundle');
  const written = await writeAuditBundle(okDir, {
    sarifLog,
    graph,
    coverageLedger: validLedger,
    manifestMeta: { repo: 'demo', profile: 'fast', toolVersion: '0.1.0' },
  });

  assert.ok(written.files.coverageLedger);
  assert.equal(fs.existsSync(written.files.coverageLedger), true);
  const ledgerBytes = await readFile(written.files.coverageLedger);
  const manifest = JSON.parse(await readFile(written.files.manifest, 'utf8'));
  assert.equal(manifest.artifacts.coverageLedger.path, 'coverage-ledger.json');
  assert.equal(
    manifest.artifacts.coverageLedger.sha256,
    createHash('sha256').update(ledgerBytes).digest('hex')
  );
  assert.deepEqual(manifest.summary.coverage, validLedger.summary);

  const badDir = join(scratch, 'bad-bundle');
  const corruptLedger = makeValidLedger({ completeness: 'complete' });
  await assert.rejects(
    writeAuditBundle(badDir, {
      sarifLog,
      graph,
      coverageLedger: corruptLedger,
      manifestMeta: { repo: 'demo', profile: 'fast', toolVersion: '0.1.0' },
    }),
    (err) => err instanceof LedgerValidationError && err.exitCode === 2
  );
  assert.equal(fs.existsSync(badDir), false, 'corrupt ledger must abort before writing anything');
});

test('CLI scan emits 4-file bundle, supports --prior-ledger SHA-256 carry-forward, and rejects corrupt prior ledger with exit 2', async (t) => {
  const tempRepo = await mkdtemp(join(tmpdir(), 'kaira-cli-ledger-'));
  t.after(() => rm(tempRepo, { recursive: true, force: true }));

  await mkdir(join(tempRepo, 'cli'), { recursive: true });
  await writeFile(join(tempRepo, 'package.json'), JSON.stringify({ name: 'cli-demo', bin: './cli/main.mjs' }));
  await writeFile(join(tempRepo, 'cli', 'main.mjs'), 'export function run() { return 1; }\n');

  const out1 = join(tempRepo, 'bundle-1');
  const res1 = await runCliForLedger(['scan', tempRepo, '--out', out1, '--json']);
  assert.equal(res1.code, 0, `first scan failed: ${res1.stderr}`);
  const json1 = JSON.parse(res1.stdout);
  assert.equal(json1.manifest.artifacts.coverageLedger.path, 'coverage-ledger.json');
  assert.ok(json1.manifest.summary.coverage.total >= 8);

  const ledger1Path = join(out1, 'coverage-ledger.json');
  assert.equal(fs.existsSync(ledger1Path), true);

  // Second scan with --prior-ledger on unchanged files -> prior_covered_same_source
  const out2 = join(tempRepo, 'bundle-2');
  const res2 = await runCliForLedger(['scan', tempRepo, '--out', out2, '--prior-ledger', ledger1Path]);
  assert.equal(res2.code, 0, `second scan failed: ${res2.stderr}`);
  const ledger2 = JSON.parse(await readFile(join(out2, 'coverage-ledger.json'), 'utf8'));
  const supply2 = ledger2.units.find((u) => u.attackClass === 'SUPPLY-CHAIN-AND-RELEASE');
  assert.equal(supply2.priorStatus, 'prior_covered_same_source');
  assert.equal(supply2.status, 'covered');

  // Modify package.json -> re-scan with --prior-ledger -> prior_covered_changed_source and unit reopens to planned
  await writeFile(join(tempRepo, 'package.json'), JSON.stringify({ name: 'cli-demo-edited', bin: './cli/main.mjs' }));
  const out3 = join(tempRepo, 'bundle-3');
  const res3 = await runCliForLedger(['scan', tempRepo, '--out', out3, '--prior-ledger', ledger1Path]);
  assert.equal(res3.code, 0, `third scan failed: ${res3.stderr}`);
  const ledger3 = JSON.parse(await readFile(join(out3, 'coverage-ledger.json'), 'utf8'));
  const supply3 = ledger3.units.find((u) => u.attackClass === 'SUPPLY-CHAIN-AND-RELEASE');
  assert.equal(supply3.priorStatus, 'prior_covered_changed_source');
  assert.equal(supply3.status, 'planned');

  // Corrupt or missing --prior-ledger must exit 2
  const missingRes = await runCliForLedger(['scan', tempRepo, '--prior-ledger', join(tempRepo, 'does-not-exist.json')]);
  assert.equal(missingRes.code, 2);

  const corruptPath = join(tempRepo, 'corrupt.json');
  await writeFile(corruptPath, JSON.stringify({ schemaVersion: 999 }));
  const corruptRes = await runCliForLedger(['scan', tempRepo, '--prior-ledger', corruptPath]);
  assert.equal(corruptRes.code, 2);

  // MIT attribution check in THIRD_PARTY_NOTICES.md
  const notices = await readFile(join(repoRootDir, 'THIRD_PARTY_NOTICES.md'), 'utf8');
  assert.match(notices, /cloudflare\/security-audit-skill/i);
});

test('applyCarryForward preserves current llm-verified status on changed source and ledger parser enforces 5 MiB cap', async (t) => {
  const tempRepo = await mkdtemp(join(tmpdir(), 'kaira-ledger-llm-carry-'));
  t.after(() => rm(tempRepo, { recursive: true, force: true }));

  await mkdir(join(tempRepo, 'cli'), { recursive: true });
  await writeFile(join(tempRepo, 'package.json'), JSON.stringify({ name: 'demo', bin: './cli/main.mjs' }), 'utf8');
  await writeFile(join(tempRepo, 'cli', 'main.mjs'), 'export function main() { return 1; }\n', 'utf8');

  const priorLedger = await buildCoverageLedger({
    repoRoot: tempRepo,
    profile: 'llm',
    repoFilePaths: ['package.json', 'cli/main.mjs'],
    archetypes: ['cli'],
    executedAdapters: ['graph-ast'],
    findings: [
      {
        adapterId: 'second-opinion',
        ruleId: 'llm/logic-bug',
        attackClass: 'DESKTOP-MOBILE-AND-LOCAL-IPC',
        verdict: 'confirmed',
        path: 'cli/main.mjs',
        fingerprint: 'a'.repeat(64),
      },
    ],
  });
  const priorUnit = priorLedger.units.find((u) => u.attackClass === 'DESKTOP-MOBILE-AND-LOCAL-IPC');
  assert.equal(priorUnit.status, 'covered');
  assert.equal(priorUnit.evidenceKind, 'llm-verified');

  // Edit source so startingPathHashes mismatch, while current run performs fresh llm-verified check
  await writeFile(join(tempRepo, 'cli', 'main.mjs'), 'export function main() { return 2; }\n', 'utf8');
  const currentLedger = await buildCoverageLedger({
    repoRoot: tempRepo,
    profile: 'llm',
    repoFilePaths: ['package.json', 'cli/main.mjs'],
    archetypes: ['cli'],
    executedAdapters: ['graph-ast'],
    priorLedger,
    findings: [
      {
        adapterId: 'second-opinion',
        ruleId: 'llm/logic-bug',
        attackClass: 'DESKTOP-MOBILE-AND-LOCAL-IPC',
        verdict: 'confirmed',
        path: 'cli/main.mjs',
        fingerprint: 'b'.repeat(64),
      },
    ],
  });
  const currentUnit = currentLedger.units.find((u) => u.attackClass === 'DESKTOP-MOBILE-AND-LOCAL-IPC');
  assert.equal(currentUnit.status, 'covered');
  assert.equal(currentUnit.evidenceKind, 'llm-verified');
  assert.equal(currentUnit.priorStatus, 'prior_confirmed_changed_source');

  // 5 MiB CONFIG_JSON_LIMITS cap enforcement
  const oversized = '{"pad":"' + 'x'.repeat(5 * 1024 * 1024 + 64) + '"}';
  assert.throws(() => parseAndValidateCoverageLedger(oversized), /exceeds maxInputBytes/i);

  // Symlink escaping repoRoot must be ignored by computeStartingPathHashes
  const outsideFile = join(tempRepo, '..', `outside-${process.pid}-${Date.now()}.txt`);
  await writeFile(outsideFile, 'outside secret', 'utf8');
  t.after(() => rm(outsideFile, { force: true }));
  const linkPath = join(tempRepo, 'cli', 'escape.mjs');
  let symlinkCreated = false;
  try {
    await symlink(outsideFile, linkPath);
    symlinkCreated = true;
  } catch (err) {
    void err;
  }
  if (symlinkCreated) {
    const hashes = await computeStartingPathHashes(tempRepo, ['cli/main.mjs', 'cli/escape.mjs']);
    assert.equal(typeof hashes['cli/main.mjs'], 'string');
    assert.equal(hashes['cli/escape.mjs'], undefined);
  }
});
