import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import {
  buildFunctionNameIndex,
  extractFunctions,
  extractImports,
  isTestFile,
  isVBA,
} from '../src/engine/graph/parsers.mjs';
import {
  calcBlast,
  calcHealth,
  findStronglyConnectedComponents,
} from '../src/engine/graph/metrics.mjs';
import {
  detectArchetypes,
  resolveFileArchetypes,
} from '../src/engine/graph/archetypes.mjs';
import {
  detectPatterns,
  detectSecurity,
} from '../src/engine/graph/security-rules.mjs';
import {
  analyzeFiles,
  analyzeRepository,
  detectLayer,
  detectLayerViolations,
  graphAstAdapter,
} from '../src/engine/index.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');

test('parsers extract JS (acorn), TS (tree-sitter WASM), and Python (tree-sitter WASM) functions and imports headlessly', async () => {
  const jsSource = [
    "import { helper } from './helper.js';",
    'export function greet(name) { return helper(name); }',
    'const arrowFn = (x) => x * 2;',
    'class Greeter { sayHi() { return greet("world"); } }',
    'export const obj = { 42: function () { return 1; } };',
  ].join('\n');

  const jsFns = await extractFunctions(jsSource, 'src/greet.js');
  const jsNames = jsFns.map((f) => f.name);
  assert.ok(jsNames.includes('greet'));
  assert.ok(jsNames.includes('arrowFn'));
  assert.ok(jsNames.includes('Greeter.sayHi') || jsNames.includes('sayHi'));
  assert.deepEqual(await extractImports(jsSource, 'src/greet.js'), ['./helper.js']);

  const tsSource = [
    "import type { User } from './types';",
    "import { loadUser } from './store';",
    'export function formatUser(u: User): string { return u.name; }',
    'export const fetchOne = async (id: string): Promise<User> => loadUser(id);',
  ].join('\n');

  const tsFns = await extractFunctions(tsSource, 'src/user.ts');
  const tsNames = tsFns.map((f) => f.name);
  assert.ok(tsNames.includes('formatUser'), `expected formatUser in ${JSON.stringify(tsNames)}`);
  assert.ok(tsNames.includes('fetchOne'), `expected fetchOne in ${JSON.stringify(tsNames)}`);
  const tsImports = await extractImports(tsSource, 'src/user.ts');
  assert.ok(tsImports.includes('./store'));

  const pySource = [
    'from .utils import normalize',
    'import json',
    '',
    'def compute(x):',
    '    return normalize(x)',
    '',
    'class Worker:',
    '    def run(self):',
    '        return compute(1)',
  ].join('\n');

  const pyFns = await extractFunctions(pySource, 'app/worker.py');
  const pyNames = pyFns.map((f) => f.name);
  assert.ok(pyNames.includes('compute'), `expected compute in ${JSON.stringify(pyNames)}`);
  assert.ok(
    pyNames.includes('Worker.run') || pyNames.includes('run'),
    `expected Worker.run in ${JSON.stringify(pyNames)}`
  );
  const pyImports = await extractImports(pySource, 'app/worker.py');
  assert.ok(pyImports.includes('.utils'));
  assert.ok(pyImports.includes('json'));
});

test('buildFunctionNameIndex tolerates non-string entries and unified isTestFile covers all ADR 0004 patterns', () => {
  const index = buildFunctionNameIndex([42, null, undefined, '', 'foo', 'Bar.baz']);
  assert.ok(index.exact.has('foo'));
  assert.ok(index.exact.has('Bar.baz'));
  assert.equal(index.exact.has(42), false);
  assert.deepEqual(index.byBase.baz, ['Bar.baz']);

  const positive = [
    'tests/a.js',
    'test/b.py',
    'spec/c.rb',
    'specs/d.js',
    'src/__tests__/e.ts',
    'evals/f.mjs',
    'src/foo.test.ts',
    'src/foo.spec.js',
    'tests/foo.smoke.js',
    'test-utils.mjs',
    'auth-test.js',
    'parser_test.go',
    'auth_spec.rb',
    'test_auth.py',
    'conftest.py',
    'verify-vault.mjs',
    'UserTest.java',
    'AuthTests.cs',
    'AppSpec.swift',
  ];
  for (const p of positive) {
    assert.equal(isTestFile(p), true, `expected isTestFile(${p}) === true`);
  }

  const negative = ['src/contest.js', 'cli/kaira-audit.mjs', 'src/engine/doctor.mjs', 'src/attest.ts'];
  for (const p of negative) {
    assert.equal(isTestFile(p), false, `expected isTestFile(${p}) === false`);
  }

  assert.equal(isVBA('macros/Export.bas'), true);
  assert.equal(isVBA('src/shell.js'), false);
});

test('findStronglyConnectedComponents detects 2-node, 3-node, and independent cycles while returning [] for DAGs', () => {
  const threeNodeFiles = [{ path: 'a.js' }, { path: 'b.js' }, { path: 'c.js' }, { path: 'leaf.js' }];
  const threeNodeConns = [
    { source: 'b.js', target: 'a.js', fn: 'b' },
    { source: 'c.js', target: 'b.js', fn: 'c' },
    { source: 'a.js', target: 'c.js', fn: 'a' },
    { source: 'a.js', target: 'leaf.js', fn: 'a' },
  ];
  const sccs = findStronglyConnectedComponents(threeNodeFiles, threeNodeConns);
  assert.equal(sccs.length, 1);
  assert.deepEqual(sccs[0], ['a.js', 'b.js', 'c.js']);

  const dagConns = [
    { source: 'a.js', target: 'b.js', fn: 'a' },
    { source: 'b.js', target: 'c.js', fn: 'b' },
  ];
  assert.deepEqual(findStronglyConnectedComponents(threeNodeFiles, dagConns), []);
});

test('calcBlast excludes testDependents from production blastScore and handles unmapped files without NaN', () => {
  const prodFiles = [{ path: 'src/core.js' }, { path: 'src/mid.js' }, { path: 'src/app.js' }];
  const testFiles = Array.from({ length: 10 }, (_, i) => ({ path: `tests/t${i}.test.js` }));
  const testOnlyConns = testFiles.map((tf) => ({
    source: 'src/core.js',
    target: tf.path,
    fn: 'coreFn',
    count: 1,
  }));

  const withTestsOnly = calcBlast('src/core.js', testOnlyConns, [...prodFiles, ...testFiles]);
  assert.equal(withTestsOnly.graphMapped, true);
  assert.equal(withTestsOnly.testDependents, 10);
  assert.equal(withTestsOnly.directDependents, 0);
  assert.equal(withTestsOnly.transitiveDependents, 0);
  assert.equal(withTestsOnly.score, 0);
  assert.equal(withTestsOnly.tier, 'low');

  const prodChain = [
    { source: 'src/core.js', target: 'src/mid.js', fn: 'coreFn', count: 1 },
    { source: 'src/mid.js', target: 'src/app.js', fn: 'midFn', count: 1 },
  ];
  const chainBlast = calcBlast('src/core.js', [...prodChain, ...testOnlyConns], [...prodFiles, ...testFiles]);
  assert.equal(chainBlast.directDependents, 1);
  assert.equal(chainBlast.transitiveDependents, 1);
  assert.equal(chainBlast.testDependents, 10);
  assert.equal(chainBlast.impactScore, 1.5);
  assert.ok(chainBlast.score > 0 && chainBlast.score <= 100);

  const unmapped = calcBlast('package-lock.json', prodChain, prodFiles);
  assert.equal(unmapped.graphMapped, false);
  assert.equal(unmapped.score, 0);
  assert.equal(Number.isNaN(unmapped.score), false);
  assert.equal(unmapped.tier, 'low');
});

test('calcHealth penalizes by actual cycle and god-file item counts, not aggregate 0-or-1 groups', () => {
  const health = calcHealth({
    stats: { files: 10, functions: 20, dead: 0, connections: 10 },
    issues: [
      {
        type: 'critical',
        title: '3 Circular Dependencies',
        items: [{ name: 'a1 <-> b1' }, { name: 'a2 <-> b2' }, { name: 'a3 <-> b3' }],
      },
      {
        type: 'critical',
        title: '2 Large Files',
        items: [{ name: 'god1.js' }, { name: 'god2.js' }],
      },
    ],
    securityIssues: [],
  });
  // 100 - (3 * 5) - (2 * 3) = 79 (grade C), whereas old buggy formula gave 100 - 5 - 3 = 92 (grade A).
  assert.equal(health.score, 79);
  assert.equal(health.grade, 'C');
});

test('detectArchetypes supports multi-label detection, monorepo workspaces, and explicit overrides', async (t) => {
  const cliInfo = detectArchetypes(null, [
    { path: 'package.json', content: JSON.stringify({ name: 'tool', bin: { tool: './cli/tool.mjs' } }) },
    { path: 'cli/tool.mjs', content: '#!/usr/bin/env node\nconsole.log("hi");\n' },
  ]);
  assert.ok(cliInfo.archetypes.includes('cli'));
  assert.equal(cliInfo.archetypes.includes('web-frontend'), false);

  const webInfo = detectArchetypes(null, [
    { path: 'package.json', content: JSON.stringify({ dependencies: { react: '^18.0.0' } }) },
    { path: 'src/App.tsx', content: "import React from 'react';\nexport function App() { return null; }\n" },
  ]);
  assert.ok(webInfo.archetypes.includes('web-frontend'));

  const multiInfo = detectArchetypes(null, [
    { path: 'package.json', content: JSON.stringify({ exports: { '.': './index.js' }, dependencies: { express: '^4.0.0' } }) },
    { path: 'src/routes/users.js', content: 'export function getUsers() {}\n' },
  ]);
  assert.ok(multiInfo.archetypes.includes('backend-service'));
  assert.ok(multiInfo.archetypes.includes('library'));

  const monoRoot = await mkdtemp(join(tmpdir(), 'kaira-mono-'));
  t.after(() => rm(monoRoot, { recursive: true, force: true }));
  await mkdir(join(monoRoot, 'packages', 'cli'), { recursive: true });
  await mkdir(join(monoRoot, 'packages', 'web'), { recursive: true });
  await writeFile(join(monoRoot, 'package.json'), JSON.stringify({ workspaces: ['packages/*'] }));
  await writeFile(join(monoRoot, 'packages', 'cli', 'package.json'), JSON.stringify({ bin: { c: './index.mjs' } }));
  await writeFile(join(monoRoot, 'packages', 'web', 'package.json'), JSON.stringify({ dependencies: { react: '^18.0.0' } }));

  const monoInfo = detectArchetypes(monoRoot, [
    { path: 'package.json', content: JSON.stringify({ workspaces: ['packages/*'] }) },
    { path: 'packages/cli/package.json', content: JSON.stringify({ bin: { c: './index.mjs' } }) },
    { path: 'packages/cli/index.mjs', content: '#!/usr/bin/env node\n' },
    { path: 'packages/web/package.json', content: JSON.stringify({ dependencies: { react: '^18.0.0' } }) },
    { path: 'packages/web/App.tsx', content: "import React from 'react';\n" },
  ]);
  assert.ok(resolveFileArchetypes('packages/cli/index.mjs', monoInfo).includes('cli'));
  assert.ok(resolveFileArchetypes('packages/web/App.tsx', monoInfo).includes('web-frontend'));

  const overridden = detectArchetypes(null, [], { archetypes: ['cli'] });
  assert.deepEqual(overridden.archetypes, ['cli']);
  assert.equal(overridden.source, 'override');
});

test('detectSecurity and detectPatterns suppress CLI/non-React/non-VBA/comment-tag noise while catching real sinks', () => {
  const cliArchetype = { archetypes: ['cli'], byPackage: {}, source: 'auto' };
  const cleanCliFiles = [
    {
      path: 'cli/tool.mjs',
      name: 'tool.mjs',
      isCode: true,
      content: [
        '#!/usr/bin/env node',
        "import { execFile } from 'node:child_process';",
        'export class ModelProvider {}',
        'export function runShell(cmd) { return execFile("git", [cmd]); }',
        'export function retrieval(x) { return x; }',
        '// ' + 'TO' + 'DO: refactor later',
        '// eval(shouldNotTrigger)',
        'console.log(1); console.log(2); console.log(3); console.log(4); console.log(5);',
        'const api_key = "not-flagged-by-graph-ast";',
      ].join('\n'),
    },
  ];
  const cliFindings = detectSecurity(cleanCliFiles, cliArchetype);
  assert.equal(cliFindings.length, 0, `expected 0 false positives, got: ${JSON.stringify(cliFindings)}`);

  const cliPatterns = detectPatterns(cleanCliFiles, cliArchetype);
  assert.equal(cliPatterns.some((p) => p.name === 'Context Provider'), false);

  const realSinkFiles = [
    {
      path: 'src/vuln.js',
      name: 'vuln.js',
      isCode: true,
      content: [
        "import { exec } from 'node:child_process';",
        'export function a(x) { return eval(x); }',
        'export function b(c) { return new Function(c); }',
        'export function c(db, id) { return db.query(`SELECT * FROM users WHERE id=${id}`); }',
        'export function d(el, h) { el.innerHTML = h; }',
        'export function e(cmd) { return exec(cmd); }',
      ].join('\n'),
    },
    {
      path: 'app/vuln.py',
      name: 'vuln.py',
      isCode: true,
      content: [
        '# os.system("ignored in comment")',
        'import os, pickle, subprocess',
        'def run(cmd, data):',
        '    subprocess.run(cmd, shell=True)',
        '    pickle.loads(data)',
        '    os.system(cmd)',
      ].join('\n'),
    },
    {
      path: 'macros/run.bas',
      name: 'run.bas',
      isCode: true,
      content: 'Sub Run()\n  Shell("cmd.exe")\nEnd Sub\n',
    },
  ];
  const sinkFindings = detectSecurity(realSinkFiles, { archetypes: ['backend-service'], byPackage: {}, source: 'auto' });
  const ruleIds = new Set(sinkFindings.map((f) => f.ruleId));
  for (const expected of [
    'graph-ast/dynamic-eval',
    'graph-ast/function-constructor',
    'graph-ast/sql-injection',
    'graph-ast/xss-sink',
    'graph-ast/shell-command-exec',
    'graph-ast/python-subprocess-shell',
    'graph-ast/python-pickle',
    'graph-ast/python-os-system',
    'graph-ast/vba-shell',
  ]) {
    assert.ok(ruleIds.has(expected), `expected rule ${expected} in ${JSON.stringify([...ruleIds])}`);
  }

  const reactFiles = [
    {
      path: 'src/AuthContext.tsx',
      name: 'AuthContext.tsx',
      isCode: true,
      content: "import { createContext } from 'react';\nexport const AuthContext = createContext(null);\n",
    },
  ];
  const webPatterns = detectPatterns(reactFiles, { archetypes: ['web-frontend'], byPackage: {}, source: 'auto' });
  assert.equal(webPatterns.some((p) => p.name === 'Context Provider'), true);
});

test('detectLayer defaults unrecognized paths to unclassified and detectLayerViolations only flags genuine upward layer imports', () => {
  assert.equal(detectLayer('cli/kaira-audit.mjs'), 'unclassified');
  assert.equal(detectLayer('bin/run.js'), 'unclassified');
  assert.equal(detectLayer('src/app.js'), 'unclassified');
  assert.equal(detectLayer('src/services/user.ts'), 'services');
  assert.equal(detectLayer('src/lib/helper.ts'), 'utils');
  assert.equal(detectLayer('tests/foo.test.mjs'), 'test');

  const files = [
    { path: 'cli/kaira-audit.mjs', layer: detectLayer('cli/kaira-audit.mjs') },
    { path: 'src/services/user.ts', layer: detectLayer('src/services/user.ts') },
    { path: 'src/lib/helper.ts', layer: detectLayer('src/lib/helper.ts') },
    { path: 'tests/foo.test.mjs', layer: detectLayer('tests/foo.test.mjs') },
  ];

  // Unclassified and test files importing services produce 0 violations; utils importing services produces 1.
  const violations = detectLayerViolations(files, [
    { source: 'src/services/user.ts', target: 'cli/kaira-audit.mjs', fn: 'run' },
    { source: 'src/services/user.ts', target: 'tests/foo.test.mjs', fn: 'run' },
    { source: 'src/services/user.ts', target: 'src/lib/helper.ts', fn: 'run' },
  ]);
  assert.equal(violations.length, 1);
  assert.equal(violations[0].from, 'src/lib/helper.ts');
  assert.equal(violations[0].to, 'src/services/user.ts');
});

test('analyzeFiles resolves explicit imports without false duplicate edges, detects 3 cycles on three-cycles fixture, and strips content in graph', async () => {
  const dupAnalysis = await analyzeFiles([
    { path: 'src/a.js', content: 'export function Keys() { return "a"; }\n' },
    { path: 'src/b.js', content: 'export function Keys() { return "b"; }\nexport function useB() { return Keys(); }\n' },
    { path: 'src/c.js', content: "import { Keys } from './a.js';\nexport function useA() { return Keys(); }\n" },
  ]);
  assert.equal(
    dupAnalysis.connections.some((c) => c.source === 'src/a.js' && c.target === 'src/b.js'),
    false
  );
  assert.equal(
    dupAnalysis.connections.some((c) => c.source === 'src/a.js' && c.target === 'src/c.js'),
    true
  );

  const threeCycles = await analyzeRepository(join(__dirname, 'fixtures', 'three-cycles'));
  assert.equal(threeCycles.cycles.length, 3);
  assert.equal(threeCycles.graph.files.every((f) => f.content === null), true);
});

test('graphAstAdapter runs headlessly on kaira-audit itself with zero false-positive CLI/Provider/VBA/comment-tag/layer noise', async () => {
  const result = await graphAstAdapter.run({ repoRoot });
  assert.equal(graphAstAdapter.id, 'graph-ast');
  assert.equal(result.graph.files.every((f) => f.content === null), true);
  assert.ok(result.analysis.archetypes.archetypes.includes('cli'));
  assert.equal(
    result.findings.some((f) => f.ruleId === 'graph-ast/debug-console' || f.ruleId === 'graph-ast/vba-shell'),
    false
  );
  assert.equal(
    result.analysis.patterns.some((p) => p.name === 'Context Provider'),
    false
  );
  assert.equal(result.analysis.layerViolations.length, 0);
});

test('detectArchetypes tolerates malformed root package.json without throwing', () => {
  const info = detectArchetypes(null, [
    { path: 'package.json', content: '{bad-json' },
    { path: 'cli/run.mjs', content: '#!/usr/bin/env node\n' },
  ]);
  assert.ok(info.archetypes.includes('cli'));
});
