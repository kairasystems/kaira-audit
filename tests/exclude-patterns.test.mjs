import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { compileExcludePatterns, matchesExcludePattern } from '../src/engine/fs/exclude.mjs';
import { collectRepoFiles } from '../src/engine/fs/collect.mjs';

function matches(pattern, path, name = path.split('/').pop()) {
  return matchesExcludePattern(compileExcludePatterns(pattern), path, name);
}

test('exclude globs match files, directories, and nested segments', () => {
  assert.equal(matches('vendor/**', 'vendor/tree-sitter/runtime.wasm'), true);
  assert.equal(matches('**/cache/**', 'packages/app/cache/data.json'), true);
  assert.equal(matches('**/cache/**', 'cache/data.json'), true);
  assert.equal(matches('*.min.js', 'assets/app.min.js'), true);
  assert.equal(matches('file-?.js', 'src/file-a.js'), true);
  assert.equal(matches('cache', 'packages/cache/data.json', 'data.json'), true);
});

test('exclude globs remain path-aware and anchored', () => {
  assert.equal(matches('*.min.js', 'assets/app.js'), false);
  assert.equal(matches('src/*.js', 'src/nested/app.js'), false);
  assert.equal(matches('src/*.js', 'src/app.js'), true);
  assert.equal(matches('cache', 'packages/cacheable/data.json', 'data.json'), false);
});

test('regular-expression syntax in user patterns is matched literally', () => {
  assert.equal(matches('[abc].js', 'src/[abc].js'), true);
  assert.equal(matches('[abc].js', 'src/a.js'), false);
  assert.equal(matches('module(1).js', 'src/module(1).js'), true);
  assert.equal(matches('module(1).js', 'src/module1.js'), false);
});

test('collectRepoFiles sorts POSIX paths and prunes default ignores including .kaira-audit and custom excludes', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'kaira-collect-'));
  t.after(() => rm(root, { recursive: true, force: true }));

  await mkdir(join(root, 'src'), { recursive: true });
  await mkdir(join(root, '.kaira-audit'), { recursive: true });
  await mkdir(join(root, 'node_modules', 'pkg'), { recursive: true });
  await mkdir(join(root, 'vendor'), { recursive: true });
  await mkdir(join(root, '.git'), { recursive: true });
  await mkdir(join(root, 'generated'), { recursive: true });

  await writeFile(join(root, 'src', 'b.js'), 'export const b = 2;\n');
  await writeFile(join(root, 'src', 'a.js'), 'export const a = 1;\n');
  await writeFile(join(root, '.kaira-audit', 'graph.json'), '{}\n');
  await writeFile(join(root, 'node_modules', 'pkg', 'index.js'), 'export {};\n');
  await writeFile(join(root, 'vendor', 'lib.js'), 'export {};\n');
  await writeFile(join(root, '.git', 'HEAD'), 'ref: refs/heads/main\n');
  await writeFile(join(root, 'generated', 'out.js'), 'export {};\n');

  const files = collectRepoFiles(root, {
    excludePatterns: compileExcludePatterns(['generated/**']),
  });

  assert.deepEqual(
    files.map((f) => f.path),
    ['src/a.js', 'src/b.js']
  );
  assert.equal(files[0].folder, 'src');
});
