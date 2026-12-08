import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');
const testsDir = join(repoRoot, 'tests');
const SEQUENTIAL_PERF_TEST = 'large-repo-performance.test.mjs';

/**
 * Run all active test suites, executing the wall-clock performance test
 * sequentially afterward so parallel CPU load does not skew its timing guard.
 */
function runNodeTestFiles(files) {
  if (files.length === 0) return 0;
  const result = spawnSync(process.execPath, ['--test', ...files], {
    cwd: repoRoot,
    stdio: 'inherit',
  });
  if (result.error) throw result.error;
  return result.status ?? 1;
}

const allTestFiles = readdirSync(testsDir)
  .filter((name) => name.endsWith('.test.mjs'))
  .sort();

const parallelFiles = allTestFiles
  .filter((name) => name !== SEQUENTIAL_PERF_TEST)
  .map((name) => join('tests', name));
const hasPerfTest = allTestFiles.includes(SEQUENTIAL_PERF_TEST);

const parallelStatus = runNodeTestFiles(parallelFiles);
if (parallelStatus !== 0) {
  process.exit(parallelStatus);
}

if (hasPerfTest) {
  const perfStatus = runNodeTestFiles([join('tests', SEQUENTIAL_PERF_TEST)]);
  process.exit(perfStatus);
}
