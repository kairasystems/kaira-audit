import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  ARTIFACT_JSON_LIMITS,
  CONFIG_JSON_LIMITS,
  JsonSafetyError,
  assertSafeIdentifier,
  decodeUtf8Fatal,
  escapeDiagnosticText,
  isWindowsReservedDeviceName,
  parseJsonSafe,
  preflightJsonText,
  readJsonFileSafe,
  readJsonFileSafeSync,
} from '../src/engine/json-safety.mjs';
import { ConfigValidationError, loadRepoConfig } from '../src/engine/config.mjs';
import { BaselineConfigError, loadBaseline, loadWaivers } from '../src/engine/ratchet.mjs';
import { writeAuditBundle } from '../src/engine/bundle.mjs';
import { ViewerBundleError, loadBundleFromDir } from '../src/viewer/server.mjs';
import { parseAdapterJson } from '../src/engine/adapters/shared.mjs';

test('escapeDiagnosticText escapes controls, lone surrogates, BiDi, tags, and zero-width chars', () => {
  const input = 'ok\x00\x1F\x7F\u2028\u202Eabc\u{E0041}\u200B\uFEFF\uD800';
  const escaped = escapeDiagnosticText(input);
  assert.equal(
    escaped,
    'ok\\u0000\\u001F\\u007F\\u2028\\u202Eabc\\u{E0041}\\u200B\\uFEFF\\uD800'
  );
});

test('isWindowsReservedDeviceName and assertSafeIdentifier reject reserved names and escape errors', () => {
  for (const name of ['CON', 'con', 'prn.txt', 'dir/AUX.json', 'a\\NUL.. ', 'CLOCK$', 'COM1', 'com9', 'LPT1', 'lpt9.log']) {
    assert.equal(isWindowsReservedDeviceName(name), true, `expected ${name} to be reserved`);
    assert.throws(
      () => assertSafeIdentifier(name, 'artifact'),
      (err) => err instanceof JsonSafetyError && err.exitCode === 2
    );
  }
  for (const okName of ['config.json', 'console', 'lpt10', 'com0', 'src/normal.mjs']) {
    assert.equal(isWindowsReservedDeviceName(okName), false, `expected ${okName} to be safe`);
    assert.equal(assertSafeIdentifier(okName, 'artifact'), okName);
  }
  const err = new JsonSafetyError('bad\x07\u202Emsg');
  assert.equal(err.exitCode, 2);
  assert.equal(err.message, 'bad\\u0007\\u202Emsg');
});

test('decodeUtf8Fatal rejects invalid UTF-8 bytes, lone surrogates, and oversized payloads', () => {
  assert.equal(CONFIG_JSON_LIMITS.maxInputBytes, 5 * 1024 * 1024);
  assert.equal(ARTIFACT_JSON_LIMITS.maxInputBytes, 50 * 1024 * 1024);
  assert.equal(CONFIG_JSON_LIMITS.maxDepth, 64);

  assert.equal(decodeUtf8Fatal(Buffer.from('{"ok":true}', 'utf8')), '{"ok":true}');

  const invalidUtf8 = Buffer.from([0x7b, 0x22, 0xff, 0xfe, 0x22, 0x7d]);
  assert.throws(
    () => decodeUtf8Fatal(invalidUtf8, { label: 'test.json' }),
    (err) => err instanceof JsonSafetyError && err.exitCode === 2 && /UTF-8/i.test(err.message)
  );

  assert.throws(
    () => decodeUtf8Fatal('bad\uD800', { label: 'test.json' }),
    (err) => err instanceof JsonSafetyError && err.exitCode === 2
  );

  assert.throws(
    () => decodeUtf8Fatal(Buffer.alloc(128, 0x20), { maxInputBytes: 64, label: 'big.json' }),
    (err) => err instanceof JsonSafetyError && err.exitCode === 2 && /exceeds/i.test(err.message)
  );
});

test('preflightJsonText and parseJsonSafe enforce depth, collection, field, and value bounds', () => {
  const depth64 = '['.repeat(64) + '1' + ']'.repeat(64);
  assert.doesNotThrow(() => preflightJsonText(depth64));

  const depth65 = '['.repeat(65) + '1' + ']'.repeat(65);
  assert.throws(
    () => parseJsonSafe(depth65, { label: 'deep.json' }),
    (err) => err instanceof JsonSafetyError && /depth/i.test(err.message)
  );

  assert.throws(
    () => parseJsonSafe('[1,2,3,4]', { maxCollectionItems: 3 }),
    (err) => err instanceof JsonSafetyError && /collection|array|items/i.test(err.message)
  );

  assert.throws(
    () => parseJsonSafe('{"a":1,"b":2,"c":3}', { maxObjectFields: 2 }),
    (err) => err instanceof JsonSafetyError && /field|object/i.test(err.message)
  );

  assert.throws(
    () => parseJsonSafe('{"a":[1,2],"b":[3,4]}', { maxPreflightValues: 5 }),
    (err) => err instanceof JsonSafetyError && /values/i.test(err.message)
  );

  const trickyStrings = JSON.stringify({
    braces: '[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[',
    escaped: 'quote:\\" backslash:\\\\ end',
  });
  const parsed = parseJsonSafe(trickyStrings);
  assert.equal(parsed.escaped, 'quote:\\" backslash:\\\\ end');

  assert.throws(
    () => parseJsonSafe('{"bad": \x01\u202E}'),
    (err) =>
      err instanceof JsonSafetyError &&
      err.exitCode === 2 &&
      !err.message.includes('\x01') &&
      !err.message.includes('\u202E')
  );
});

test('readJsonFileSafe and readJsonFileSafeSync enforce stat size bounds and fatal UTF-8', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'kaira-json-safety-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const validFile = join(dir, 'valid.json');
  await writeFile(validFile, '{"hello":"world"}', 'utf8');
  assert.deepEqual(await readJsonFileSafe(validFile), { hello: 'world' });
  assert.deepEqual(readJsonFileSafeSync(validFile), { hello: 'world' });

  const bigFile = join(dir, 'big.json');
  await writeFile(bigFile, '{"a":"' + 'x'.repeat(200) + '"}', 'utf8');
  await assert.rejects(
    () => readJsonFileSafe(bigFile, { maxInputBytes: 64 }),
    (err) => err instanceof JsonSafetyError && err.exitCode === 2 && /maxInputBytes/i.test(err.message)
  );
  assert.throws(
    () => readJsonFileSafeSync(bigFile, { maxInputBytes: 64 }),
    (err) => err instanceof JsonSafetyError && err.exitCode === 2 && /maxInputBytes/i.test(err.message)
  );

  const badUtf8File = join(dir, 'bad-utf8.json');
  await writeFile(badUtf8File, Buffer.from([0x7b, 0xff, 0x7d]));
  await assert.rejects(
    () => readJsonFileSafe(badUtf8File),
    (err) => err instanceof JsonSafetyError && err.exitCode === 2 && /UTF-8/i.test(err.message)
  );
  assert.throws(
    () => readJsonFileSafeSync(badUtf8File),
    (err) => err instanceof JsonSafetyError && err.exitCode === 2 && /UTF-8/i.test(err.message)
  );
});

test('config, ratchet, bundle, viewer, and adapter boundaries enforce json-safety bounds', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'kaira-json-boundaries-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  // 1. config.mjs: depth > 64, Windows reserved configPath, escaped error
  const deepConfig = '{"exclude":' + '['.repeat(65) + '"x"' + ']'.repeat(65) + '}';
  await writeFile(join(dir, '.kaira-audit.json'), deepConfig, 'utf8');
  await assert.rejects(
    () => loadRepoConfig(dir),
    (err) => err instanceof ConfigValidationError && err.exitCode === 2 && /maxDepth/i.test(err.message)
  );

  await writeFile(
    join(dir, '.kaira-audit.json'),
    JSON.stringify({ adapters: { ruff: { configPath: 'CON.toml' } } }),
    'utf8'
  );
  await assert.rejects(
    () => loadRepoConfig(dir),
    (err) => err instanceof ConfigValidationError && err.exitCode === 2 && /reserved/i.test(err.message)
  );

  await writeFile(join(dir, '.kaira-audit.json'), '{"profile": "fast\x07\u202E"}', 'utf8');
  await assert.rejects(
    () => loadRepoConfig(dir),
    (err) =>
      err instanceof ConfigValidationError &&
      !err.message.includes('\x07') &&
      !err.message.includes('\u202E')
  );

  // 2. ratchet.mjs: depth > 64 and invalid UTF-8
  await writeFile(join(dir, '.kaira-audit.baseline.json'), '['.repeat(66) + '1' + ']'.repeat(66), 'utf8');
  await assert.rejects(
    () => loadBaseline(dir),
    (err) => err instanceof BaselineConfigError && err.exitCode === 2 && /maxDepth/i.test(err.message)
  );
  await writeFile(join(dir, '.kaira-audit.waivers.json'), Buffer.from([0x7b, 0xff, 0x7d]));
  await assert.rejects(
    () => loadWaivers(dir),
    (err) => err instanceof BaselineConfigError && err.exitCode === 2 && /UTF-8/i.test(err.message)
  );

  // 3. bundle.mjs: Windows reserved device name in repo metadata
  await assert.rejects(
    () =>
      writeAuditBundle(join(dir, 'bundle-reserved'), {
        sarifLog: { version: '2.1.0', runs: [] },
        graph: { files: [], connections: [], cycles: [], stats: { files: 0 } },
        manifestMeta: { repo: 'NUL' },
      }),
    (err) => err.exitCode === 2 && /reserved/i.test(err.message)
  );

  // 4. viewer/server.mjs: depth > 64 in graph.json fails closed with ViewerBundleError
  const bundleDir = join(dir, 'bundle-bad');
  await writeAuditBundle(bundleDir, {
    sarifLog: { version: '2.1.0', runs: [] },
    graph: { files: [], connections: [], cycles: [], stats: { files: 0 } },
    manifestMeta: { repo: 'safe-repo' },
  });
  await writeFile(join(bundleDir, 'graph.json'), '{"deep":' + '['.repeat(65) + '1' + ']'.repeat(65) + '}', 'utf8');
  await assert.rejects(
    () => loadBundleFromDir(bundleDir),
    (err) => err instanceof ViewerBundleError && err.exitCode === 2 && /maxDepth/i.test(err.message)
  );

  // 5. adapters/shared.mjs: depth > 64 rejects before JSON.parse
  assert.throws(
    () => parseAdapterJson('['.repeat(66) + '1' + ']'.repeat(66), 'semgrep', 'object'),
    (err) => /maxDepth/i.test(err.message)
  );

  // 6. Malformed JSON diagnostics must never disclose raw input content
  const sentinel = 'SECRET_SENTINEL_DO_NOT_DISCLOSE';
  assert.throws(
    () => parseJsonSafe(`{bad_${sentinel}: 1}`, { label: 'secret-config.json' }),
    (err) =>
      err instanceof JsonSafetyError &&
      err.message.includes('secret-config.json') &&
      !err.message.includes(sentinel)
  );
});
