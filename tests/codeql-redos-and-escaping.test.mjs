import test from 'node:test';
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';

import { renderMarkdownReport } from '../src/engine/reporters/markdown.mjs';
import { containsSecretPattern, extractAssignmentLhs, scrubString } from '../src/engine/redaction.mjs';
import { isWindowsReservedDeviceName } from '../src/engine/json-safety.mjs';
import { stripCommentsAndPreserveLines } from '../src/engine/graph/parsers.mjs';
import { parseAndGroundLlmResponse } from '../src/engine/adapters/second-opinion.mjs';
import { scanHygieneCompliance } from '../src/engine/adapters/hygiene-compliance.mjs';
import { scanAgentSurfaceFiles } from '../src/engine/adapters/agent-surface.mjs';

test('renderMarkdownReport escapes backslashes and pipes inside table code spans', () => {
  const md = renderMarkdownReport({
    sarifLog: {
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'kaira-audit', properties: { kaira: { adapterId: 'test' } } } },
          results: [
            {
              ruleId: 'test\\rule|pipe',
              level: 'warning',
              message: { text: 'cell' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src\\a|b.mjs' },
                    region: { startLine: 10 },
                  },
                },
              ],
            },
          ],
        },
      ],
    },
    manifest: {
      repo: 'demo',
      profile: 'fast',
      toolVersion: '1.0.5',
      summary: { total: 1, errors: 0, warnings: 1, notes: 0, suppressed: 0 },
    },
  });

  assert.match(md, /`test\\\\rule\\\|pipe`/);
  assert.match(md, /`src\\\\a\\\|b\.mjs:10`/);
});

test('stripCommentsAndPreserveLines preserves strings, line numbers, and handles edge cases accurately', () => {
  const py = stripCommentsAndPreserveLines(
    'a = "http://x#y"\n# full comment\nb = """multi\n# inside\n""" # trailing\n',
    'mod.py'
  );
  assert.equal(py, 'a = "http://x#y"\n\nb = """multi\n# inside\n""" \n');

  const js = stripCommentsAndPreserveLines(
    'const s = "// not a comment"; /* c1\nc2 */ const t = `a /* b */`; // eol\nconst u = 1;',
    'mod.mjs'
  );
  assert.equal(js.split('\n').length, 3);
  assert.match(js, /"\/\/ not a comment"/);
  assert.match(js, /`a \/\* b \*\/`/);
  assert.ok(!js.includes('c1'));
  assert.ok(!js.includes('eol'));
});

test('redaction handles assignment LHS, complete/truncated PEM blocks, and multiple URL credentials', () => {
  assert.equal(extractAssignmentLhs('export const api_token = "abcd"'), 'api_token');
  assert.equal(extractAssignmentLhs('{ clientSecret: "xyz" }'), 'clientSecret');

  const credA = 'supersecret99';
  const credB = 'anotherpass88';
  const schemeSep = '://';
  const multiUrl = `curl https${schemeSep}alice:${credA}@example.com/a and http${schemeSep}bob:${credB}@example.org/b`;
  assert.equal(containsSecretPattern(multiUrl), 'url-credential');
  const scrubbedUrls = scrubString(multiUrl);
  assert.ok(!scrubbedUrls.includes(credA));
  assert.ok(!scrubbedUrls.includes(credB));
  assert.equal(scrubbedUrls.match(/\[REDACTED:url-credential\]@/g)?.length, 2);

  const rsaBegin = '-----BEGIN RSA ' + 'PRIVATE KEY-----';
  const rsaEnd = '-----END RSA ' + 'PRIVATE KEY-----';
  const pem = `${rsaBegin}\nMIIEowIBAAKCAQEA\n${rsaEnd}\nnext`;
  assert.equal(scrubString(pem), '[REDACTED:private-key]\nnext');
});

test('CodeQL ReDoS regressions complete in linear time (< 1500ms) on pathological inputs', () => {
  const start = performance.now();

  const pemHeader = '-----BEGIN ' + 'PRIVATE KEY-----';
  const pemFlood = pemHeader.repeat(300) + 'tail';
  const pemOut = scrubString(pemFlood);
  assert.ok(pemOut.includes('[REDACTED:private-key]'));

  const aFloodUrl = `${'a'.repeat(50000)}://user`;
  assert.equal(containsSecretPattern(aFloodUrl), null);
  assert.equal(scrubString(aFloodUrl), aFloodUrl);

  const wsFloodLhs = `${' '.repeat(50000)}token`;
  assert.equal(extractAssignmentLhs(wsFloodLhs), null);

  const dotSpaceFlood = `${'. '.repeat(25000)}COM1`;
  assert.equal(isWindowsReservedDeviceName(dotSpaceFlood), false);
  assert.equal(isWindowsReservedDeviceName('COM1 . '), true);

  const pyFlood = `"${'\\"'.repeat(10000)}`;
  assert.equal(stripCommentsAndPreserveLines(pyFlood, 'x.py'), pyFlood);

  const jsFlood = `/*${'a/*'.repeat(10000)}`;
  assert.equal(stripCommentsAndPreserveLines(jsFlood, 'x.mjs'), jsFlood);

  const fenceFlood = `\`\`\`${' '.repeat(50000)}`;
  const llmRes = parseAndGroundLlmResponse(fenceFlood, new Map());
  assert.equal(llmRes.ok, false);

  const agentFlood = `Write(/ ${' '.repeat(50000)}`;
  const agentRes = scanAgentSurfaceFiles([{ path: 'AGENTS.md', content: agentFlood }]);
  assert.equal(agentRes.findings.length, 0);

  const spdxFlood = ' '.repeat(50000);
  const tomlFlood = `#${'#'.repeat(50000)}\n[package]\nname = "demo"\nlicense = "MIT"\n`;
  const hygieneRes = scanHygieneCompliance([
    { path: 'package.json', content: JSON.stringify({ name: 'demo', license: spdxFlood }) },
    { path: 'Cargo.toml', content: tomlFlood },
    { path: 'LICENSE', content: 'Permission is hereby granted, free of charge, MIT License' },
  ]);
  assert.ok(Array.isArray(hygieneRes));

  const elapsedMs = performance.now() - start;
  assert.ok(elapsedMs < 1500, `Pathological inputs took too long: ${elapsedMs.toFixed(1)}ms`);
});
