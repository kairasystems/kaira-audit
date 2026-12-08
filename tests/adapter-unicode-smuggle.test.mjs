import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { collectRepoFiles } from '../src/engine/fs/collect.mjs';
import { scanUnicodeSmuggling, unicodeSmuggleAdapter } from '../src/engine/adapters/unicode-smuggle.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixturesRoot = join(__dirname, 'fixtures');

test('scanUnicodeSmuggling flags BiDi overrides and Unicode Tags at error with escaped diagnostics', () => {
  const bidiLine = 'const access = "user"; // \u202Eadmin\u202C';
  const tagLine = '<!-- hidden \u{E0069}\u{E0067}\u{E006E}\u{E006F}\u{E0072}\u{E0065} -->';
  const findings = scanUnicodeSmuggling([
    { path: 'src/auth.js', content: `${bidiLine}\n` },
    { path: '.claude/skills/helper/SKILL.md', content: `${tagLine}\n` },
  ]);

  const bidi = findings.find((f) => f.ruleId === 'unicode-smuggle/bidi-override');
  assert.ok(bidi, 'expected bidi-override finding');
  assert.equal(bidi.level, 'error');
  assert.equal(bidi.path, 'src/auth.js');
  assert.equal(bidi.line, 1);
  assert.ok(bidi.message.includes('\\u202E'));
  assert.equal(/[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/.test(bidi.message), false);
  assert.equal(/[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/.test(bidi.snippet || ''), false);

  const tag = findings.find((f) => f.ruleId === 'unicode-smuggle/tag-block');
  assert.ok(tag, 'expected tag-block finding');
  assert.equal(tag.level, 'error');
  assert.equal(tag.path, '.claude/skills/helper/SKILL.md');
  assert.ok(tag.message.includes('\\u{E0069}'));
  assert.equal(/[\u{E0000}-\u{E007F}]/u.test(tag.message), false);
  assert.equal(/[\u{E0000}-\u{E007F}]/u.test(tag.snippet || ''), false);
  assert.equal(unicodeSmuggleAdapter.id, 'unicode-smuggle');
});

test('scanUnicodeSmuggling flags zero-width & invisible operators at warning, dampens prose docs, and ignores BOM/emoji ZWJ', () => {
  const findings = scanUnicodeSmuggling([
    { path: 'src/calc.js', content: '\uFEFFconst x\u200B = 1 \u2062 2;\nconst mid = "a\uFEFFb";\n' },
    { path: 'docs/guide.md', content: 'Family: \u{1F469}\u200D\u{1F467}\nHidden\u200Bword\n' },
    { path: 'SKILL.md', content: 'Prompt\u200Bword\n' },
  ]);

  const zwCode = findings.find((f) => f.path === 'src/calc.js' && f.ruleId === 'unicode-smuggle/zero-width' && f.line === 1);
  assert.ok(zwCode);
  assert.equal(zwCode.level, 'warning');
  assert.equal(zwCode.message.includes('\\uFEFF'), false, 'leading BOM at index 0 should be ignored');
  assert.ok(zwCode.message.includes('\\u200B'));

  const midBom = findings.find((f) => f.path === 'src/calc.js' && f.ruleId === 'unicode-smuggle/zero-width' && f.line === 2);
  assert.ok(midBom, 'mid-file U+FEFF should be flagged');
  assert.equal(midBom.level, 'warning');

  const invOp = findings.find((f) => f.path === 'src/calc.js' && f.ruleId === 'unicode-smuggle/invisible-operator');
  assert.ok(invOp);
  assert.equal(invOp.level, 'warning');
  assert.ok(invOp.message.includes('\\u2062'));

  const emojiZwjFalsePos = findings.find((f) => f.path === 'docs/guide.md' && f.line === 1);
  assert.equal(emojiZwjFalsePos, undefined, 'emoji ZWJ sequence in prose doc should not be flagged');

  const zwDoc = findings.find((f) => f.path === 'docs/guide.md' && f.line === 2);
  assert.ok(zwDoc);
  assert.equal(zwDoc.level, 'note', 'zero-width in non-agent prose doc should dampen to note');

  const zwSkill = findings.find((f) => f.path === 'SKILL.md' && f.line === 1);
  assert.ok(zwSkill);
  assert.equal(zwSkill.level, 'warning', 'SKILL.md is an agent doc and must not dampen');
});

test('unicodeSmuggleAdapter scans hidden agent dirs and finishes under 50ms on repo fixtures', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'kaira-unicode-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await mkdir(join(dir, '.claude', 'skills'), { recursive: true });
  await writeFile(join(dir, '.claude', 'skills', 'SKILL.md'), 'rule \u202Eoverride\u202C\n', 'utf8');

  const res = await unicodeSmuggleAdapter.run({ repoRoot: dir });
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].path, '.claude/skills/SKILL.md');
  assert.equal(res.findings[0].level, 'error');

  const fixtureRes = await unicodeSmuggleAdapter.run({ repoRoot: fixturesRoot });
  assert.equal(fixtureRes.findings.length, 0);

  const entries = collectRepoFiles(fixturesRoot, { includeHiddenAgentDirs: true });
  const preloaded = await Promise.all(
    entries.map(async (e) => ({ path: e.path, content: await readFile(e.fullPath, 'utf8') }))
  );
  const start = performance.now();
  const scanFindings = scanUnicodeSmuggling(preloaded);
  const elapsedMs = performance.now() - start;
  assert.equal(scanFindings.length, 0);
  assert.ok(elapsedMs < 50, `Expected <50ms unicode scan on fixtures, took ${elapsedMs.toFixed(2)}ms`);
});
