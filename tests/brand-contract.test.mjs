import assert from 'node:assert/strict';
import fs from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');

const BANNED_HEX_RX = /(?:(?:#|%23)(?:00ff9d|22d3ee|a78bfa|10b981|38bdf8)(?![0-9a-f]))/i;
const BANNED_BADGE_HEX_RX = /-(?:00ff9d|22d3ee|a78bfa|10b981|38bdf8)\b/i;
const BANNED_RGBA_RX = /rgba\(\s*(?:0\s*,\s*255\s*,\s*157|56\s*,\s*189\s*,\s*248|5\s*,\s*150\s*,\s*105)\b/i;

const REQUIRED_SVGS = [
  ['assets/github-header-light.svg', 'daylight'],
  ['assets/github-header-dark.svg', 'inverted'],
  ['assets/mark-light.svg', 'daylight'],
  ['assets/mark-dark.svg', 'inverted'],
  ['assets/kaira-audit-social.svg', 'daylight'],
];

test('brand SVGs comply with ADR-0001 Dual-Polarity, 0px, zero-shadow, and XML invariants', () => {
  for (const [relSvg, polarity] of REQUIRED_SVGS) {
    const absSvg = join(repoRoot, relSvg);
    assert.ok(fs.existsSync(absSvg), `Missing brand SVG: ${relSvg}`);
    const svg = fs.readFileSync(absSvg, 'utf8').trim();
    assert.ok(svg.startsWith('<svg') && svg.endsWith('</svg>'), `${relSvg} must be a complete <svg>`);
    assert.doesNotMatch(svg, BANNED_HEX_RX, `${relSvg} contains banned brand hex`);
    assert.doesNotMatch(svg, /drop-shadow|filter\s*=|rx\s*=\s*["'][1-9]/i, `${relSvg} violates zero-shadow / 0px rule`);
    const unescapedAmp = svg.replace(/&(amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/g, '');
    assert.equal(unescapedAmp.includes('&'), false, `${relSvg} contains unescaped '&'`);
    if (polarity === 'inverted') {
      assert.ok(svg.includes('#0F172A') && svg.includes('#60A5FA'), `${relSvg} missing Inverted Slate tokens`);
    } else {
      assert.ok(svg.includes('#F7F9FB') && svg.includes('#003580'), `${relSvg} missing Daylight Mineral tokens`);
    }
  }
});

test('README.md uses dual-theme <picture> header and contains zero banned neon hexes', () => {
  const readme = fs.readFileSync(join(repoRoot, 'README.md'), 'utf8');
  assert.match(
    readme,
    /<picture>[\s\S]*prefers-color-scheme:\s*dark[\s\S]*github-header-dark\.svg[\s\S]*prefers-color-scheme:\s*light[\s\S]*github-header-light\.svg[\s\S]*<\/picture>/i,
  );
  assert.doesNotMatch(readme, BANNED_HEX_RX, 'README.md contains banned hex');
  assert.doesNotMatch(readme, BANNED_BADGE_HEX_RX, 'README.md badge URL contains banned neon hex');
});

test('index.html head and CSS chrome enforce ADR-0001 tokens, 0px corners, and zero drop shadows', () => {
  const html = fs.readFileSync(join(repoRoot, 'index.html'), 'utf8');
  const styleEnd = html.indexOf('</style>');
  assert.ok(styleEnd > 0, 'index.html must contain </style>');
  const headAndCss = html.slice(0, styleEnd);

  assert.doesNotMatch(headAndCss, BANNED_HEX_RX, 'index.html head/CSS contains banned brand hex');
  assert.doesNotMatch(headAndCss, BANNED_RGBA_RX, 'index.html head/CSS contains banned neon rgba');
  assert.ok(headAndCss.includes('#0F172A') && headAndCss.includes('#60A5FA'), 'Inverted Slate CSS tokens missing');
  assert.ok(headAndCss.includes('#F7F9FB') && headAndCss.includes('#003580'), 'Daylight Mineral CSS tokens missing');
  assert.ok(headAndCss.includes('#B91C1C'), 'Daylight Mineral telemetry.high (#B91C1C) missing');

  // Legacy JS code-canvas link/palette constants remain pinned by tests/code-canvas.test.mjs;
  // this guard governs brand chrome (<head> + <style>), SVG assets, and README.
  const nonZeroRadius = headAndCss.match(/border-radius\s*:\s*(?!0(?:\s|;|}|$)|50%\s*(?:;|}|$))[^;}]+/gi) || [];
  assert.deepEqual(nonZeroRadius, [], `Unexpected non-zero border-radius in CSS: ${nonZeroRadius.join(', ')}`);

  const nonZeroRx = headAndCss.match(/\brx\s*:\s*[1-9][0-9.]*/gi) || [];
  assert.deepEqual(nonZeroRx, [], `Unexpected non-zero SVG rx in CSS: ${nonZeroRx.join(', ')}`);

  const nonNoneShadow = headAndCss.match(/box-shadow\s*:\s*(?!none\b)[^;}]+/gi) || [];
  assert.deepEqual(nonNoneShadow, [], `Unexpected box-shadow in CSS: ${nonNoneShadow.join(', ')}`);
});
