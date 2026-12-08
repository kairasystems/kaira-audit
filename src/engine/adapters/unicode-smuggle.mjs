import * as nodeBuffer from 'node:buffer';
import fs from 'node:fs/promises';
import { collectRepoFiles } from '../fs/collect.mjs';
import { isOversized } from '../graph/parsers.mjs';
import { escapeDiagnosticText } from '../json-safety.mjs';
import { isBinaryBuffer } from './shared.mjs';

const BIDI_RE = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/u;
const TAG_BLOCK_RE = /[\u{E0000}-\u{E007F}]/u;
const ZERO_WIDTH_RE = /[\u034F\u180E\u200B-\u200D\u2060\uFEFF]/u;
const INVISIBLE_OP_RE = /[\u2061-\u2064]/u;
const ANY_SUSPICIOUS_RE =
  /[\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u{E0000}-\u{E007F}]/u;

const NON_AGENT_PROSE_RE = /\.(?:md|markdown|txt|rst)$/i;
const AGENT_DOC_RE = /(?:^|\/)(?:SKILL|AGENTS|GEMINI|CLAUDE)\.md$|(?:^|\/)\.github\/copilot[^/]*\.md$|(?:^|\/)\.(?:claude|gemini|cursor)\//i;
const EMOJI_PICTO_RE = /\p{Extended_Pictographic}/u;

const RULE_SPECS = [
  {
    id: 'unicode-smuggle/bidi-override',
    ruleName: 'Trojan Source BiDi Directional Override',
    level: 'error',
    re: BIDI_RE,
    dampenInProse: false,
  },
  {
    id: 'unicode-smuggle/tag-block',
    ruleName: 'Unicode Tag Block Hidden Prompt Injection',
    level: 'error',
    re: TAG_BLOCK_RE,
    dampenInProse: false,
  },
  {
    id: 'unicode-smuggle/zero-width',
    ruleName: 'Zero-Width Steganography Character',
    level: 'warning',
    re: ZERO_WIDTH_RE,
    dampenInProse: true,
  },
  {
    id: 'unicode-smuggle/invisible-operator',
    ruleName: 'Invisible Unicode Math/Layout Operator',
    level: 'warning',
    re: INVISIBLE_OP_RE,
    dampenInProse: true,
  },
];

function formatCp(cp) {
  const hex = cp.toString(16).toUpperCase();
  return cp <= 0xffff ? `\\u${hex.padStart(4, '0')}` : `\\u{${hex}}`;
}

function isNonAgentProseDoc(repoPath) {
  const norm = String(repoPath || '').replace(/\\/g, '/');
  return NON_AGENT_PROSE_RE.test(norm) && !AGENT_DOC_RE.test(norm);
}

function isEmojiZwj(line, idx) {
  let prevCp = 0;
  if (idx >= 2) {
    const lo = line.charCodeAt(idx - 1);
    const hi = line.charCodeAt(idx - 2);
    prevCp = hi >= 0xd800 && hi <= 0xdbff && lo >= 0xdc00 && lo <= 0xdfff
      ? line.codePointAt(idx - 2)
      : line.codePointAt(idx - 1);
  } else if (idx > 0) {
    prevCp = line.codePointAt(idx - 1);
  }
  const prev = prevCp ? String.fromCodePoint(prevCp) : '';
  const nextCp = idx + 1 < line.length ? line.codePointAt(idx + 1) : 0;
  const next = nextCp ? String.fromCodePoint(nextCp) : '';
  return EMOJI_PICTO_RE.test(prev) || EMOJI_PICTO_RE.test(next);
}

function collectRuleMatchesInLine(line, lineNumber, isProseDoc, rule) {
  const codes = new Set();
  let firstCol = 0;
  for (let i = 0; i < line.length; i += 1) {
    const cp = line.codePointAt(i);
    const ch = String.fromCodePoint(cp);
    const step = cp > 0xffff ? 2 : 1;

    if (cp === 0xfeff && lineNumber === 1 && i === 0) {
      i += step - 1;
      continue;
    }
    if (isProseDoc && cp === 0x200d && isEmojiZwj(line, i)) {
      i += step - 1;
      continue;
    }
    if (rule.re.test(ch)) {
      if (firstCol === 0) firstCol = i + 1;
      codes.add(formatCp(cp));
    }
    i += step - 1;
  }
  return { codes: Array.from(codes), column: firstCol || 1 };
}

/**
 * Scans in-memory repo files for BiDi overrides, Unicode Tag blocks, zero-width steganography, and invisible operators.
 */
export function scanUnicodeSmuggling(files = []) {
  const findings = [];
  for (const file of files) {
    if (!file || typeof file.content !== 'string' || !file.content) continue;
    const content = file.content.charCodeAt(0) === 0xfeff ? file.content.slice(1) : file.content;
    if (!ANY_SUSPICIOUS_RE.test(content)) continue;

    const repoPath = String(file.path || '').replace(/\\/g, '/');
    const isProseDoc = isNonAgentProseDoc(repoPath);
    const lines = file.content.split(/\r?\n/);

    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];
      if (!ANY_SUSPICIOUS_RE.test(line)) continue;
      const lineNum = idx + 1;

      for (const rule of RULE_SPECS) {
        if (!rule.re.test(line)) continue;
        const { codes, column } = collectRuleMatchesInLine(line, lineNum, isProseDoc, rule);
        if (codes.length === 0) continue;

        const level = isProseDoc && rule.dampenInProse ? 'note' : rule.level;
        const escapedSnippet = escapeDiagnosticText(line.trim()).slice(0, 180);
        findings.push({
          adapterId: 'unicode-smuggle',
          ruleId: rule.id,
          ruleName: rule.ruleName,
          level,
          category: 'security',
          path: repoPath,
          line: lineNum,
          column,
          message: escapeDiagnosticText(`${rule.ruleName} detected (${codes.join(', ')})`),
          snippet: escapedSnippet || null,
        });
      }
    }
  }
  return findings;
}

function isAsciiBuffer(buf) {
  if (typeof nodeBuffer.isAscii === 'function') return nodeBuffer.isAscii(buf);
  for (let i = 0; i < buf.length; i += 1) {
    if (buf[i] > 0x7f) return false;
  }
  return true;
}

export const unicodeSmuggleAdapter = {
  id: 'unicode-smuggle',
  kind: 'builtin',
  profiles: ['fast', 'deep', 'forensics', 'llm'],
  isEligible() {
    return true;
  },
  async run(context = {}) {
    if (Array.isArray(context.files)) {
      return { findings: scanUnicodeSmuggling(context.files), notifications: [] };
    }
    const repoRoot = context.repoRoot || process.cwd();
    const entries = collectRepoFiles(repoRoot, {
      excludePatterns: context.excludePatterns || [],
      includeHiddenAgentDirs: true,
    });
    const eligible = entries.filter((entry) => !isOversized(entry.size));
    const readResults = await Promise.all(
      eligible.map(async (entry) => {
        let buf;
        try {
          buf = await fs.readFile(entry.fullPath);
        } catch (err) {
          void err;
          return null;
        }
        if (isAsciiBuffer(buf)) return null;
        if (isBinaryBuffer(buf)) return null;
        return { path: entry.path, content: buf.toString('utf8') };
      })
    );
    const files = readResults.filter(Boolean);
    const findings = scanUnicodeSmuggling(files);
    return { findings, notifications: [] };
  },
};
