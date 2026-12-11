import fs from 'node:fs';
import { open as openFile } from 'node:fs/promises';

const DEFAULT_IGNORABLE_RE = /\p{Default_Ignorable_Code_Point}/u;
const WINDOWS_RESERVED_RE = /^(?:CON|PRN|AUX|NUL|CLOCK\$|COM[1-9]|LPT[1-9])$/i;
const FATAL_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

export const CONFIG_JSON_LIMITS = Object.freeze({
  maxInputBytes: 5 * 1024 * 1024,
  maxDepth: 64,
  maxCollectionItems: 10000,
  maxObjectFields: 2000,
  maxPreflightValues: 500000,
});

export const ARTIFACT_JSON_LIMITS = Object.freeze({
  maxInputBytes: 50 * 1024 * 1024,
  maxDepth: 64,
  maxCollectionItems: 10000,
  maxObjectFields: 2000,
  maxPreflightValues: 500000,
});

export class JsonSafetyError extends Error {
  constructor(message, code = 'LIMIT') {
    super(escapeDiagnosticText(message));
    this.name = 'JsonSafetyError';
    this.code = code;
    this.exitCode = 2;
  }
}

function formatCodePointEscape(cp) {
  const hex = cp.toString(16).toUpperCase();
  return cp <= 0xffff ? `\\u${hex.padStart(4, '0')}` : `\\u{${hex}}`;
}

function isUnsafeDiagnosticCodePoint(cp, ch) {
  if (cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f)) return true;
  if (cp >= 0xd800 && cp <= 0xdfff) return true;
  if (cp === 0x2028 || cp === 0x2029) return true;
  if (cp === 0x061c || cp === 0x200e || cp === 0x200f) return true;
  if (cp >= 0x202a && cp <= 0x202e) return true;
  if (cp >= 0x2066 && cp <= 0x2069) return true;
  if (cp === 0x034f || cp === 0x180e || (cp >= 0x200b && cp <= 0x200d)) return true;
  if ((cp >= 0x2060 && cp <= 0x2064) || cp === 0xfeff) return true;
  if (cp >= 0xe0000 && cp <= 0xe007f) return true;
  if (DEFAULT_IGNORABLE_RE.test(ch)) return true;
  return false;
}

/**
 * Escapes control, surrogate, separator, directional, and invisible code points to ASCII \u notation.
 */
export function escapeDiagnosticText(text) {
  const str = String(text ?? '');
  let out = '';
  for (let i = 0; i < str.length; i += 1) {
    const unit = str.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff && i + 1 < str.length) {
      const next = str.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        const cp = ((unit - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
        const ch = String.fromCodePoint(cp);
        out += isUnsafeDiagnosticCodePoint(cp, ch) ? formatCodePointEscape(cp) : ch;
        i += 1;
        continue;
      }
    }
    const ch = str[i];
    out += isUnsafeDiagnosticCodePoint(unit, ch) ? formatCodePointEscape(unit) : ch;
  }
  return out;
}

/**
 * Checks whether any path/identifier segment matches a Windows reserved device name.
 */
export function isWindowsReservedDeviceName(value) {
  if (typeof value !== 'string' || !value.trim()) return false;
  const segments = value.split(/[/\\]/);
  for (const rawSeg of segments) {
    let end = rawSeg.length;
    while (end > 0 && (rawSeg[end - 1] === '.' || rawSeg[end - 1] === ' ')) {
      end -= 1;
    }
    const trimmed = rawSeg.slice(0, end);
    if (!trimmed) continue;
    const dotIdx = trimmed.indexOf('.');
    const base = dotIdx >= 0 ? trimmed.slice(0, dotIdx) : trimmed;
    if (WINDOWS_RESERVED_RE.test(base)) {
      return true;
    }
  }
  return false;
}

/**
 * Rejects reserved Windows device names in path or artifact identifiers.
 */
export function assertSafeIdentifier(value, label = 'identifier') {
  if (isWindowsReservedDeviceName(value)) {
    throw new JsonSafetyError(`Invalid ${label} "${value}": Windows reserved device name is not allowed`);
  }
  return value;
}

function hasLoneSurrogate(str) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= str.length) return true;
      const next = str.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/**
 * Decodes raw bytes with fatal UTF-8 validation and enforces maxInputBytes before decoding.
 */
export function decodeUtf8Fatal(input, options = {}) {
  const maxInputBytes = Number.isInteger(options.maxInputBytes)
    ? options.maxInputBytes
    : CONFIG_JSON_LIMITS.maxInputBytes;
  const label = options.label || 'JSON input';

  if (typeof input === 'string') {
    const byteLen = Buffer.byteLength(input, 'utf8');
    if (byteLen > maxInputBytes) {
      throw new JsonSafetyError(`${label} exceeds maxInputBytes (${byteLen} > ${maxInputBytes})`);
    }
    if (hasLoneSurrogate(input)) {
      throw new JsonSafetyError(`${label} contains invalid UTF-8 lone surrogate code units`);
    }
    return input;
  }

  if (input instanceof Uint8Array) {
    if (input.byteLength > maxInputBytes) {
      throw new JsonSafetyError(`${label} exceeds maxInputBytes (${input.byteLength} > ${maxInputBytes})`);
    }
    try {
      return FATAL_UTF8_DECODER.decode(input);
    } catch (err) {
      throw new JsonSafetyError(`${label} contains invalid UTF-8 bytes: ${err.message}`);
    }
  }

  throw new JsonSafetyError(`${label} must be a UTF-8 string or Buffer`);
}

function resolveLimits(options = {}) {
  return {
    maxInputBytes: Number.isInteger(options.maxInputBytes) ? options.maxInputBytes : CONFIG_JSON_LIMITS.maxInputBytes,
    maxDepth: Number.isInteger(options.maxDepth) ? options.maxDepth : CONFIG_JSON_LIMITS.maxDepth,
    maxCollectionItems: Number.isInteger(options.maxCollectionItems)
      ? options.maxCollectionItems
      : CONFIG_JSON_LIMITS.maxCollectionItems,
    maxObjectFields: Number.isInteger(options.maxObjectFields)
      ? options.maxObjectFields
      : CONFIG_JSON_LIMITS.maxObjectFields,
    maxPreflightValues: Number.isInteger(options.maxPreflightValues)
      ? options.maxPreflightValues
      : CONFIG_JSON_LIMITS.maxPreflightValues,
    label: options.label || 'JSON input',
  };
}

function isJsonWhitespace(code) {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

function isJsonDelimiter(code) {
  return (
    code === 0x7b ||
    code === 0x7d ||
    code === 0x5b ||
    code === 0x5d ||
    code === 0x3a ||
    code === 0x2c ||
    code === 0x22
  );
}

/**
 * Single-pass character-stream preflight checking depth, array items, object fields, and total values before JSON.parse.
 */
export function preflightJsonText(text, options = {}) {
  const limits = resolveLimits(options);
  const stack = [];
  let totalValues = 0;

  const incrementValueCount = () => {
    totalValues += 1;
    if (totalValues > limits.maxPreflightValues) {
      throw new JsonSafetyError(
        `${limits.label} exceeds maxPreflightValues (${totalValues} > ${limits.maxPreflightValues})`
      );
    }
    const top = stack[stack.length - 1];
    if (top && top.type === 'array') {
      top.count += 1;
      if (top.count > limits.maxCollectionItems) {
        throw new JsonSafetyError(
          `${limits.label} exceeds maxCollectionItems (${top.count} > ${limits.maxCollectionItems})`
        );
      }
    }
  };

  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (isJsonWhitespace(code)) continue;

    if (code === 0x22) {
      const top = stack[stack.length - 1];
      const isKey = Boolean(top && top.type === 'object' && top.expectKey);
      if (isKey) {
        top.expectKey = false;
      } else {
        incrementValueCount();
      }
      i += 1;
      while (i < text.length) {
        const ch = text.charCodeAt(i);
        if (ch === 0x5c) {
          i += 2;
          continue;
        }
        if (ch === 0x22) break;
        i += 1;
      }
      continue;
    }

    if (code === 0x7b) {
      incrementValueCount();
      stack.push({ type: 'object', count: 0, expectKey: true });
      if (stack.length > limits.maxDepth) {
        throw new JsonSafetyError(`${limits.label} exceeds maxDepth (${stack.length} > ${limits.maxDepth})`);
      }
      continue;
    }

    if (code === 0x5b) {
      incrementValueCount();
      stack.push({ type: 'array', count: 0, expectKey: false });
      if (stack.length > limits.maxDepth) {
        throw new JsonSafetyError(`${limits.label} exceeds maxDepth (${stack.length} > ${limits.maxDepth})`);
      }
      continue;
    }

    if (code === 0x7d || code === 0x5d) {
      if (stack.length > 0) stack.pop();
      continue;
    }

    if (code === 0x3a) {
      const top = stack[stack.length - 1];
      if (top && top.type === 'object') {
        top.count += 1;
        if (top.count > limits.maxObjectFields) {
          throw new JsonSafetyError(
            `${limits.label} exceeds maxObjectFields (${top.count} > ${limits.maxObjectFields})`
          );
        }
      }
      continue;
    }

    if (code === 0x2c) {
      const top = stack[stack.length - 1];
      if (top && top.type === 'object') {
        top.expectKey = true;
      }
      continue;
    }

    incrementValueCount();
    while (i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (isJsonWhitespace(next) || isJsonDelimiter(next)) break;
      i += 1;
    }
  }
}

const PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Decodes UTF-8 fatally, enforces preflight structural bounds, and parses JSON with escaped error diagnostics.
 */
export function parseJsonSafe(input, options = {}) {
  const limits = resolveLimits(options);
  const text = decodeUtf8Fatal(input, limits);
  preflightJsonText(text, limits);
  try {
    return JSON.parse(text, (key, value) => (PROTO_KEYS.has(key) ? undefined : value));
  } catch (err) {
    const posMatch = /\bposition\s+(\d+)\b/i.exec(String(err?.message || ''));
    const posSuffix = posMatch ? ` at position ${posMatch[1]}` : '';
    throw new JsonSafetyError(`Invalid JSON in ${limits.label}${posSuffix}`, 'SYNTAX');
  }
}

const READ_NONBLOCK_FLAGS = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK || 0);

/**
 * Reads and safely parses a JSON file asynchronously using a single open handle with bounded read size.
 */
export async function readJsonFileSafe(filePath, options = {}) {
  const limits = resolveLimits({ label: options.label || filePath, ...options });
  const fh = await openFile(filePath, READ_NONBLOCK_FLAGS);
  try {
    const st = await fh.stat();
    if (!st.isFile()) {
      throw new JsonSafetyError(`${limits.label} is not a regular file`);
    }
    if (st.size > limits.maxInputBytes) {
      throw new JsonSafetyError(`${limits.label} exceeds maxInputBytes (${st.size} > ${limits.maxInputBytes})`);
    }
    const maxRead = limits.maxInputBytes + 1;
    const chunks = [];
    let total = 0;
    const chunkBuf = Buffer.allocUnsafe(Math.min(65536, maxRead));
    while (total < maxRead) {
      const { bytesRead } = await fh.read(chunkBuf, 0, Math.min(chunkBuf.length, maxRead - total), total);
      if (bytesRead <= 0) break;
      chunks.push(Buffer.from(chunkBuf.subarray(0, bytesRead)));
      total += bytesRead;
    }
    if (total > limits.maxInputBytes) {
      throw new JsonSafetyError(`${limits.label} exceeds maxInputBytes (${total} > ${limits.maxInputBytes})`);
    }
    const rawBuf = Buffer.concat(chunks, total);
    const parsed = parseJsonSafe(rawBuf, limits);
    if (typeof options.onRawBuffer === 'function') options.onRawBuffer(rawBuf);
    return parsed;
  } finally {
    await fh.close();
  }
}

/**
 * Reads and safely parses a JSON file synchronously using a single open descriptor with bounded read size.
 */
export function readJsonFileSafeSync(filePath, options = {}) {
  const limits = resolveLimits({ label: options.label || filePath, ...options });
  const fd = fs.openSync(filePath, READ_NONBLOCK_FLAGS);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw new JsonSafetyError(`${limits.label} is not a regular file`);
    }
    if (st.size > limits.maxInputBytes) {
      throw new JsonSafetyError(`${limits.label} exceeds maxInputBytes (${st.size} > ${limits.maxInputBytes})`);
    }
    const maxRead = limits.maxInputBytes + 1;
    const chunks = [];
    let total = 0;
    const chunkBuf = Buffer.allocUnsafe(Math.min(65536, maxRead));
    while (total < maxRead) {
      const bytesRead = fs.readSync(fd, chunkBuf, 0, Math.min(chunkBuf.length, maxRead - total), total);
      if (bytesRead <= 0) break;
      chunks.push(Buffer.from(chunkBuf.subarray(0, bytesRead)));
      total += bytesRead;
    }
    if (total > limits.maxInputBytes) {
      throw new JsonSafetyError(`${limits.label} exceeds maxInputBytes (${total} > ${limits.maxInputBytes})`);
    }
    const rawBuf = Buffer.concat(chunks, total);
    const parsed = parseJsonSafe(rawBuf, limits);
    if (typeof options.onRawBuffer === 'function') options.onRawBuffer(rawBuf);
    return parsed;
  } finally {
    fs.closeSync(fd);
  }
}
