import assert from 'node:assert/strict';
import test from 'node:test';
import { detectSecurity } from '../src/engine/graph/security-rules.mjs';

test('Node hardening rules catch option injection, ReDoS nested quantifiers, and unchecked symlink path joins', () => {
  const vulnerable = [
    {
      path: 'src/git-helper.mjs',
      name: 'git-helper.mjs',
      isCode: true,
      content: [
        "import { execFileSync } from 'node:child_process';",
        "export function diffRef(ref) { return execFileSync('git', ['diff', ref]); }",
      ].join('\n'),
    },
    {
      path: 'src/parse-pattern.mjs',
      name: 'parse-pattern.mjs',
      isCode: true,
      content: 'export const SLOW_RX = /^(\\w+\\s*)+$/;\n',
    },
    {
      path: 'src/file-store.mjs',
      name: 'file-store.mjs',
      isCode: true,
      content: [
        "import fs from 'node:fs';",
        "import path from 'node:path';",
        "export function load(base, rel) { return fs.readFileSync(path.join(base, rel), 'utf8'); }",
      ].join('\n'),
    },
  ];

  const findings = detectSecurity(vulnerable);
  const rules = new Set(findings.map((f) => f.ruleId));
  assert.ok(rules.has('graph-ast/node-option-injection'));
  assert.ok(rules.has('graph-ast/node-redos-nested-quantifier'));
  assert.ok(rules.has('graph-ast/node-symlink-traversal'));

  const clean = [
    {
      path: 'src/git-safe.mjs',
      name: 'git-safe.mjs',
      isCode: true,
      content: [
        "import { execFileSync } from 'node:child_process';",
        "export function diffPath(p) { return execFileSync('git', ['diff', '--', p]); }",
      ].join('\n'),
    },
    {
      path: 'src/fast-pattern.mjs',
      name: 'fast-pattern.mjs',
      isCode: true,
      content: 'export const FAST_RX = /^[a-z0-9_-]+$/;\n',
    },
    {
      path: 'src/safe-store.mjs',
      name: 'safe-store.mjs',
      isCode: true,
      content: [
        "import fs from 'node:fs';",
        "import path from 'node:path';",
        'export function load(base, rel) {',
        '  const real = fs.realpathSync(path.join(base, rel));',
        "  return fs.readFileSync(real, 'utf8');",
        '}',
      ].join('\n'),
    },
  ];

  assert.equal(detectSecurity(clean).length, 0);
});

test('Python hardening rules catch archive extractall, SSRF urlopen, Windows MCP/stdio durability, and control-plane loads', () => {
  const vulnerable = [
    {
      path: 'app/unpack.py',
      name: 'unpack.py',
      isCode: true,
      content: [
        'import tarfile',
        'def unpack(path, dest):',
        '    with tarfile.open(path) as tf:',
        '        tf.extractall(dest)',
      ].join('\n'),
    },
    {
      path: 'app/fetch.py',
      name: 'fetch.py',
      isCode: true,
      content: [
        'import urllib.request',
        'def fetch(url):',
        '    return urllib.request.urlopen(url).read()',
      ].join('\n'),
    },
    {
      path: 'app/mcp_server.py',
      name: 'mcp_server.py',
      isCode: true,
      content: [
        'import os, sys',
        'def send_jsonrpc(msg):',
        '    sys.stdout.write(msg)',
        'def swap(a, b):',
        '    os.rename(a, b)',
      ].join('\n'),
    },
    {
      path: 'app/control.py',
      name: 'control.py',
      isCode: true,
      content: [
        'import importlib, yaml',
        'def load_cfg(raw, mod):',
        '    cfg = yaml.load(raw)',
        '    return importlib.import_module(mod)',
      ].join('\n'),
    },
  ];

  const findings = detectSecurity(vulnerable);
  const rules = new Set(findings.map((f) => f.ruleId));
  assert.ok(rules.has('graph-ast/python-archive-extract'));
  assert.ok(rules.has('graph-ast/python-ssrf-url-open'));
  assert.ok(rules.has('graph-ast/python-windows-mcp-stdio'));
  assert.ok(rules.has('graph-ast/python-control-plane-boundary'));

  const clean = [
    {
      path: 'app/safe_unpack.py',
      name: 'safe_unpack.py',
      isCode: true,
      content: [
        'import tarfile',
        'def unpack(path, dest):',
        '    with tarfile.open(path) as tf:',
        '        tf.extractall(dest, filter="data")',
      ].join('\n'),
    },
    {
      path: 'app/safe_fetch.py',
      name: 'safe_fetch.py',
      isCode: true,
      content: [
        'import urllib.request',
        'from urllib.parse import urlparse',
        'def fetch(url):',
        '    assert urlparse(url).scheme == "https"',
        '    return urllib.request.urlopen(url).read()',
      ].join('\n'),
    },
    {
      path: 'app/safe_mcp.py',
      name: 'safe_mcp.py',
      isCode: true,
      content: [
        'import os, sys',
        'sys.stdout.reconfigure(encoding="utf-8", newline="\\n")',
        'def send_jsonrpc(msg):',
        '    sys.stdout.write(msg)',
        'def swap(a, b):',
        '    os.replace(a, b)',
      ].join('\n'),
    },
    {
      path: 'app/safe_control.py',
      name: 'safe_control.py',
      isCode: true,
      content: [
        'import importlib, yaml',
        'def load_cfg(raw):',
        '    cfg = yaml.load(raw, Loader=yaml.SafeLoader)',
        '    return importlib.import_module("app.builtin")',
      ].join('\n'),
    },
  ];

  assert.equal(detectSecurity(clean).length, 0);
});
