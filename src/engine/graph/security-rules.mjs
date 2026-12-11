import { resolveFileArchetypes } from './archetypes.mjs';
import { isTestFile, isVBA, stripCommentsAndPreserveLines } from './parsers.mjs';

function findLineNumber(lines, regex) {
  for (let i = 0; i < lines.length; i++) {
    if (regex.test(lines[i])) return i + 1;
  }
  return 1;
}

function isCliOrScriptPath(filePath, content) {
  const p = String(filePath || '').replace(/\\/g, '/').toLowerCase();
  return (
    /(^|\/)(cli|bin|scripts)\//.test(p) ||
    (typeof content === 'string' && content.startsWith('#!'))
  );
}

function isNonProdOrTest(filePath) {
  const p = String(filePath || '').replace(/\\/g, '/').toLowerCase();
  return isTestFile(p) || /(^|\/)(fixtures|examples|docs)\//.test(p);
}

function hasReactImport(content) {
  return /(?:from\s+['"](?:react|preact)(?:\/[^'"]*)?['"]|require\(\s*['"](?:react|preact)['"]\s*\))/.test(
    content || ''
  );
}

function stripLiterals(stripped, isPy) {
  if (isPy) {
    return stripped.replace(/("""[\s\S]*?"""|'''[\s\S]*?'''|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')/g, (m) =>
      m.replace(/[^\n]/g, ' ')
    );
  }
  return stripped.replace(
    /(`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\/(?:\\.|[^/\\\n])+\/[gimsuy]*)/g,
    (m) => m.replace(/[^\n]/g, ' ')
  );
}

function makeSecurityFinding(ruleId, severity, title, fileObj, filePath, line, desc, category = 'security') {
  return {
    ruleId,
    severity,
    title,
    file: fileObj.name || filePath.split('/').pop(),
    path: filePath,
    line,
    desc,
    category,
  };
}

function splitTopLevelArgs(inner) {
  const items = [];
  let cur = '';
  let quote = '';
  let parenDepth = 0;
  let bracketDepth = 0;
  let braceDepth = 0;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (quote) {
      cur += ch;
      if (ch === '\\' && i + 1 < inner.length) {
        cur += inner[++i];
      } else if (ch === quote) {
        quote = '';
      }
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      cur += ch;
    } else if (ch === '(') {
      parenDepth++;
      cur += ch;
    } else if (ch === ')') {
      if (parenDepth > 0) parenDepth--;
      cur += ch;
    } else if (ch === '[') {
      bracketDepth++;
      cur += ch;
    } else if (ch === ']') {
      if (bracketDepth > 0) bracketDepth--;
      cur += ch;
    } else if (ch === '{') {
      braceDepth++;
      cur += ch;
    } else if (ch === '}') {
      if (braceDepth > 0) braceDepth--;
      cur += ch;
    } else if (ch === ',' && parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) {
      if (cur.trim()) items.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) items.push(cur.trim());
  return items;
}

function isStaticStringLiteral(expr) {
  if (expr.length < 2) return false;
  const q = expr[0];
  if ((q !== '\'' && q !== '"' && q !== '`') || expr[expr.length - 1] !== q) return false;
  for (let i = 1; i < expr.length - 1; i++) {
    const ch = expr[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch === q) return false;
    if (q === '`' && ch === '$' && expr[i + 1] === '{') return false;
  }
  return true;
}

function unquoteSimple(expr) {
  if (expr.length >= 2 && (expr[0] === '\'' || expr[0] === '"' || expr[0] === '`') && expr[0] === expr[expr.length - 1]) {
    return expr.slice(1, -1);
  }
  return null;
}

function findNodeOptionInjectionLine(stripped) {
  const callRe = /\b(?:execFile|execFileSync|spawn|spawnSync)\s*\(\s*(['"`])(git|rg|grep|tar)\1\s*,\s*\[/g;
  let m;
  while ((m = callRe.exec(stripped)) !== null) {
    const startIdx = m.index + m[0].length;
    let depth = 1;
    let quote = '';
    let i = startIdx;
    for (; i < stripped.length && depth > 0; i++) {
      const ch = stripped[i];
      if (quote) {
        if (ch === '\\') {
          i++;
        } else if (ch === quote) {
          quote = '';
        }
        continue;
      }
      if (ch === '\'' || ch === '"' || ch === '`') {
        quote = ch;
      } else if (ch === '[') {
        depth++;
      } else if (ch === ']') {
        depth--;
      }
    }
    if (depth !== 0) continue;
    const inner = stripped.slice(startIdx, i - 1);
    const items = splitTopLevelArgs(inner);
    const hasEndOfOptions = items.some((item) => unquoteSimple(item) === '--');
    const hasDynamicArg = items.length >= 2 && items.some((item) => !isStaticStringLiteral(item));
    if (hasDynamicArg && !hasEndOfOptions) {
      return stripped.slice(0, m.index).split('\n').length;
    }
  }
  return 0;
}

function hasNestedQuantifierInRegexBody(body) {
  const stack = [];
  let inClass = false;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if (inClass) {
      if (ch === ']') inClass = false;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      continue;
    }
    if (ch === '(') {
      stack.push({ hasInnerQuantifier: false });
      continue;
    }
    if (ch === ')' && stack.length > 0) {
      const group = stack.pop();
      const next = body[i + 1] || '';
      const hasOuterQuantifier = next === '+' || next === '*' || next === '{';
      if (group.hasInnerQuantifier && hasOuterQuantifier) {
        return true;
      }
      if (stack.length > 0 && (group.hasInnerQuantifier || hasOuterQuantifier)) {
        stack[stack.length - 1].hasInnerQuantifier = true;
      }
      continue;
    }
    if ((ch === '+' || ch === '*') && stack.length > 0) {
      const prev = body[i - 1] || '';
      if (prev !== '?' && prev !== '*' && prev !== '+') {
        stack[stack.length - 1].hasInnerQuantifier = true;
      }
    }
  }
  return false;
}

function findNodeRedosLine(stripped) {
  const regexTriggerChars = new Set(['', '=', '(', '[', '{', ',', ';', ':', '!', '&', '|', '?', '~', '^', '+', '-', '*', '%', '<', '>']);
  let quote = '';
  let lastNonWs = '';
  for (let i = 0; i < stripped.length; i++) {
    const ch = stripped[i];
    if (quote) {
      if (ch === '\\') {
        i++;
      } else if (ch === quote) {
        quote = '';
        lastNonWs = '"';
      }
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '/' && stripped[i + 1] !== '/' && stripped[i + 1] !== '*' && regexTriggerChars.has(lastNonWs)) {
      let body = '';
      let inClass = false;
      let j = i + 1;
      let closed = false;
      for (; j < stripped.length; j++) {
        const rch = stripped[j];
        if (rch === '\n') break;
        if (rch === '\\' && j + 1 < stripped.length) {
          body += rch + stripped[j + 1];
          j++;
          continue;
        }
        if (inClass) {
          if (rch === ']') inClass = false;
          body += rch;
          continue;
        }
        if (rch === '[') {
          inClass = true;
          body += rch;
          continue;
        }
        if (rch === '/') {
          closed = true;
          break;
        }
        body += rch;
      }
      if (closed && body.length > 0 && hasNestedQuantifierInRegexBody(body)) {
        return stripped.slice(0, i).split('\n').length;
      }
      if (closed) {
        i = j;
        lastNonWs = ')';
        continue;
      }
    }
    if (!/\s/.test(ch)) {
      lastNonWs = ch;
    }
  }
  return 0;
}

export function detectSecurity(files, archetypeInfo = null) {
  const findings = [];

  for (const f of files || []) {
    if (!f || !f.isCode || !f.content) continue;
    const filePath = String(f.path || '').replace(/\\/g, '/');
    const stripped = stripCommentsAndPreserveLines(f.content, filePath);
    const lines = stripped.split('\n');
    const fileArchetypes = resolveFileArchetypes(filePath, archetypeInfo);
    const isCli = fileArchetypes.includes('cli') || isCliOrScriptPath(filePath, f.content);
    const isTestOrFixture = isNonProdOrTest(filePath);
    const isPy = /\.(py|pyw)$/i.test(filePath);
    const codeOnly = stripLiterals(stripped, isPy);
    const codeOnlyLines = codeOnly.split('\n');

    // 1. SQL Injection (production code files only)
    const hasSqlConcat =
      !isTestOrFixture &&
      (/\b(?:query|execute|raw)\s*\(\s*['"`][^'"`]*['"`]\s*\+/.test(stripped) ||
        /\b(?:query|execute|raw)\s*\(\s*`[^`]*\$\{[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*`/i.test(stripped) ||
        /\b(?:query|execute|raw)\s*\(\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{/i.test(stripped));
    if (hasSqlConcat) {
      findings.push({
        ruleId: 'graph-ast/sql-injection',
        severity: 'high',
        title: 'SQL Injection Risk',
        file: f.name || filePath.split('/').pop(),
        path: filePath,
        line: findLineNumber(lines, /\b(?:query|execute|raw)\s*\(/i),
        desc: 'String concatenation or template interpolation in SQL query. Use parameterized queries.',
        category: 'security',
      });
    }

    // 2. XSS sink (non-test/fixture code files)
    if (!isTestOrFixture) {
      const hasInnerHtml = /\binnerHTML\s*=/.test(codeOnly);
      const hasDangerousHtml = /\bdangerouslySetInnerHTML\b/.test(codeOnly);
      let isStaticDangerousHtml = false;
      if (!hasInnerHtml && hasDangerousHtml) {
        const htmlRe = /dangerouslySetInnerHTML\s*[:=]\s*\{\{?\s*__html\s*:\s*([^}]+)\}/g;
        let found = false;
        let allLit = true;
        let m;
        while ((m = htmlRe.exec(stripped)) !== null) {
          found = true;
          if (!/^(['"`])(?:(?!\1)[\s\S])*\1$/.test(m[1].trim())) {
            allLit = false;
          }
        }
        isStaticDangerousHtml = found && allLit;
      }
      if ((hasInnerHtml || hasDangerousHtml) && !isStaticDangerousHtml) {
        findings.push({
          ruleId: 'graph-ast/xss-sink',
          severity: 'high',
          title: 'XSS Vulnerability',
          file: f.name || filePath.split('/').pop(),
          path: filePath,
          line: findLineNumber(codeOnlyLines, /\b(?:innerHTML\s*=|dangerouslySetInnerHTML)\b/),
          desc: 'Direct HTML injection sink detected. Sanitize untrusted input before rendering.',
          category: 'security',
        });
      }
    }

    // 3. Dynamic eval() (word-boundary, comment/literal-stripped, production code)
    if (!isPy && !isTestOrFixture && /\beval\s*\(/.test(codeOnly)) {
      findings.push({
        ruleId: 'graph-ast/dynamic-eval',
        severity: 'medium',
        title: 'Dynamic Code Execution',
        file: f.name || filePath.split('/').pop(),
        path: filePath,
        line: findLineNumber(codeOnlyLines, /\beval\s*\(/),
        desc: 'eval() executes arbitrary code. Avoid dynamic evaluation.',
        category: 'security',
      });
    }

    // 4. Function constructor (word-boundary, comment/literal-stripped, production code)
    if (!isPy && !isTestOrFixture && /\b(?:new\s+)?Function\s*\(/.test(codeOnly)) {
      findings.push({
        ruleId: 'graph-ast/function-constructor',
        severity: 'medium',
        title: 'Function Constructor',
        file: f.name || filePath.split('/').pop(),
        path: filePath,
        line: findLineNumber(codeOnlyLines, /\b(?:new\s+)?Function\s*\(/),
        desc: 'Function constructor executes arbitrary code like eval().',
        category: 'security',
      });
    }

    // 5. Shell-invoking child_process calls (never flags safe execFile/execFileSync or regex.exec)
    if (!isPy && !isTestOrFixture) {
      const hasShellExec =
        /\bimport\s*\{[^}]*\bexec(?:Sync)?\b[^}]*\}\s*from\s*['"](?:node:)?child_process['"]/.test(stripped) ||
        /\b(?:child_process|cp)\s*\.\s*exec(?:Sync)?\s*\(/.test(codeOnly) ||
        /\bexecSync\s*\(/.test(codeOnly) ||
        /\bshell\s*:\s*true\b/.test(codeOnly);
      if (hasShellExec) {
        findings.push({
          ruleId: 'graph-ast/shell-command-exec',
          severity: 'medium',
          title: 'Shell Command Execution',
          file: f.name || filePath.split('/').pop(),
          path: filePath,
          line: findLineNumber(lines, /\bexec(?:Sync)?\b|\bshell\s*:\s*true\b/),
          desc: 'Shell-invoking command execution detected. Prefer execFile/spawn with argv arrays.',
          category: 'security',
        });
      }
    }

    // 5b. Node ESM option injection, ReDoS, and symlink traversal checks (production code)
    if (!isPy && !isTestOrFixture) {
      const optInjLine = findNodeOptionInjectionLine(stripped);
      if (optInjLine > 0) {
        findings.push(
          makeSecurityFinding(
            'graph-ast/node-option-injection',
            'high',
            'CLI Option Injection Risk',
            f,
            filePath,
            optInjLine,
            'Dynamic argument passed to git/rg/grep/tar without "--" end-of-options delimiter.',
          )
        );
      }

      const redosLine = findNodeRedosLine(stripped);
      if (redosLine > 0) {
        findings.push(
          makeSecurityFinding(
            'graph-ast/node-redos-nested-quantifier',
            'high',
            'ReDoS Nested Quantifier',
            f,
            filePath,
            redosLine,
            'Regex literal contains nested quantifiers susceptible to catastrophic backtracking.',
          )
        );
      }

      const symlinkJoinRe = /(?:fs\s*\.\s*)?(?:rmSync|writeFileSync|readFileSync)\s*\(\s*(?:path\s*\.\s*)?(?:join|resolve)\s*\(/;
      if (
        symlinkJoinRe.test(codeOnly) &&
        !/\b(?:realpathSync|lstatSync|resolveContainedPath)\b/.test(stripped)
      ) {
        findings.push(
          makeSecurityFinding(
            'graph-ast/node-symlink-traversal',
            'high',
            'Unchecked Symlink / Path Traversal',
            f,
            filePath,
            findLineNumber(codeOnlyLines, symlinkJoinRe),
            'Direct fs.*Sync(path.join/resolve(...)) call without realpathSync or lstatSync containment check.',
          )
        );
      }
    }

    // 6. Debug console statements (suppressed in CLI archetypes, scripts/, bin/, shebangs, and tests)
    if (!isPy && !isCli && !isTestOrFixture) {
      const consoleHits = stripped.match(/\bconsole\.(?:log|debug|info)\s*\(/g) || [];
      if (consoleHits.length > 3) {
        findings.push({
          ruleId: 'graph-ast/debug-console',
          severity: 'low',
          title: 'Debug Statements',
          file: f.name || filePath.split('/').pop(),
          path: filePath,
          line: findLineNumber(lines, /\bconsole\.(?:log|debug|info)\s*\(/),
          desc: `${consoleHits.length} console statements found in non-CLI production code.`,
          category: 'quality',
        });
      }
    }

    // 7. VBA-only security checks (strictly gated by isVBA)
    if (isVBA(filePath)) {
      if (/\bSendKeys\s*\(/i.test(stripped)) {
        findings.push({
          ruleId: 'graph-ast/vba-sendkeys',
          severity: 'high',
          title: 'VBA SendKeys Usage',
          file: f.name || filePath.split('/').pop(),
          path: filePath,
          line: findLineNumber(lines, /\bSendKeys\s*\(/i),
          desc: 'SendKeys can be exploited for keystroke injection.',
          category: 'security',
        });
      }
      if (/\bShell\s*\(/i.test(stripped)) {
        findings.push({
          ruleId: 'graph-ast/vba-shell',
          severity: 'high',
          title: 'VBA Shell Command Execution',
          file: f.name || filePath.split('/').pop(),
          path: filePath,
          line: findLineNumber(lines, /\bShell\s*\(/i),
          desc: 'VBA Shell() executes external system commands.',
          category: 'security',
        });
      }
      if (/CreateObject\s*\(\s*["']WScript\.Shell["']/i.test(stripped)) {
        findings.push({
          ruleId: 'graph-ast/vba-wscript-shell',
          severity: 'high',
          title: 'VBA WScript.Shell Creation',
          file: f.name || filePath.split('/').pop(),
          path: filePath,
          line: findLineNumber(lines, /WScript\.Shell/i),
          desc: 'WScript.Shell allows arbitrary command execution.',
          category: 'security',
        });
      }
      if (/\bApplication\.Run\s*\(/i.test(stripped)) {
        findings.push({
          ruleId: 'graph-ast/vba-application-run',
          severity: 'medium',
          title: 'VBA Dynamic Execution',
          file: f.name || filePath.split('/').pop(),
          path: filePath,
          line: findLineNumber(lines, /\bApplication\.Run\s*\(/i),
          desc: 'Application.Run dynamically invokes macros.',
          category: 'security',
        });
      }
      const resumeHits = stripped.match(/On Error Resume Next/gi) || [];
      if (resumeHits.length > 2) {
        findings.push({
          ruleId: 'graph-ast/vba-error-resume',
          severity: 'medium',
          title: 'Excessive VBA Error Suppression',
          file: f.name || filePath.split('/').pop(),
          path: filePath,
          line: findLineNumber(lines, /On Error Resume Next/i),
          desc: `${resumeHits.length} instances of On Error Resume Next found.`,
          category: 'quality',
        });
      }
    }

    // 8. Python-only security checks (against codeOnly so string literals are excluded)
    if (isPy) {
      if (/\beval\s*\(/.test(codeOnly)) {
        findings.push({
          ruleId: 'graph-ast/python-eval',
          severity: 'high',
          title: 'Python eval()',
          file: f.name || filePath.split('/').pop(),
          path: filePath,
          line: findLineNumber(codeOnlyLines, /\beval\s*\(/),
          desc: 'eval() executes arbitrary Python code. Use ast.literal_eval().',
          category: 'security',
        });
      }
      if (/\bexec\s*\(/.test(codeOnly)) {
        findings.push({
          ruleId: 'graph-ast/python-exec',
          severity: 'high',
          title: 'Python exec()',
          file: f.name || filePath.split('/').pop(),
          path: filePath,
          line: findLineNumber(codeOnlyLines, /\bexec\s*\(/),
          desc: 'exec() executes arbitrary Python code.',
          category: 'security',
        });
      }
      if (/\bpickle\.loads?\s*\(/.test(codeOnly)) {
        findings.push({
          ruleId: 'graph-ast/python-pickle',
          severity: 'high',
          title: 'Pickle Deserialization',
          file: f.name || filePath.split('/').pop(),
          path: filePath,
          line: findLineNumber(codeOnlyLines, /\bpickle\.loads?\s*\(/),
          desc: 'pickle deserialization can execute arbitrary code on untrusted input.',
          category: 'security',
        });
      }
      if (!isTestOrFixture && /\bsubprocess\.\w+\([^)]*shell\s*=\s*True/.test(codeOnly)) {
        findings.push({
          ruleId: 'graph-ast/python-subprocess-shell',
          severity: 'high',
          title: 'Python Subprocess Shell Injection',
          file: f.name || filePath.split('/').pop(),
          path: filePath,
          line: findLineNumber(codeOnlyLines, /shell\s*=\s*True/),
          desc: 'subprocess with shell=True is vulnerable to command injection.',
          category: 'security',
        });
      }
      if (/\bos\.(?:system|popen)\s*\(/.test(codeOnly)) {
        findings.push({
          ruleId: 'graph-ast/python-os-system',
          severity: 'high',
          title: 'Python OS Command Execution',
          file: f.name || filePath.split('/').pop(),
          path: filePath,
          line: findLineNumber(codeOnlyLines, /\bos\.(?:system|popen)\s*\(/),
          desc: 'os.system()/os.popen() invoke a shell. Use subprocess with shell=False.',
          category: 'security',
        });
      }
      if (!isTestOrFixture) {
        if (
          /\.extractall\s*\(/.test(codeOnly) &&
          !/\bfilter\s*=/.test(codeOnly) &&
          !/\b(?:commonpath|is_relative_to|realpath)\b/.test(codeOnly)
        ) {
          findings.push(
            makeSecurityFinding(
              'graph-ast/python-archive-extract',
              'high',
              'Unbounded Archive Extraction',
              f,
              filePath,
              findLineNumber(codeOnlyLines, /\.extractall\s*\(/),
              'Archive extractall() without tar filter or member path containment and size guards.',
            )
          );
        }

        const urlopenMatch = /\b(?:urllib\.request\.)?urlopen\s*\(\s*([^,\n)]+)/.exec(stripped);
        if (
          urlopenMatch &&
          !/^['"][^'"{]*['"]$/.test(urlopenMatch[1].trim()) &&
          !/\burlparse\b/.test(stripped)
        ) {
          findings.push(
            makeSecurityFinding(
              'graph-ast/python-ssrf-url-open',
              'high',
              'Unvalidated SSRF URL Open',
              f,
              filePath,
              findLineNumber(lines, /\b(?:urllib\.request\.)?urlopen\s*\(/),
              'urlopen() called with dynamic URL without urlparse scheme/host allowlist validation.',
            )
          );
        }

        const hasOsRename = /\bos\.rename\s*\(/.test(codeOnly);
        const hasUnsafeMcpStdio =
          /\b(?:jsonrpc|FastMCP|mcp\.server)\b/i.test(stripped) &&
          /\bsys\.(?:stdin|stdout)\b/.test(codeOnly) &&
          !/\b(?:reconfigure|O_BINARY|msvcrt|newline\s*=)\b/.test(stripped);
        if (hasOsRename || hasUnsafeMcpStdio) {
          findings.push(
            makeSecurityFinding(
              'graph-ast/python-windows-mcp-stdio',
              'high',
              'Windows MCP / File Durability Risk',
              f,
              filePath,
              findLineNumber(
                codeOnlyLines,
                hasOsRename ? /\bos\.rename\s*\(/ : /\bsys\.(?:stdin|stdout)\b/
              ),
              hasOsRename
                ? 'os.rename() is non-atomic and fails on existing targets on Windows; use os.replace().'
                : 'Python MCP stdio stream lacks Windows newline/encoding durability (reconfigure/O_BINARY).',
            )
          );
        }

        const hasUnsafeYaml =
          /\byaml\.load\s*\(/.test(codeOnly) && !/\b(?:SafeLoader|BaseLoader)\b/.test(stripped);
        const importModMatch = /\bimportlib\.import_module\s*\(\s*([^,\n)]+)/.exec(stripped);
        const hasDynamicImport =
          Boolean(importModMatch) && !/^['"][^'"{]*['"]$/.test(importModMatch[1].trim());
        if (hasUnsafeYaml || hasDynamicImport) {
          findings.push(
            makeSecurityFinding(
              'graph-ast/python-control-plane-boundary',
              'high',
              'Python Control-Plane Boundary Risk',
              f,
              filePath,
              findLineNumber(
                lines,
                hasUnsafeYaml ? /\byaml\.load\s*\(/ : /\bimportlib\.import_module\s*\(/
              ),
              hasUnsafeYaml
                ? 'yaml.load() without SafeLoader/BaseLoader allows arbitrary object instantiation.'
                : 'Dynamic importlib.import_module() crosses control-plane boundary without static allowlist.',
            )
          );
        }
      }
    }
  }

  const order = { high: 0, medium: 1, low: 2, info: 3 };
  return findings.sort((a, b) => (order[a.severity] ?? 3) - (order[b.severity] ?? 3));
}

export function detectPatterns(files, archetypeInfo = null) {
  const patterns = [];
  const codeFiles = (files || []).filter((f) => f && f.isCode && f.content && !isNonProdOrTest(f.path));

  const reactFiles = codeFiles.filter((f) => {
    const archs = resolveFileArchetypes(f.path, archetypeInfo);
    return archs.includes('web-frontend') && hasReactImport(f.content);
  });

  const providers = reactFiles.filter(
    (f) => /\bcreateContext\s*\(/.test(f.content) || /\buseContext\s*\(/.test(f.content)
  );
  if (providers.length > 0) {
    patterns.push({
      name: 'Context Provider',
      severity: 'info',
      files: providers.map((f) => ({ name: f.name, path: f.path })),
    });
  }

  const hooks = reactFiles.filter((f) => /\bexport\s+(?:const|function)\s+use[A-Z]/.test(f.content));
  if (hooks.length > 0) {
    patterns.push({
      name: 'Custom Hooks',
      severity: 'info',
      files: hooks.map((f) => ({ name: f.name, path: f.path })),
    });
  }

  const vbaFiles = codeFiles.filter((f) => isVBA(f.path));
  const vbaGodFiles = vbaFiles.filter((f) => Array.isArray(f.functions) && f.functions.length > 20);
  if (vbaGodFiles.length > 0) {
    patterns.push({
      name: 'VBA God Module',
      severity: 'info',
      files: vbaGodFiles.map((f) => ({ name: f.name, path: f.path })),
    });
  }

  return patterns;
}
