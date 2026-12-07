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
