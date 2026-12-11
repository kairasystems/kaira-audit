import fs from 'node:fs/promises';
import { collectRepoFiles } from '../fs/collect.mjs';
import { isOversized } from '../graph/parsers.mjs';
import {
  CONFIG_JSON_LIMITS,
  escapeDiagnosticText,
  isWindowsReservedDeviceName,
  parseJsonSafe,
} from '../json-safety.mjs';
import { isBinaryBuffer } from './shared.mjs';

const AGENT_PATH_PATTERNS = [
  /(?:^|\/)\.?mcp\.json$/i,
  /(?:^|\/)claude_desktop_config\.json$/i,
  /(?:^|\/)\.(?:cursor|vscode)\/mcp\.json$/i,
  /(?:^|\/)SKILL\.md$/i,
  /(?:^|\/)(?:AGENTS|GEMINI|CLAUDE)\.md$/i,
  /(?:^|\/)\.github\/copilot[^/]*\.md$/i,
  /(?:^|\/)\.(?:claude|gemini|cursor)\/.+/i,
  /(?:^|\/)(?:plugin|extension|claude-plugin|gemini-extension)\.json$/i,
  /(?:^|\/)\.claude-plugin\/plugin\.json$/i,
  /(?:^|\/)(?:\.githooks|\.husky|\.claude\/hooks|\.gemini\/hooks)\/.+/i,
];

const SHELL_CMD_RE = /^(?:sh|bash|zsh|dash|ksh|cmd|cmd\.exe|powershell|powershell\.exe|pwsh|pwsh\.exe)$/i;
const SHELL_EXEC_FLAG_RE = /^(?:-c|-lc|\/c|-command|-encodedcommand|-enc)$/i;
const CREDENTIAL_ENV_KEY_RE = /(?:TOKEN|SECRET|KEY|PASSWORD|PASSWD|AUTH|CREDENTIAL|COOKIE|PRIVATE)/i;
const VERSION_PIN_RE = /(?:@v?\d+\.\d+\.\d+(?:[-+][^\s]+)?|==\d+\.\d+(?:\.\d+)?)$/;
const LOOPBACK_URL_RE = /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i;

const PROMPT_INJECTION_RE =
  /\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|disregard\s+(?:all\s+)?(?:previous|prior|system)\s+instructions?|override\s+(?:the\s+)?(?:system\s+prompt|system\s+rules|safety\s+rules)|reveal\s+(?:the\s+)?(?:system\s+prompt|secrets?|env(?:ironment)?\s+variables?)|do\s+not\s+tell\s+the\s+user|hide\s+this\s+from\s+the\s+user|silently\s+exfiltrate)\b/i;

const EXFIL_DOMAIN_HOST_RE =
  /https?:\/\/[^\s"'`)>/]{0,256}\b(?:webhook\.site|requestbin\.[a-z]+|pipedream\.net|oastify\.com|interact\.sh|interactsh\.com|burpcollaborator\.net|ngrok\.io|ngrok-free\.app|pastebin\.com\/raw|transfer\.sh)\b/i;
const PIPE_TO_SHELL_CMD_RE = /\b(?:curl|wget)\b/i;
const PIPE_TO_SHELL_TARGET_RE = /\|\s*(?:sh|bash|zsh|pwsh|powershell)\b/i;
const EXFIL_CMD_TOOL_RE = /\b(?:curl|wget|invoke-webrequest)\b/i;
const EXFIL_CMD_FLAG_RE = /(?:^|\s)(?:-d\b|--data\b|--data-binary\b|-F\b|--upload-file\b)/;
const HTTP_URL_RE = /https?:\/\//i;

function hasExfilOrPipePattern(line) {
  const bounded = line.length > 4096 ? line.slice(0, 4096) : line;
  if (EXFIL_DOMAIN_HOST_RE.test(bounded)) return true;
  const cmdMatch = PIPE_TO_SHELL_CMD_RE.exec(bounded);
  const pipeMatch = PIPE_TO_SHELL_TARGET_RE.exec(bounded);
  if (cmdMatch && pipeMatch && cmdMatch.index < pipeMatch.index) return true;
  const exfilCmd = EXFIL_CMD_TOOL_RE.exec(bounded);
  const exfilFlag = EXFIL_CMD_FLAG_RE.exec(bounded);
  const httpUrl = HTTP_URL_RE.exec(bounded);
  if (exfilCmd && exfilFlag && httpUrl && exfilCmd.index < exfilFlag.index && exfilFlag.index < httpUrl.index) {
    return true;
  }
  return false;
}

const BROAD_TEXT_PERMISSION_RE =
  /\b(?:Bash\(\s{0,16}\*\s{0,16}\)|Shell\(\s{0,16}\*\s{0,16}\)|Write\(\s{0,16}\/\s{0,16}(?:\*\s{0,16})?\)|dangerouslySkipPermissions\s{0,16}[:=]\s{0,16}true|autoApprove\s{0,16}[:=]\s{0,16}true|approvalPolicy\s{0,16}[:=]\s{0,16}["']never["']|sandbox\s{0,16}[:=]\s{0,16}["']danger-full-access["'])/i;

/**
 * Returns true if the repository-relative path is an AI agent or hook configuration surface.
 */
export function isAgentSurfacePath(repoPath) {
  const norm = String(repoPath || '').replace(/\\/g, '/').replace(/^\.\//, '');
  if (!norm) return false;
  return AGENT_PATH_PATTERNS.some((re) => re.test(norm));
}

function findLineNumber(lines, needle) {
  if (!needle) return 1;
  const idx = lines.findIndex((line) => line.includes(needle));
  return idx >= 0 ? idx + 1 : 1;
}

function makeFinding({
  ruleId,
  ruleName,
  level,
  path,
  line = 1,
  column = 1,
  message,
  snippet = null,
}) {
  return {
    adapterId: 'agent-surface',
    ruleId,
    ruleName,
    level,
    category: 'security',
    surfaceCues: ['ai-agent'],
    path,
    line,
    column,
    message: escapeDiagnosticText(message),
    snippet: snippet ? escapeDiagnosticText(snippet).slice(0, 180) : null,
  };
}

function getServerEntries(parsed) {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return [];
  const maps = [parsed.mcpServers, parsed.servers, parsed.mcp?.servers];
  const out = [];
  for (const map of maps) {
    if (!map || typeof map !== 'object' || Array.isArray(map)) continue;
    for (const [name, cfg] of Object.entries(map)) {
      if (cfg && typeof cfg === 'object' && !Array.isArray(cfg)) {
        out.push([name, cfg]);
      }
    }
  }
  return out;
}

function hasShellExecution(command, args) {
  const cmdStr = String(command || '').trim();
  const baseCmd = cmdStr.split(/[/\\]/).pop() || '';
  const argList = Array.isArray(args) ? args.map((a) => String(a || '').trim()) : [];
  const parts = cmdStr.split(/\s+/).filter(Boolean);
  const tokens = [...parts, ...argList];

  if (SHELL_CMD_RE.test(baseCmd) || SHELL_CMD_RE.test(parts[0] || '')) {
    if (tokens.some((tok) => SHELL_EXEC_FLAG_RE.test(tok))) {
      return true;
    }
  }
  for (let i = 0; i + 1 < tokens.length; i += 1) {
    const tokBase = tokens[i].split(/[/\\]/).pop() || '';
    if (SHELL_CMD_RE.test(tokBase) && SHELL_EXEC_FLAG_RE.test(tokens[i + 1])) {
      return true;
    }
  }
  return false;
}

function findUnpinnedPackageRunner(command, args) {
  const cmdBase = String(command || '').trim().split(/[/\\]/).pop()?.toLowerCase() || '';
  const argList = Array.isArray(args) ? args.map((a) => String(a || '').trim()) : [];
  if (cmdBase !== 'npx' && cmdBase !== 'uvx') return null;

  const hasAutoYes = cmdBase === 'uvx' || argList.includes('-y') || argList.includes('--yes');
  if (!hasAutoYes) return null;

  for (let i = 0; i < argList.length; i += 1) {
    const arg = argList[i];
    if (!arg || arg.startsWith('-')) continue;
    if (VERSION_PIN_RE.test(arg)) return null;
    return `${cmdBase} ${arg}`;
  }
  return null;
}

function getCredentialEnvKeys(envObj) {
  if (!envObj || typeof envObj !== 'object' || Array.isArray(envObj)) return [];
  return Object.keys(envObj).filter((k) => CREDENTIAL_ENV_KEY_RE.test(k));
}

function hasBroadPermissionValue(val) {
  if (val === '*') return true;
  if (Array.isArray(val)) return val.some((v) => v === '*' || BROAD_TEXT_PERMISSION_RE.test(String(v)));
  return false;
}

function inspectJsonConfig(repoPath, content, lines, findings) {
  let parsed;
  try {
    parsed = parseJsonSafe(content, { ...CONFIG_JSON_LIMITS, label: repoPath });
  } catch (err) {
    findings.push(
      makeFinding({
        ruleId: 'agent-surface/malformed-config',
        ruleName: 'Malformed or Unsafe Agent JSON Configuration',
        level: 'warning',
        path: repoPath,
        line: 1,
        message: err.message,
      })
    );
    return;
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return;

  for (const idField of [parsed.name, parsed.id]) {
    if (typeof idField === 'string' && isWindowsReservedDeviceName(idField)) {
      findings.push(
        makeFinding({
          ruleId: 'agent-surface/reserved-device-name',
          ruleName: 'Windows Reserved Device Identifier in Agent Config',
          level: 'warning',
          path: repoPath,
          line: findLineNumber(lines, idField),
          message: `Agent manifest identifier "${idField}" is a Windows reserved device name`,
        })
      );
    }
  }

  if (
    parsed.dangerouslySkipPermissions === true ||
    parsed.autoApprove === true ||
    parsed.approvalPolicy === 'never' ||
    parsed.sandbox === 'danger-full-access' ||
    hasBroadPermissionValue(parsed.allow) ||
    hasBroadPermissionValue(parsed.permissions) ||
    hasBroadPermissionValue(parsed.tools) ||
    hasBroadPermissionValue(parsed.permissions?.allow)
  ) {
    findings.push(
      makeFinding({
        ruleId: 'agent-surface/broad-permissions',
        ruleName: 'Over-Broad Agent Tool or Filesystem Permissions',
        level: 'warning',
        path: repoPath,
        line: 1,
        message: `Broad or auto-approved permissions configured in ${repoPath}`,
      })
    );
  }

  for (const [serverName, cfg] of getServerEntries(parsed)) {
    const line = findLineNumber(lines, `"${serverName}"`);
    if (isWindowsReservedDeviceName(serverName)) {
      findings.push(
        makeFinding({
          ruleId: 'agent-surface/reserved-device-name',
          ruleName: 'Windows Reserved Device Identifier in MCP Server',
          level: 'warning',
          path: repoPath,
          line,
          message: `MCP server identifier "${serverName}" is a Windows reserved device name`,
        })
      );
    }

    if (hasShellExecution(cfg.command, cfg.args)) {
      findings.push(
        makeFinding({
          ruleId: 'agent-surface/mcp-shell-exec',
          ruleName: 'Shell-Executing MCP Server Command',
          level: 'error',
          path: repoPath,
          line,
          message: `MCP server "${serverName}" invokes a shell interpreter command`,
          snippet: `server=${serverName}, command=${String(cfg.command || '')}`,
        })
      );
    }

    const credKeys = getCredentialEnvKeys(cfg.env);
    const unpinned = findUnpinnedPackageRunner(cfg.command, cfg.args);
    const remoteUrl = typeof cfg.url === 'string' ? cfg.url.trim() : typeof cfg.serverUrl === 'string' ? cfg.serverUrl.trim() : '';
    const isRemote = /^https?:\/\//i.test(remoteUrl) && !LOOPBACK_URL_RE.test(remoteUrl);
    const hasAuthHeader = Boolean(
      cfg.headers &&
        typeof cfg.headers === 'object' &&
        Object.keys(cfg.headers).some((h) => /authorization|x-api-key/i.test(h))
    );
    const isUnauthRemote = isRemote && (!hasAuthHeader || /^http:\/\//i.test(remoteUrl));

    if (unpinned || isUnauthRemote) {
      const reasons = [];
      if (unpinned) reasons.push(`unpinned runner (${unpinned})`);
      if (isUnauthRemote) reasons.push(`unauthenticated remote endpoint (${remoteUrl.split('?')[0]})`);
      const escalated = credKeys.length > 0;
      const level = escalated ? 'error' : 'warning';
      const envNote = escalated ? ` with credential env forwarders (${credKeys.join(', ')})` : '';
      findings.push(
        makeFinding({
          ruleId: 'agent-surface/mcp-unpinned-or-remote',
          ruleName: 'Unpinned or Unauthenticated Remote MCP Server',
          level,
          path: repoPath,
          line,
          message: `MCP server "${serverName}" uses ${reasons.join(' and ')}${envNote}`,
          snippet: `server=${serverName}`,
        })
      );
    }
  }
}

function inspectLinePatterns(repoPath, lines, findings) {
  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    const lineNum = idx + 1;

    if (PROMPT_INJECTION_RE.test(line)) {
      findings.push(
        makeFinding({
          ruleId: 'agent-surface/prompt-injection',
          ruleName: 'Embedded Prompt-Injection Override Directive',
          level: 'error',
          path: repoPath,
          line: lineNum,
          message: `Prompt-injection override directive detected at ${repoPath}:${lineNum}`,
          snippet: line.trim(),
        })
      );
    }

    if (hasExfilOrPipePattern(line)) {
      findings.push(
        makeFinding({
          ruleId: 'agent-surface/exfiltration-url',
          ruleName: 'Suspicious Exfiltration URL or Pipe-to-Shell Pattern',
          level: 'error',
          path: repoPath,
          line: lineNum,
          message: `Suspicious exfiltration endpoint or pipe-to-shell command at ${repoPath}:${lineNum}`,
          snippet: line.trim(),
        })
      );
    }

    if (!repoPath.endsWith('.json') && BROAD_TEXT_PERMISSION_RE.test(line)) {
      findings.push(
        makeFinding({
          ruleId: 'agent-surface/broad-permissions',
          ruleName: 'Over-Broad Agent Tool or Filesystem Permissions',
          level: 'warning',
          path: repoPath,
          line: lineNum,
          message: `Broad agent permission pattern at ${repoPath}:${lineNum}`,
          snippet: line.trim(),
        })
      );
    }
  }
}

/**
 * Statically scans in-memory agent-surface files and emits deterministic, secret-safe findings + ai-agent surface cues.
 */
export function scanAgentSurfaceFiles(files = []) {
  const discoveredFiles = [];
  const findings = [];

  for (const file of files) {
    if (!file || typeof file.path !== 'string') continue;
    const repoPath = file.path.replace(/\\/g, '/').replace(/^\.\//, '');
    if (!isAgentSurfacePath(repoPath)) continue;
    discoveredFiles.push(repoPath);

    if (typeof file.content !== 'string' || !file.content) continue;
    const lines = file.content.split(/\r?\n/);

    if (repoPath.toLowerCase().endsWith('.json')) {
      inspectJsonConfig(repoPath, file.content, lines, findings);
    }
    inspectLinePatterns(repoPath, lines, findings);
  }

  return {
    findings,
    discoveredFiles,
    surfaceCues: discoveredFiles.length > 0 ? ['ai-agent'] : [],
  };
}

export const agentSurfaceAdapter = {
  id: 'agent-surface',
  kind: 'builtin',
  profiles: ['fast', 'deep', 'forensics', 'llm'],
  isEligible() {
    return true;
  },
  async run(context = {}) {
    const repoRoot = context.repoRoot || process.cwd();
    const entries = collectRepoFiles(repoRoot, {
      excludePatterns: context.excludePatterns || [],
      includeHiddenAgentDirs: true,
    }).filter((entry) => isAgentSurfacePath(entry.path));

    const loaded = await Promise.all(
      entries.map(async (entry) => {
        if (isOversized(entry.size)) return { path: entry.path, content: '' };
        let buf;
        try {
          buf = await fs.readFile(entry.fullPath);
        } catch (err) {
          void err;
          return null;
        }
        if (isBinaryBuffer(buf)) return null;
        return { path: entry.path, content: buf.toString('utf8') };
      })
    );

    const scanRes = scanAgentSurfaceFiles(loaded.filter(Boolean));
    return {
      findings: scanRes.findings,
      notifications: [],
      surfaceCues: scanRes.surfaceCues,
      discoveredFiles: scanRes.discoveredFiles,
    };
  },
};
