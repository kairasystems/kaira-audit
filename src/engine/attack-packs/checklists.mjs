import { ATTACK_PACK_IDS, normalizeArchetypeList, selectApplicableAttackPacks } from './catalog.mjs';

export const ATTACK_PACK_CHECKLISTS = Object.freeze({
  'WEB-PROTOCOL-AND-AUTH': Object.freeze({
    id: 'WEB-PROTOCOL-AND-AUTH',
    focus: 'HTTP/RPC trust boundaries, authentication, authorization, and server-side injection.',
    preferredRules: Object.freeze(['llm/authz-gap', 'llm/injection-or-boundary', 'llm/contract-violation']),
    checks: Object.freeze([
      'Verify every route/handler enforces authn + object-level authz before state mutation.',
      'Trace untrusted headers, query/body params, and redirects into SQL, template, or outbound URL sinks (SSRF).',
      'Check CORS/CSRF origin validation and session/JWT verification fallback branches.',
    ]),
  }),
  'CLIENT-SIDE': Object.freeze({
    id: 'CLIENT-SIDE',
    focus: 'DOM XSS, untrusted bundle/URL hydration, postMessage, and client state boundaries.',
    preferredRules: Object.freeze(['llm/injection-or-boundary', 'llm/logic-bug']),
    checks: Object.freeze([
      'Trace URL params, storage, or SARIF/JSON fields into DOM sinks (innerHTML, dangerouslySetInnerHTML, eval).',
      'Verify postMessage/origin checks and sanitized rendering of user- or repo-supplied labels.',
      'Check client-side trust decisions that bypass server enforcement.',
    ]),
  }),
  'SUPPLY-CHAIN-AND-RELEASE': Object.freeze({
    id: 'SUPPLY-CHAIN-AND-RELEASE',
    focus: 'Dependency integrity, lockfile/build scripts, CI release gates, and Unicode smuggling.',
    preferredRules: Object.freeze(['llm/injection-or-boundary', 'llm/contract-violation', 'llm/general-advisory']),
    checks: Object.freeze([
      'Audit install/build hooks, dynamic package resolution, and unpinned external downloads.',
      'Check release scripts and artifact integrity/checksum verification before execution.',
      'Watch for hidden directional/tag Unicode or misleading identifiers in build/config files.',
    ]),
  }),
  'AI-AND-LLM': Object.freeze({
    id: 'AI-AND-LLM',
    focus: 'Agent configs, MCP tools, prompt/context isolation, and secret-scrubbing boundaries.',
    preferredRules: Object.freeze(['llm/injection-or-boundary', 'llm/authz-gap', 'llm/contract-violation']),
    checks: Object.freeze([
      'Check prompt assembly for untrusted repo content injection and secret/PII leakage before model calls.',
      'Verify MCP/skill/agent configs avoid shell-invoking args, unpinned remote tools, or over-broad permissions.',
      'Verify model outputs are treated as untrusted data and grounded against allowlisted schemas/paths.',
    ]),
  }),
  'CLOUD-AND-DEPLOYMENT': Object.freeze({
    id: 'CLOUD-AND-DEPLOYMENT',
    focus: 'CI workflows, container privileges, IAM scope, and deployment secret boundaries.',
    preferredRules: Object.freeze(['llm/authz-gap', 'llm/contract-violation', 'llm/resource-or-error']),
    checks: Object.freeze([
      'Audit CI workflows for pull_request_target abuse, untrusted PR input in run blocks, and excessive token perms.',
      'Check container/IaC manifests for privileged execution, exposed management ports, or broad IAM wildcards.',
      'Verify environment/secret propagation does not log or artifact-persist credentials.',
    ]),
  }),
  'DATA-ISOLATION-AND-LIFECYCLE': Object.freeze({
    id: 'DATA-ISOLATION-AND-LIFECYCLE',
    focus: 'Secret/PII handling, path containment, atomic persistence, and tenant/data isolation.',
    preferredRules: Object.freeze(['llm/authz-gap', 'llm/injection-or-boundary', 'llm/resource-or-error']),
    checks: Object.freeze([
      'Trace file paths and user keys through resolve/join/realpath containment and symlink guards.',
      'Verify secrets/PII are redacted before persistence, caching, logging, or error serialization.',
      'Check fail-closed behavior on corrupt state, missing permissions, or partial writes.',
    ]),
  }),
  'RESOURCE-EXHAUSTION-AND-AVAILABILITY': Object.freeze({
    id: 'RESOURCE-EXHAUSTION-AND-AVAILABILITY',
    focus: 'Parser bounds, ReDoS, unbounded recursion/loops, and timeout/error cleanup.',
    preferredRules: Object.freeze(['llm/resource-or-error', 'llm/race-or-state', 'llm/logic-bug']),
    checks: Object.freeze([
      'Check parsers, JSON/regex engines, and file readers for missing byte, depth, item, or timeout bounds.',
      'Verify child processes, file descriptors, and temp dirs are cleaned up on timeout or error paths.',
      'Inspect shared state for race conditions, unbounded caches, or non-atomic updates.',
    ]),
  }),
  'DESKTOP-MOBILE-AND-LOCAL-IPC': Object.freeze({
    id: 'DESKTOP-MOBILE-AND-LOCAL-IPC',
    focus: 'CLI arg handling, child-process spawning, loopback viewers, and local IPC boundaries.',
    preferredRules: Object.freeze(['llm/injection-or-boundary', 'llm/authz-gap', 'llm/contract-violation']),
    checks: Object.freeze([
      'Trace CLI flags and repo-controlled config values into spawn/execFile args and env scrubbing.',
      'Verify localhost servers bind strictly to 127.0.0.1, validate paths, and never expose arbitrary host file reads.',
      'Check untrusted config/flag overrides cannot elevate privileges or inject shell/executable paths.',
    ]),
  }),
});

export function truncateUtf8Safe(text, maxBytes, suffix = '\n...[truncated]') {
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text;
  if (maxBytes <= 0) return '';
  const suffixBytes = suffix ? Buffer.byteLength(suffix, 'utf8') : 0;
  const limit = Math.max(0, maxBytes - suffixBytes);
  let buf = Buffer.from(text, 'utf8').subarray(0, limit);
  // Avoid splitting a multi-byte UTF-8 sequence at the end
  let end = buf.length;
  while (end > 0 && (buf[end - 1] & 0xc0) === 0x80) {
    end -= 1;
  }
  if (end > 0 && (buf[end - 1] & 0xc0) === 0xc0) {
    end -= 1;
  }
  buf = buf.subarray(0, end);
  return `${buf.toString('utf8')}${suffix && maxBytes >= suffixBytes ? suffix : ''}`;
}

/**
 * Builds a concise archetype-routed attack checklist section for Stage 1 Hunter prompts.
 */
export function buildArchetypeAttackChecklist({
  archetypes = [],
  surfaceCues = [],
  files = [],
  agentSurfaceFiles = [],
  maxBytes = 1400,
} = {}) {
  const normArchetypes = normalizeArchetypeList(archetypes);
  const { applicable } = selectApplicableAttackPacks({
    archetypes: normArchetypes,
    surfaceCues,
    files,
    agentSurfaceFiles,
  });

  const checklists = [];
  const lines = ['# Applicable Attack-Pack Checklists'];
  for (const pack of applicable) {
    const entry = ATTACK_PACK_CHECKLISTS[pack.id];
    if (!entry) continue;
    checklists.push(entry);
    lines.push(`- ${entry.id}: ${entry.focus}`);
    for (const chk of entry.checks) {
      lines.push(`  * ${chk}`);
    }
  }

  const rawSection = lines.join('\n');
  const promptSection = truncateUtf8Safe(rawSection, Math.max(128, Number(maxBytes) || 1400));
  return {
    packIds: applicable.map((p) => p.id).filter((id) => ATTACK_PACK_IDS.includes(id)),
    checklists,
    promptSection,
  };
}
