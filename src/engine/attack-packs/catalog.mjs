import { isTestFile } from '../graph/parsers.mjs';

export const ATTACK_PACK_IDS = Object.freeze([
  'WEB-PROTOCOL-AND-AUTH',
  'CLIENT-SIDE',
  'SUPPLY-CHAIN-AND-RELEASE',
  'AI-AND-LLM',
  'CLOUD-AND-DEPLOYMENT',
  'DATA-ISOLATION-AND-LIFECYCLE',
  'RESOURCE-EXHAUSTION-AND-AVAILABILITY',
  'DESKTOP-MOBILE-AND-LOCAL-IPC',
]);

export const WEB_PATH_RE = /(?:^|\/)(?:routes?|controllers?|api|endpoints?|handlers?|middleware|server)\/|(?:^|\/)server\.(?:m?js|cjs|ts|py)$/i;
export const CLIENT_PATH_RE = /(?:^|\/)index\.html$|\.(?:jsx|tsx|vue|svelte)$/i;
const AI_PATH_RE = /second-opinion|mcp\.json|SKILL\.md|AGENTS\.md|GEMINI\.md|CLAUDE\.md/i;
export const CLOUD_PATH_RE =
  /(?:^|\/)(?:\.github\/workflows\/|\.forgejo\/workflows\/|Dockerfile|docker-compose[^/]*\.ya?ml|k8s\/|helm\/|vercel\.json|netlify\.toml|wrangler\.toml|fly\.toml)|\.tf$/i;
export const LOCAL_IPC_PATH_RE = /(?:^|\/)(?:cli|bin|viewer|ipc|electron|tauri)\/|process-utils/i;

export const ATTACK_PACKS = Object.freeze([
  Object.freeze({
    id: 'WEB-PROTOCOL-AND-AUTH',
    title: 'Web Protocol, Auth & Injection',
    defaultSurface: 'http-entrypoints',
    defaultBoundary: 'network-to-handler',
    staticAdapters: Object.freeze(['graph-ast', 'semgrep', 'ast-grep']),
    staticRulePrefixes: Object.freeze([
      'graph-ast/ssrf',
      'graph-ast/cors',
      'graph-ast/auth',
      'graph-ast/sql-injection',
    ]),
  }),
  Object.freeze({
    id: 'CLIENT-SIDE',
    title: 'Client-Side & DOM Security',
    defaultSurface: 'browser-ui',
    defaultBoundary: 'untrusted-dom-input',
    staticAdapters: Object.freeze(['graph-ast', 'semgrep']),
    staticRulePrefixes: Object.freeze([
      'graph-ast/xss',
      'graph-ast/inner-html',
      'graph-ast/dynamic-eval',
    ]),
  }),
  Object.freeze({
    id: 'SUPPLY-CHAIN-AND-RELEASE',
    title: 'Supply Chain, Dependencies & Unicode',
    defaultSurface: 'package-and-supply-chain',
    defaultBoundary: 'dependency-and-unicode-boundary',
    staticAdapters: Object.freeze(['unicode-smuggle', 'osv-scanner', 'secrets', 'floor-guard']),
    staticRulePrefixes: Object.freeze(['unicode-smuggle/', 'osv/', 'secret/']),
  }),
  Object.freeze({
    id: 'AI-AND-LLM',
    title: 'AI Agent Surface & LLM Boundaries',
    defaultSurface: 'agent-config',
    defaultBoundary: 'agent-tool-boundary',
    staticAdapters: Object.freeze(['agent-surface', 'unicode-smuggle']),
    staticRulePrefixes: Object.freeze(['agent-surface/', 'unicode-smuggle/']),
  }),
  Object.freeze({
    id: 'CLOUD-AND-DEPLOYMENT',
    title: 'Cloud, CI & Deployment Config',
    defaultSurface: 'deploy-and-ci',
    defaultBoundary: 'ci-and-container-boundary',
    staticAdapters: Object.freeze(['semgrep', 'secrets']),
    staticRulePrefixes: Object.freeze(['secret/']),
  }),
  Object.freeze({
    id: 'DATA-ISOLATION-AND-LIFECYCLE',
    title: 'Data Isolation, Secrets & Persistence',
    defaultSurface: 'storage-and-secrets',
    defaultBoundary: 'secret-and-data-persistence',
    staticAdapters: Object.freeze(['secrets', 'git-forensics', 'graph-ast', 'semgrep']),
    staticRulePrefixes: Object.freeze([
      'secret/',
      'git-forensics/',
      'graph-ast/sql-injection',
      'graph-ast/path-traversal',
    ]),
  }),
  Object.freeze({
    id: 'RESOURCE-EXHAUSTION-AND-AVAILABILITY',
    title: 'Resource Exhaustion & Availability',
    defaultSurface: 'parser-and-runtime',
    defaultBoundary: 'untrusted-input-parsing',
    staticAdapters: Object.freeze(['graph-ast', 'semgrep', 'ruff']),
    staticRulePrefixes: Object.freeze(['graph-ast/circular-dependency', 'graph-ast/']),
  }),
  Object.freeze({
    id: 'DESKTOP-MOBILE-AND-LOCAL-IPC',
    title: 'CLI, Local IPC & Process Boundaries',
    defaultSurface: 'cli-and-ipc',
    defaultBoundary: 'local-process-boundary',
    staticAdapters: Object.freeze(['graph-ast', 'ast-grep', 'floor-guard']),
    staticRulePrefixes: Object.freeze(['graph-ast/command-injection', 'ast-grep/']),
  }),
]);

export const ATTACK_PACK_BY_ID = Object.freeze(
  Object.fromEntries(ATTACK_PACKS.map((pack) => [pack.id, pack]))
);

function normalizeFileList(files) {
  return (Array.isArray(files) ? files : [])
    .map((f) => (typeof f === 'string' ? f : f && typeof f.path === 'string' ? f.path : ''))
    .map((p) => p.replace(/\\/g, '/').replace(/^\.\//, ''))
    .filter(Boolean);
}

export function normalizeArchetypeList(archetypes) {
  if (Array.isArray(archetypes)) {
    return archetypes.map((a) => String(a).trim().toLowerCase()).filter(Boolean);
  }
  if (archetypes && typeof archetypes === 'object' && Array.isArray(archetypes.archetypes)) {
    return archetypes.archetypes.map((a) => String(a).trim().toLowerCase()).filter(Boolean);
  }
  return [];
}

/**
 * Deterministically classifies the 8 canonical attack packs into applicable vs notApplicable
 * from Repo Archetype, surface cues, repository files, and discovered agent-surface artifacts.
 */
export function selectApplicableAttackPacks({
  archetypes = [],
  surfaceCues = [],
  files = [],
  agentSurfaceFiles = [],
} = {}) {
  const archSet = new Set(normalizeArchetypeList(archetypes));
  const cueSet = new Set(
    (Array.isArray(surfaceCues) ? surfaceCues : []).map((c) => String(c).trim().toLowerCase())
  );
  const normFiles = normalizeFileList(files);
  const nonTestFiles = normFiles.filter((p) => !isTestFile(p));
  const normAgentFiles = normalizeFileList(agentSurfaceFiles);

  const applicableMap = new Map([
    ['SUPPLY-CHAIN-AND-RELEASE', true],
    ['RESOURCE-EXHAUSTION-AND-AVAILABILITY', true],
    ['DATA-ISOLATION-AND-LIFECYCLE', true],
    [
      'WEB-PROTOCOL-AND-AUTH',
      archSet.has('backend-service') || normFiles.some((p) => WEB_PATH_RE.test(p)),
    ],
    [
      'CLIENT-SIDE',
      archSet.has('web-frontend') || nonTestFiles.some((p) => CLIENT_PATH_RE.test(p)),
    ],
    [
      'AI-AND-LLM',
      cueSet.has('ai-agent') || normAgentFiles.length > 0 || normFiles.some((p) => AI_PATH_RE.test(p)),
    ],
    ['CLOUD-AND-DEPLOYMENT', normFiles.some((p) => CLOUD_PATH_RE.test(p))],
    [
      'DESKTOP-MOBILE-AND-LOCAL-IPC',
      archSet.has('cli') || normFiles.some((p) => LOCAL_IPC_PATH_RE.test(p)),
    ],
  ]);

  const applicable = [];
  const notApplicable = [];
  for (const pack of ATTACK_PACKS) {
    if (applicableMap.get(pack.id)) applicable.push(pack);
    else notApplicable.push(pack);
  }
  return { applicable, notApplicable };
}
