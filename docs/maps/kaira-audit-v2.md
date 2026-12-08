# Horizon Map: Kaira Audit v2 (Coverage-Led & Agent-Surface Audit Workbench)

## Destination
Extend `kaira-audit` v2 with deterministic Unicode, agent-surface, and PII/SPDX hygiene scanners, hardened pre-parse JSON safety bounds, a graph-derived `coverage-ledger.json` (+ Viewer Coverage Panel), a bounded two-stage `Hunter -> Verifier` LLM pipeline (`entrypoint -> sink` graph traces), `gitleaks`/`bandit` adapters, and Forgejo/GitHub CI scaffolding while preserving every v1 standing invariant.

## Notes
- **Git Remotes & Release Rule:** `origin` (Forgejo) is the primary development platform for all v2 branches, ADRs, and commits. `github` is a release mirror only — never push to `github` without explicit user approval. Never embed private Tailscale IPs or internal remote URLs in tracked files ([ADR 0008](../adr/0008-packaging-attribution-and-constraints.md)).
- **Attribution & Clean-Room Boundaries:**
  - `NVIDIA/SkillEvaluator` (Apache-2.0, Python): clean-room Node `>=18` ESM design only (zero Python, Postgres, vector DBs, or Docker Tier-3 harnesses).
  - `cloudflare/security-audit-skill` (MIT): credit in root [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md) when landing `coverage-ledger` / `ledger-validator.mjs` in Slice `v2.2`.
- **Seed & Navigation:** [HANDOFF-V2.md](./HANDOFF-V2.md) | [GLOSSARY.md](../../GLOSSARY.md) | [CONSTRAINTS.md](../../CONSTRAINTS.md) | [v1 Roadmap](./kaira-audit.md)
- **v1 + v2 ADRs:** [ADR 0001](../adr/0001-producer-viewer-architecture.md)–[ADR 0008](../adr/0008-packaging-attribution-and-constraints.md) | [ADR 0009](../adr/0009-deterministic-surface-and-json-bounds.md) | [ADR 0010](../adr/0010-coverage-ledger-and-viewer-ux.md) | [ADR 0011](../adr/0011-adversarial-llm-verification-and-traces.md) | [ADR 0012](../adr/0012-enterprise-adapters-reporters-and-ci-init.md)
- **Standing Non-Negotiable Invariants:** Node `>=18` ESM only; `0` runtime `dependencies` in `package.json`; `0` shell execution (`exec`, `execSync`, `shell: true`), `vm.Script`, `eval`, or `new Function` in `src/` or `cli/`; evidence-only zero-secret reporting + fail-closed pre-write leak guard (`exit 2`); strictly read-only loopback (`127.0.0.1`) viewer with zero raw repo file endpoints; never weaken `CONSTRAINTS.md` or tests; zero unsandboxed execution of target-controlled builds, tests, or fuzzers.

## Decided
- [Stage 1 Reframe Gate & Scope Locks (v2)](kaira-audit-v2/reframe-gate.md): Locked Shape A (Coverage-Led Deterministic Audit Workbench), full `v2.1–v2.4` scope, additive 4-file `.kaira-audit/` bundle (`manifest.json`, `findings.sarif.json`, `graph.json`, optional-to-load `coverage-ledger.json`), `ci init` + `scan --format`, and Forgejo-first workflow (`1A`).
- [Decide Deterministic Security Surface Expansion & Pre-Parse JSON Bounds](kaira-audit-v2/decide-deterministic-surface-and-bounds.md): Locked Shape 1 (`unicode-smuggle` + `agent-surface` in `fast`, `hygiene-compliance` `category: "pii"` + SPDX in `deep`, and shared character-stream pre-parse `src/engine/json-safety.mjs` bounds) ([ADR 0009](../adr/0009-deterministic-surface-and-json-bounds.md)).
- [Decide Deterministic Coverage Ledger, Multi-Run Carry-Forward & Viewer Coverage UX](kaira-audit-v2/decide-coverage-ledger-and-viewer.md): Locked Shape 1 (Kaira-native graph/archetype-derived `coverage-ledger.json`, `completeness: "partial"`, SHA-256 `--prior-ledger` carry-forward, zero-dep `ledger-validator.mjs`, MIT credit in `THIRD_PARTY_NOTICES.md`, and Viewer left-rail `Coverage` tab) ([ADR 0010](../adr/0010-coverage-ledger-and-viewer-ux.md)).
- [Decide Two-Stage Adversarial LLM Verification, Source-Trace Rendering & Quota Guardrails](kaira-audit-v2/decide-adversarial-llm-verification.md): Locked Shape 1 (archetype-routed Hunter + fresh-context Independent Verifier inside isolated empty-`cwd` `second-opinion.mjs`, `maxCalls <= 3`, `0%` default Claude quota, 3-verdict SARIF `codeFlows` + non-blocking default + `--fail-on-confirmed-llm`, and 2D/3D directional trace overlay) ([ADR 0011](../adr/0011-adversarial-llm-verification-and-traces.md)).
- [Decide External Gitleaks & Bandit Adapters, Multi-Format Reporters & Forgejo-First CI Scaffolding](kaira-audit-v2/decide-enterprise-ci-and-adapters.md): Locked Shape 1 (`gitleaks` in `deep`+`forensics` with immediate RAM secret stripping, `bandit` in `deep`, post-redaction `--format sarif|json|markdown|junit` reporters, and Forgejo-first `kaira-audit ci init`) ([ADR 0012](../adr/0012-enterprise-adapters-reporters-and-ci-init.md)).

## Frontier (Open Decision Tickets)
_None — all v2 frontier decisions are locked._

## Fog (Not Yet Specifiable)
_None — all known v2 uncertainties have graduated to the Frontier and been resolved._

## Out of Scope
- Python runtime dependencies, Postgres/vector embedding databases, or Dockerized live-agent Tier-3 benchmark suites.
- Unsandboxed execution of target-controlled builds, tests, browsers, or fuzzers.
- Multi-tenant SaaS, hosted remote viewer, or unapproved auto-patching.
- Automated pushes to the `github` release mirror without explicit user approval.

## Stage 4: Vertical Implementation Slices (Bottom-Up, Fail-Fast)

### Slice v2.1: Hardened Pre-Parse JSON Safety Bounds + Built-In `unicode-smuggle` & `agent-surface` Scanners
- **Goal & Files:**
  - Create `src/engine/json-safety.mjs` (fatal UTF-8 decode, pre-parse character-stream bounds `maxInputBytes`, `maxDepth: 64`, `maxCollectionItems`, `maxObjectFields`, `maxPreflightValues`, Windows reserved device-name guards, and Unicode control/default-ignorable diagnostic escaping) and wire it into `src/engine/config.mjs`, `src/engine/ratchet.mjs`, `src/engine/bundle.mjs`, `src/viewer/server.mjs`, and JSON-parsing adapter boundaries.
  - Create `src/engine/adapters/unicode-smuggle.mjs` (BiDi overrides `CVE-2021-42574` + Unicode Tags `U+E0000–U+E007F` at `error`; zero-width & invisible operators at `warning` with doc dampening; `\uXXXX`/`\u{XXXXX}` escaped diagnostics/snippets; `<50 ms` target) and `src/engine/adapters/agent-surface.mjs` (static `.mcp.json`, `mcp.json`, `**/SKILL.md`, `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.claude/**`, `.gemini/**`, `.cursor/**`, `.github/copilot*`, plugin manifests, and hooks; shell-arg, unpinned `npx -y`/remote MCP, prompt-injection, exfiltration URL, and broad-permission rules; `ai-agent` surface cue).
  - Register both built-in adapters in `src/engine/runner.mjs` under the `fast` profile (plus `ALL_KNOWN_ADAPTER_IDS`) and add unit + runner integration tests in `tests/json-safety.test.mjs`, `tests/adapter-unicode-smuggle.test.mjs`, and `tests/adapter-agent-surface.test.mjs`.
- **Acceptance Criteria:**
  - Malformed UTF-8, oversized payloads, depth `> 64`, Windows reserved device IDs, and control characters in JSON diagnostics fail closed cleanly with escaped error messages.
  - Synthetic BiDi/Tag smuggling and risky `.mcp.json` / `SKILL.md` / hook fixtures emit deterministic, `\u`-escaped, secret-safe SARIF findings inside `fast` with `<50 ms` unicode scan latency on repo fixtures.
  - Self-scan (`node cli/kaira-audit.mjs scan .`) passes with `0` errors on `c:\dev\kaira-audit` (`0` false positives on docs/tests).
- **Verify:**
  - `node --test tests/json-safety.test.mjs tests/adapter-unicode-smuggle.test.mjs tests/adapter-agent-surface.test.mjs`
  - `npm test`
  - `node cli/kaira-audit.mjs scan .`
  - `npm run lint:security`
  - `floor-guard.mjs`

### Slice v2.2: Deterministic `coverage-ledger.json` + Zero-Dep Validator + Viewer Coverage Panel
- **Goal & Files:**
  - Create `src/engine/attack-packs/catalog.mjs` (metadata/boundaries for the 8 modular attack-class packs), `src/engine/coverage-ledger.mjs` (deterministic unit seeding from `graph-ast` entrypoints, `agent-surface` cues, and `Repo Archetype`; `planned | covered | candidate | blocked | not_applicable | out_of_scope`; `completeness: "partial"`; SHA-256 `startingPathHashes` + `--prior-ledger <path>` carry-forward), and `src/engine/ledger-validator.mjs` (pre-write + viewer-load validation using `json-safety.mjs` and `assertSecretSafePayload`).
  - Update `src/engine/bundle.mjs`, `src/engine/runner.mjs`, `cli/kaira-audit.mjs` (`--prior-ledger`), and `src/viewer/server.mjs` (`loadBundleFromDir` loads optional `coverage-ledger.json`, preserves legacy 3-file v1 bundle compatibility with `coverageLedger: null`).
  - Update `index.html` to add the 3rd left-rail tab `Coverage` (`Triage` | `Coverage` | `Bundle & Files`) with status breakdown bar, partial-coverage disclosure banner, filterable matrix, and click-to-highlight graph linkage onto `startingPaths`.
  - Credit `cloudflare/security-audit-skill` (MIT) in `THIRD_PARTY_NOTICES.md`; add `tests/coverage-ledger.test.mjs` and `tests/viewer-coverage-panel.test.mjs`.
- **Acceptance Criteria:**
  - `kaira-audit scan` writes a schema-validated 4-file `.kaira-audit/` bundle (`manifest.json` includes `artifacts.coverageLedger` + `summary.coverage`); corrupt ledger trips validator (`exit 2`, zero disk writes).
  - `--prior-ledger` preserves `prior_covered_same_source` when `startingPaths` SHA-256 hashes match and reopens to `prior_covered_changed_source` on file edit.
  - `kaira-audit view` renders the `Coverage` tab for v2 bundles, highlights `startingPaths` on the graph, and loads legacy 3-file v1 bundles cleanly with `coverageLedger: null` and zero new HTTP endpoints.
- **Verify:**
  - `node --test tests/coverage-ledger.test.mjs tests/viewer-coverage-panel.test.mjs`
  - `npm test`
  - `node cli/kaira-audit.mjs scan .`
  - `npm run lint:security`
  - `floor-guard.mjs`
- **Integration Checkpoint 1 (Slices v2.1–v2.2):** End-to-end `kaira-audit scan .` produces a verified 4-file bundle (`unicode-smuggle` + `agent-surface` + `coverage-ledger.json`) and hydrates cleanly in `kaira-audit view .kaira-audit --no-open` with all tests, `ast-grep`, and `floor-guard.mjs` green.

### Slice v2.3: Archetype-Routed Attack Packs + Two-Stage Hunter -> Verifier LLM Pipeline + 2D/3D Graph Traces
- **Goal & Files:**
  - Populate archetype-routed prompt checklist packs in `src/engine/attack-packs/` (`WEB-PROTOCOL-AND-AUTH`, `CLIENT-SIDE`, `SUPPLY-CHAIN-AND-RELEASE`, `AI-AND-LLM`, `CLOUD-AND-DEPLOYMENT`, `DATA-ISOLATION-AND-LIFECYCLE`, `RESOURCE-EXHAUSTION-AND-AVAILABILITY`, `DESKTOP-MOBILE-AND-LOCAL-IPC`).
  - Upgrade `src/engine/adapters/second-opinion.mjs`, `src/engine/llm-cache.mjs`, `src/engine/config.mjs` (`llm.verifierPreset`, `llm.maxCalls`, `llm.failOnConfirmed`), `src/engine/sarif.mjs` (`codeFlows` + `properties.kaira.{verdict, trace, conditions, validationBlocker}`), `src/engine/ratchet.mjs`, `src/engine/runner.mjs`, and `cli/kaira-audit.mjs` (`--fail-on-confirmed-llm`) to execute Stage 1 Hunter -> deterministic grounding gate -> Stage 2 fresh-context Independent Verifier (`maxCalls <= 3` default, `0%` default Claude quota, per-stage cache keys, `confirmed`/`needs_validation`/`rejected` mapping, `coverage-ledger.json` candidate/verdict sync).
  - Update `index.html` to render directional `ENTRYPOINT -> PROPAGATION -> SINK` overlays on the 2D/3D Blast-Radius Graph (respecting `prefers-reduced-motion`) and clickable trace/condition/validation-blocker cards in the right Evidence Sheet.
  - Update `tests/adapter-second-opinion.test.mjs` and add `tests/viewer-source-traces.test.mjs`.
- **Acceptance Criteria:**
  - Mocked two-stage `second-opinion` runs prove `verifier !== hunter` (separate empty-`cwd` invocation without Hunter reasoning), `maxCalls <= 3` enforcement, per-stage cache hits, and `confirmed` (`warning` + `codeFlows`), `needs_validation` (`note` + `validationBlocker`), and `rejected` (omitted from SARIF, recorded in ledger) semantics.
  - Pre-send leak guard aborts (`exit 2`) with zero temp/cache writes; default run remains non-blocking (`advisory: true`), while `--fail-on-confirmed-llm` fails (`exit 1`) strictly on unsuppressed `confirmed` findings.
  - Viewer renders directional trace paths on 2D/3D canvas without altering the ADR 0004 non-taint transparency label.
- **Verify:**
  - `node --test tests/adapter-second-opinion.test.mjs tests/viewer-source-traces.test.mjs`
  - `node cli/kaira-audit.mjs scan . --profile llm --llm-dry-run`
  - `npm test`
  - `npm run lint:security`
  - `floor-guard.mjs`

### Slice v2.4: PII/SPDX Hygiene, `gitleaks`/`bandit` Adapters, Markdown/JUnit Reporters & Forgejo-First `ci init`
- **Goal & Files:**
  - Implement `src/engine/adapters/hygiene-compliance.mjs` (`category: "pii"` zero-snippet + `assertSecretSafePayload` + baseline-ratchetable, plus SPDX/`LICENSE`/`THIRD_PARTY_NOTICES.md` checks), `src/engine/adapters/gitleaks.mjs` (`deep` working-tree `dir` + `forensics` `git` mode with immediate RAM secret stripping & deduplication), and `src/engine/adapters/bandit.mjs` (`deep` Python-marker-gated zero-shell `execFile`).
  - Wire new adapters into `src/engine/redaction.mjs` (`isPiiFinding` / `category: "pii"`), `src/engine/ratchet.mjs`, `src/engine/runner.mjs`, and `src/engine/doctor.mjs`.
  - Create `src/engine/reporters/markdown.mjs`, `src/engine/reporters/junit.mjs`, and `src/engine/ci-init.mjs`; wire `scan --format <sarif|json|markdown|junit>`, `--report-out <path>`, and `kaira-audit ci init [dir] [--platform forgejo|github|both] [--profile ...] [--force]` in `cli/kaira-audit.mjs`.
  - Add `tests/adapter-hygiene-compliance.test.mjs`, `tests/adapters-gitleaks-bandit.test.mjs`, `tests/reporters-and-ci-init.test.mjs`, and update `CONSTRAINTS.md` measured test-count & line-coverage ratchets.
- **Acceptance Criteria:**
  - `hygiene-compliance` emits zero raw PII characters on disk and allows `.kaira-audit.baseline.json` ratcheting for `category: "pii"` while keeping `in_head: true` `category: "secret"` non-baselineable.
  - Fixture tests verify `gitleaks` RAM secret stripping + deduplication against `secrets`/`git-forensics` and `bandit` Python marker gating + severity mapping.
  - `scan --format sarif,markdown,junit` emits leak-checked `report.md` and `junit.xml` derived solely from the redacted bundle; `kaira-audit ci init` defaults to `.forgejo/workflows/kaira-audit.yml` with zero private IPs and exits `2` on existing workflow files unless `--force` is given.
- **Verify:**
  - `node --test tests/adapter-hygiene-compliance.test.mjs tests/adapters-gitleaks-bandit.test.mjs tests/reporters-and-ci-init.test.mjs`
  - `npm test`
  - `npm run doctor`
  - `node cli/kaira-audit.mjs scan . --profile fast --format sarif,markdown,junit`
  - `npm run lint:security`
  - `floor-guard.mjs`
- **Final Integration Checkpoint (Slices v2.1–v2.4):** Full `npm test`, `npm run doctor`, `npm run lint:security`, `floor-guard.mjs`, `scan` (`fast`, `deep`, `forensics`, `llm --llm-dry-run`, `--format sarif,markdown,junit`), `ci init` fixture checks, and `view --no-open` pass on `origin` (Forgejo) before requesting user approval for any `github` mirror push.
