# Kaira Audit v2 — Horizon Map Planning Handoff

## 1. Current Verified v1 Baseline
- **Workspace:** `c:\dev\kaira-audit` on `main` (`29ac131`)
- **Package:** `@kairasystems/kaira-audit` (`v0.1.0`, `private: true`, Node `>=18` ESM, **0 runtime dependencies**)
- **Verification State:**
  - `140/140` CI tests passing across 22 active test files (`CONSTRAINTS.md` Slice 1+ ratchet: `79` tests, `src/` + `cli/` line coverage: `87.56%`)
  - `node cli/kaira-audit.mjs doctor` → `OK` (`35` vendored assets, `19` Tree-sitter WASMs)
  - `ast-grep scan --config scripts/ast-grep/sgconfig.yml src cli` → `0` findings
  - `floor-guard.mjs` → `floor-guard: clean`
  - `node cli/kaira-audit.mjs scan . --profile forensics` → `PASS` (`0` errors)
- **Shipped v1 Architecture (Slices 1–7 Complete):**
  - **Navigation & Governance:** [`AGENTS.md`](../../AGENTS.md), [`GLOSSARY.md`](../../GLOSSARY.md), [`CONSTRAINTS.md`](../../CONSTRAINTS.md), [`docs/README.md`](../README.md), [`docs/adr/0001`–`0008`](../adr/), [`docs/maps/kaira-audit.md`](./kaira-audit.md).
  - **CLI Surface (`cli/kaira-audit.mjs`):** `scan`, `view`, `baseline <status|update|prune>`, `doctor` (bare invocation prints help, `exit 0`; exit codes `0|1|2`).
  - **Profiles & 10 v1 Adapters:** `fast`, `deep`, `forensics`, `llm` across 3 built-in (`graph-ast`, `floor-guard`, `git-forensics`), 6 external (`ast-grep`, `ruff`, `mypy`, `clippy`, `osv-scanner`, `semgrep`), and 1 opt-in advisory LLM (`second-opinion`).
  - **Immutable 3-File Audit Bundle (`.kaira-audit/`):** `manifest.json`, `findings.sarif.json` (SARIF v2.1.0), `graph.json`.
  - **Read-Only Loopback Viewer (`src/viewer/server.mjs` + `index.html`):** Strictly `127.0.0.1`, `GET /__kaira/bundle`, zero raw repository file endpoints, polished Prototype C UX (Triage Rail, non-overlapping flex HUD bar, 2D/3D Blast-Radius Graph, secret-safe Evidence Sheet).
  - **Branding & Graphics:** Fully rebranded to Kaira Audit (`README.md`, `assets/kaira-audit-social.svg`, `assets/kaira-audit-ui.png`); dual MIT attribution preserved in `LICENSE` & `THIRD_PARTY_NOTICES.md`.

## 2. Git Remotes & Release Workflow Rule
- **`origin` (Forgejo — private):** **Primary development platform.** All v2 planning docs, ADRs, branches, and iterative commits live here. Never embed private Tailscale IP addresses in tracked files (ADR 0008).
- **`github` (GitHub — private `kairasystems/kaira-audit`):** **Release mirror ONLY.** Never push to `github` automatically; push only when the user explicitly approves a completed milestone.
- **`upstream` (`braedonsaunders/codeflow`):** Push `DISABLED`.

## 3. Standing Non-Negotiable Invariants (Must Hold in v2)
1. **Zero runtime `dependencies`** in `package.json`; Node `>=18` ESM only; offline-first vendored browser/WASM assets.
2. **Zero shell execution** (`exec`, `execSync`, `shell: true`), `vm.Script`, `eval`, or `new Function` in `src/` or `cli/` (statically enforced by `scripts/ast-grep/`).
3. **Secret-safe evidence-only reporting:** Zero raw secret bytes, prefixes, or snippets persisted to disk or exposed in viewer payloads; fail-closed pre-write leak guard (`exit 2`, zero disk writes).
4. **Strictly read-only loopback viewer (`127.0.0.1`):** Never expose `/__codeflow/file*` or arbitrary raw repository file reads.
5. **No weakening of guardrails:** Never weaken `CONSTRAINTS.md`, test assertions, or dual MIT attribution (`LICENSE`, `THIRD_PARTY_NOTICES.md`), and never silently violate ADR `0001`–`0008` (record intentional v2 evolutions via new ADRs `0009+`).
6. **No unsandboxed target execution:** Never run target-controlled builds, tests, or fuzzers without an OS-enforced sandbox; unverified dynamic leads remain `needs_validation`.

## 4. External Reference Repositories Analyzed for v2

### A. `NVIDIA/SkillEvaluator` (Apache-2.0, Python — clean-room Node ESM re-implementation)
High-value deterministic & workflow capabilities to design natively in Node ESM (do **not** pull in Python, Postgres, vector embeddings, or Docker Tier-3 harnesses):
1. **Unicode Smuggling & Trojan Source Scanner (`unicode-smuggle` built-in adapter):**
   - Scans source code, configs, Markdown, and agent skills in `fast` profile (`<50 ms`, zero deps).
   - Detects Unicode Tag blocks (`U+E0000–U+E007F` hidden ASCII prompt injection), BiDi directional overrides (`CVE-2021-42574`: `U+061C`, `U+200E–U+200F`, `U+202A–U+202E`, `U+2066–U+2069`), zero-width steganography (`U+034F`, `U+180E`, `U+200B–U+200D`, `U+2060`, mid-file `U+FEFF`), and invisible math/layout operators (`U+2061–U+2064`).
2. **AI Agent, MCP & Plugin Static Security Scanner (`agent-surface` built-in adapter):**
   - Audits `.mcp.json`, `mcp.json`, `SKILL.md`, `.claude/`, `.gemini/`, `.cursor/`, `.github/copilot*`, `AGENTS.md`, plugin manifests, and agent/git hooks.
   - Detects unpinned `npx -y` / remote MCP servers, shell-executing MCP args (`sh -c`), over-broad filesystem/network/tool permissions, prompt-injection directives in skill markdown, exfiltration URLs, and unreviewed hooks.
3. **Evidence-Only PII & SPDX/License Hygiene (`hygiene-compliance`) + External `gitleaks` / `bandit` Adapters:**
   - Reuses Kaira Audit's zero-secret-byte redaction gate for PII findings (personal emails, IBAN/SSN/token-adjacent PII) and verifies SPDX license + `THIRD_PARTY_NOTICES` completeness.
   - Adds marker-gated, zero-shell `execFile` external adapters for `gitleaks` and `bandit` under `deep`.
4. **CI Onboarding & Multi-Format Export (`kaira-audit ci init` + `markdown` / `junit`):**
   - One-command scaffolding of Forgejo Actions and GitHub Actions workflows + PR-ready Markdown and JUnit XML outputs alongside SARIF v2.1.0.

### B. `cloudflare/security-audit-skill` (MIT — license-compatible; credit in `THIRD_PARTY_NOTICES.md` if adapting validator/schema logic)
High-value structural audit methodology & verification upgrades:
1. **Deterministic Coverage Ledger (`coverage-ledger.json` + zero-dep validator + Viewer Coverage Panel):**
   - Combines Kaira Audit's dependency graph + `Repo Archetype` (`cli`, `web-frontend`, `backend-service`, `library`) to emit a machine-validated coverage ledger mapping discovered entrypoints & trust boundaries × applicable attack classes (`planned`, `covered`, `candidate`, `blocked`, `not_applicable`, `out_of_scope`), supporting additive multi-run tracking.
2. **3-Verdict Adversarial LLM Verification (`confirmed` / `needs_validation` / `rejected`) & Source-Trace Graph Rendering:**
   - Upgrades Slice 7 `second-opinion` (`--profile llm`) from single-pass review to a two-stage **Hunter → Independent Verifier** pipeline ("the verifier is never the hunter").
   - Requires machine-validated `entrypoint → propagation → sink` traces + preconditions (`conditions`), visualizes traces directly on Kaira Audit's 2D/3D Blast-Radius Graph, keeps unresolved leads at `needs_validation` (zero inflated severity), and preserves non-blocking advisory defaults unless explicitly promoted by policy.
3. **Modular Archetype-Routed Attack-Class Packs:**
   - Automatically selects relevant checklists by `Repo Archetype`: `WEB-PROTOCOL-AND-AUTH`, `CLIENT-SIDE`, `SUPPLY-CHAIN-AND-RELEASE`, `AI-AND-LLM`, `CLOUD-AND-DEPLOYMENT`, `DATA-ISOLATION-AND-LIFECYCLE`, `RESOURCE-EXHAUSTION-AND-AVAILABILITY`, `DESKTOP-MOBILE-AND-LOCAL-IPC`.
4. **Hardened Pre-Parse JSON & Diagnostic Safety Bounds:**
   - Conservative pre-parse caps (`MAX_INPUT_BYTES`, `nestingDepth`, collection item limits, Windows reserved identifier guards, and Unicode control-character escaping in diagnostics) applied across `bundle.mjs`, `config.mjs`, and ledger/findings validators.

## 5. Proposed Out of Scope for v2
- Python runtime dependencies, Postgres/vector embedding databases, or Dockerized live-agent Tier-3 benchmark suites.
- Unsandboxed execution of target-controlled builds, tests, browsers, or fuzzers.
- Multi-tenant SaaS, hosted VPS viewer, or unapproved auto-patching.

## 6. Horizon Map v2 — Frontier Decisions to Lock Before Coding
1. **Stage 1 (Reframe Gate):**
   - Lock v2 target scope (full `v2.1–v2.4` roadmap vs phased delivery) and confirm backward compatibility of `.kaira-audit/` (3-file bundle + optional `coverage-ledger.json` = additive 4-file contract).
   - Confirm CLI surface additions (`kaira-audit ci init`, `--format sarif|json|markdown|junit`, or keeping `scan` flags minimal).
2. **Stage 2 (Decision Frontier → ADRs `0009`–`0012`):**
   - **ADR 0009:** Deterministic Security Surface Expansion (`unicode-smuggle`, `agent-surface`, `hygiene-compliance`, hardened JSON/diagnostic bounds).
   - **ADR 0010:** Deterministic Coverage Ledger Schema, Trust-Boundary Extraction & Viewer Coverage UX.
   - **ADR 0011:** Two-Stage Adversarial LLM Verification (`confirmed` / `needs_validation` / `rejected`), Source-Trace Graph Rendering & Quota/Cost Caps.
   - **ADR 0012:** Enterprise Ecosystem (`gitleaks` / `bandit` adapters, `markdown` / `junit` reporters, `kaira-audit ci init` for Forgejo & GitHub).
3. **Stage 3 (Prototypes) & Stage 4 (Vertical Slices `v2.1`–`v2.4`):**
   - `v2.1`: `unicode-smuggle` + `agent-surface` + hardened JSON/diagnostic bounds.
   - `v2.2`: `coverage-ledger.json` + zero-dep validator + Viewer Coverage Panel.
   - `v2.3`: Archetype-routed attack-class packs + 2-stage Hunter → Verifier LLM pipeline + `entrypoint → sink` trace rendering on 2D/3D graph.
   - `v2.4`: `gitleaks` / `bandit` adapters, PII/SPDX hygiene, `markdown` / `junit` reporters, and `kaira-audit ci init` (Forgejo & GitHub Actions).
