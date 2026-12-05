# Kaira Audit (`kaira-audit`) — Fresh Workspace Handoff

## Context & Provenance
- **Workspace:** `c:\dev\kaira-audit` (isolated from `c:\dev\skillList` and `priima-kit`)
- **Upstream base:** Cloned from `braedonsaunders/codeflow` (**MIT License** — preserve original MIT copyright notice alongside Kaira Systems' copyright).
- **Remotes:** `upstream` points to `braedonsaunders/codeflow` with push `DISABLED` so upstream can never be pushed to accidentally. No `origin` configured yet (target later: private `kairasystems/kaira-audit`).

## Verified Findings from Upstream Codebase
- `index.html` (~998 KB) is a single-file browser monolith with explicit marker blocks (`// ===== CODEFLOW_ANALYZER_START =====`, `// ===== CODEFLOW_METRICS_START =====`).
- `cli/codeflow.mjs` serves `index.html` on `localhost` with path-traversal guards (`resolveSafeExistingPath`, `isAllowedCliRequest`) and file watching.
- `card/lib/analyzer.js` runs the analyzer headlessly in Node via `vm.Script` with `TreeSitter: undefined`, `Babel: undefined`, `acorn: undefined` (falling back to regex heuristics).
- **Observed limitations on real repos (e.g., `kairasystems/priima-kit`):**
  - Flags intentional CLI `console.log` output as removable debug patches.
  - Reports `0 test files` when tests don't match narrow `*.test.*` globs.
  - Emits false-positive React `Context Provider` / `TODO` findings on non-React repos and regexes.
  - Has no Git-history secret/bloat forensics, no `floor-guard` / `CONSTRAINTS.md` enforcement, no real SAST/AST adapters, and no cross-family LLM audit integration.

## Horizon Map — Stage 1 Reframe Seed
- **Candidate Product Shape (Recommended — A):** **Graph-Backed SARIF Audit Workbench** (CLI-first deterministic audit engine + CodeFlow interactive graph UI running locally or on an authenticated VPS).
  - *Alternative B (to decide in Stage 1):* Also include automated GitHub PR webhooks + historical trend database.
- **Core Architectural Vocabulary:**
  1. **SARIF** (standard findings interchange format so every scanner plugs into one graph UI + GitHub Security tab)
  2. **Secret-Safe Evidence-Only Reporting** (never persist/display matched secret line contents — only `file`, `line`, `blob/commit`, `rule`, `in_head`)
  3. **Baseline Ratcheting** (block new regressions without noise from legacy debt)
  4. **Scanner Adapter Seam** (`floor-guard`, Git-history blob scanner, `ast-grep`, `clippy`/`ruff`/`mypy`, `osv-scanner`/`semgrep`, optional `second-opinion.mjs`)
  5. **Dual-Mode Execution** (deterministic CLI produces SARIF/JSON; UI/VPS only visualizes)
  6. **Blast-Radius-Weighted Severity** (combine dependency graph blast radius with security/quality findings)
- **Proposed Out of Scope (v1):** Multi-tenant SaaS, billing/user-management, writing custom compilers from scratch, or unapproved auto-patching.

## Next Step in the New Workspace
Open `c:\dev\kaira-audit` in a fresh Antigravity workspace and run:
```text
/horizon-map Read docs/maps/HANDOFF.md and finish Stage 1 (Reframe Gate) + Stage 2 (Chart the Decision Frontier) for kaira-audit.
```
