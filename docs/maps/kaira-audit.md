# Horizon Map: Kaira Audit (Graph-Backed SARIF Audit Workbench)

## Destination
A deterministic, secret-safe `kaira-audit` local CLI that orchestrates pluggable static, Git-forensics, and optional LLM scanners into baseline-ratcheted SARIF v2.1.0 + blast-radius-weighted graph bundles, inspected through a read-only localhost CodeFlow graph UI.

## Notes
- **Provenance & License:** Clean fork of `braedonsaunders/codeflow` (MIT). Preserve upstream MIT copyright notice alongside Kaira Systems' copyright. `upstream` remote push is `DISABLED`; no `origin` remote configured yet.
- **Seed Context:** [HANDOFF.md](../HANDOFF.md)
- **Domain Glossary & ADRs:** [GLOSSARY.md](../../GLOSSARY.md) | [ADR 0001: Producer–Viewer Architecture & Bundle Contract](../adr/0001-producer-viewer-architecture.md) | [ADR 0002: Scanner Adapter Seam & Execution Profiles](../adr/0002-scanner-adapter-seam.md)
- **Standing Constraints:** Node `>=18`, loopback-only localhost server for v1, secret-safe evidence-only artifacts (never persist or display raw secret line contents), and deletion bias over carrying unused upstream complexity.

## Decided
- [Stage 1 Reframe Gate & Scope Locks](kaira-audit/reframe-gate.md): Locked Shape A (Graph-Backed SARIF Audit Workbench), local CLI + localhost UI only for v1, clean fork free to decouple from single-file `index.html` and prune `card/`, and 7 core domain terms.
- [Survey Upstream UI & Localhost Server Seam](kaira-audit/survey-upstream-ui-seam.md): Confirmed `index.html` already hydrates from pure JSON with `content: null` via `applyCachedAnalysis()` and blocks raw reads when `localSourceKind` is `'bundle'`, enabling a 3-touchpoint read-only bundle seam.
- [Survey Upstream Analyzer, Vendored Parsers, and Deletion Surface](kaira-audit/survey-upstream-analyzer-and-tests.md): Verified vendored `web-tree-sitter` (18 WASMs), `acorn`, and `babel` run headlessly in Node `>=18`; pinpointed all upstream false-positive & secret-leak bugs; mapped `card/` + 5 obsolete test files for deletion and 13 core tests for retention.
- [Decide Producer-Viewer Architecture & Bundle Contract](kaira-audit/decide-producer-viewer-architecture.md): Locked Shape 1 (zero-build Node ESM engine + thin bundle-injected `index.html`), paired 3-file bundle (`manifest.json`, `findings.sarif.json`, `graph.json` in `.kaira-audit/`), strictly immutable bundle-only loopback viewer, and `card/` + obsolete test pruning ([ADR 0001](../adr/0001-producer-viewer-architecture.md)).
- [Decide Scanner Adapter Seam & Execution Profiles](kaira-audit/decide-scanner-adapter-seam.md): Locked Shape 1 (static ESM adapter registry + central `execFile` runner with mandatory redaction gate, no repo-local plugins), 4 profiles (`fast` default, `deep`, `forensics`, opt-in `llm`), marker-gated auto-discovery with SARIF `toolExecutionNotifications` and `--require` exit-2 fail-closed policy, 10 v1 adapters (3 built-in, 6 external, 1 opt-in LLM), and one SARIF `run` per adapter ([ADR 0002](../adr/0002-scanner-adapter-seam.md)).

## Frontier (Open Decision Tickets)
- [Decide Secret-Safe Redaction & Baseline Ratcheting Semantics](kaira-audit/decide-secret-safe-ratcheting.md) — `grill` (HITL, **ready — recommended next**)
- [Decide Blast-Radius Severity Formula & Noise Suppression Rules](kaira-audit/decide-blast-radius-scoring.md) — `grill` (HITL, ready)

## Fog (Not Yet Specifiable)
- Interactive localhost UI triage UX for SARIF findings, ratchet state filters (`new` vs `baseline`), secret-safe evidence inspection, and blast-radius path highlighting (candidate `prototype` once bundle contract and scoring are locked).
- Git-history forensics scope and performance bounds on large repositories (packfiles, binary bloat thresholds, `in_head` vs historical-only reporting).
- Optional cross-family LLM audit (`second-opinion.mjs`) SARIF mapping, cost/caching controls, and non-blocking policy.
- Packaging, CLI binary naming (`kaira-audit`), dual MIT copyright layout, `CONSTRAINTS.md` setup, and private `kairasystems/kaira-audit` remote bootstrap.

## Out of Scope
- **Authenticated VPS / remote hosted viewer & remote scan triggers** — deferred to v2 (v1 is strictly local CLI + localhost UI).
- **GitHub PR webhook daemon & historical trend database** — excluded by Shape A; v1 produces stateless per-run artifacts consumable directly by CI/GitHub Code Scanning.
- **Multi-tenant SaaS, user management, and billing** — excluded.
- **Custom language compilers or full interprocedural taint engines from scratch** — reuse existing scanners and vendored parsers behind the adapter seam.
- **Unapproved auto-patching / silent code modification** — audit and report only in v1.
