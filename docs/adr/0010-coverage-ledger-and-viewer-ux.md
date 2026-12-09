# ADR-0010: Deterministic Coverage Ledger Contract, Multi-Run Carry-Forward & Viewer Coverage UX

- **Status:** Accepted
- **Date:** 2026-12-08
- **Related:** [Decide Deterministic Coverage Ledger, Multi-Run Carry-Forward & Viewer Coverage UX](../../docs/maps/kaira-audit-v2/decide-coverage-ledger-and-viewer.md), [ADR 0001: Producer–Viewer Architecture & Immutable Audit Bundle Contract](0001-producer-viewer-architecture.md), [ADR 0004: Blast-Radius Priority Scoring & Noise Suppression Rules](0004-blast-radius-scoring.md), [ADR 0005: Localhost UI Triage UX & Blast-Radius Path Highlighting](0005-localhost-ui-triage-ux.md), [GLOSSARY.md](../../GLOSSARY.md)

## Context
Static and advisory security scans frequently create an illusion of completeness when they report zero findings without stating which entrypoints, trust boundaries, and attack classes were actually examined versus skipped or left out of scope. Adopting the deterministic coverage-ledger discipline from `cloudflare/security-audit-skill` (MIT) into Kaira Audit requires a schema that works deterministically in zero-LLM `fast` runs, preserves backwards compatibility with v1 3-file bundles, tracks source changes across runs, and renders in the strictly read-only localhost viewer.

## Decision
1. **Additive 4-File Audit Bundle Contract (Compatible Evolution of ADR 0001):**
   - `kaira-audit scan` emits `.kaira-audit/coverage-ledger.json` (`schemaVersion: 1`) alongside `manifest.json`, `findings.sarif.json`, and `graph.json`.
   - `manifest.json` adds optional `artifacts.coverageLedger: { path: "coverage-ledger.json", sha256 }` and a compact `summary.coverage` count rollup.
   - `src/viewer/server.mjs` (`loadBundleFromDir`) loads and leak-checks `coverage-ledger.json` when declared/present, and sets `coverageLedger: null` for legacy 3-file v1 bundles so v1 bundles remain fully inspectable.
2. **Kaira-Native Deterministic Coverage Unit Model (Shape 1):**
   - Seed coverage units deterministically in `src/engine/coverage-ledger.mjs` from `graph-ast` entrypoints, `agent-surface` artifacts, and multi-label `Repo Archetype` (`cli`, `web-frontend`, `backend-service`, `library`, plus `ai-agent` surface) across 8 modular attack-class packs (`WEB-PROTOCOL-AND-AUTH`, `CLIENT-SIDE`, `SUPPLY-CHAIN-AND-RELEASE`, `AI-AND-LLM`, `CLOUD-AND-DEPLOYMENT`, `DATA-ISOLATION-AND-LIFECYCLE`, `RESOURCE-EXHAUSTION-AND-AVAILABILITY`, `DESKTOP-MOBILE-AND-LOCAL-IPC`).
   - Each unit carries a canonical `coverageId` (`<surfaceId>::<trustBoundary>::<attackClass>`), `surface`, `trustBoundary`, `attackClass`, `startingPaths` (POSIX repo-relative paths), `startingPathHashes` (SHA-256 of each starting file), `status`, `evidenceKind` (`"static-rules" | "llm-verified" | "none"`), `priorStatus`, `findingFingerprints`, and optional `note`.
3. **Closed Coverage States, Honest Partiality & Multi-Run Carry-Forward (`--prior-ledger <path>`):**
   - Unit `status` is restricted to: `planned`, `covered`, `candidate`, `blocked`, `not_applicable`, `out_of_scope`.
   - Top-level `completeness` is explicitly `"partial"` whenever any unit remains `planned`/`blocked` or only deterministic static rules ran (`evidenceKind === "static-rules"`), preventing silent "everything is secure" claims.
   - Passing `--prior-ledger <path>` (or auto-reading a prior `.kaira-audit/coverage-ledger.json` when explicitly enabled) compares current SHA-256 digests of `startingPaths` against the prior run to assign `priorStatus` (`new`, `prior_covered_same_source`, `prior_covered_changed_source`, `prior_confirmed_same_source`, `prior_confirmed_changed_source`, `prior_needs_validation`), automatically reopening units whose source bytes changed.
4. **Zero-Dependency Validator (`src/engine/ledger-validator.mjs`) & MIT Attribution:**
   - Validates `coverage-ledger.json` before disk write and inside `loadBundleFromDir` using `json-safety.mjs` preflight bounds, canonical `coverageId` / fingerprint grammar, POSIX repo-relative path traversal checks, Windows reserved device-name guards, and `assertSecretSafePayload` (aborting with exit code `2` on failure).
   - Credit `cloudflare/security-audit-skill` (MIT) in `THIRD_PARTY_NOTICES.md` when landing the validator and ledger implementation in Slice `v2.2`.
5. **Localhost Viewer Coverage Panel (Compatible Evolution of ADR 0005):**
   - Add a 3rd tab **`Coverage`** to the left rail (`Triage` | `Coverage` | `Bundle & Files`) in `index.html`, consuming only `bundle.coverageLedger` from `GET /__kaira/bundle` (zero new HTTP endpoints, zero raw repository reads).
   - Displays a status breakdown bar, explicit partial-coverage disclosure banner, filterable `surface × attack_class` table, and click-to-highlight graph linkage onto `startingPaths` nodes (degrading gracefully with a legacy-bundle notice when `coverageLedger === null`).

## Considered Options
- **1:1 Port of `security-audit-skill` 19-Field Multi-Wave Agent Schema:** Rejected because `wave` and `agent_id` fields require fabricated placeholder values during zero-LLM deterministic `fast` / `deep` runs.
- **Embedding the Full Coverage Ledger Inside `manifest.json`:** Rejected to keep `manifest.json` compact as a fast hash/summary envelope while keeping `coverage-ledger.json` independently schema-validated and replaceable across runs.
- **Inferring Unchanged Units Solely From Git Ref / Commit SHA:** Rejected because dirty working trees or unreviewed local edits invalidate ref-only equality checks; per-file SHA-256 digests on `startingPaths` catch every local modification.

## Consequences
- **Auditable coverage gaps:** Every `scan` outputs concrete, machine-validated proof of which boundaries and attack packs were examined versus left `planned`, `blocked`, or `not_applicable`.
- **Clean backwards compatibility:** Legacy v1 3-file bundles continue loading without error in `kaira-audit view`.
- **Incremental multi-run precision:** Source-hash comparison automatically flags changed boundaries for re-audit.
