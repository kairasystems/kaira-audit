# Decide Deterministic Coverage Ledger, Multi-Run Carry-Forward & Viewer Coverage UX

- **Type:** `grill` + Stage 3 Dual-Shape Check (HITL)
- **Status:** Decided (2026-12-08)
- **Recorded In:** [ADR 0010: Deterministic Coverage Ledger Contract, Multi-Run Carry-Forward & Viewer Coverage UX](../../adr/0010-coverage-ledger-and-viewer-ux.md), [GLOSSARY.md](../../../GLOSSARY.md)

## Sharp Question
How should Kaira Audit v2 represent, validate, carry forward across runs, and visualize security audit coverage without requiring LLM calls or violating the read-only bundle contract?

## Stage 3 Dual-Shape Check
- **Shape 1 (Chosen — 3A): Kaira-Native Graph & Archetype-Derived Deterministic Ledger + Zero-Dep Validator**
  - Derives `surface × trust_boundary × attack_class` units deterministically from `graph-ast` entrypoints, `agent-surface` artifacts, and multi-label `Repo Archetype` across 8 modular attack-class packs, emitting `.kaira-audit/coverage-ledger.json` on every `scan` and validating it with `src/engine/ledger-validator.mjs` before disk write.
- **Shape 2 (Rejected): 1:1 Port of `security-audit-skill` 19-Field Multi-Wave Agent Schema**
  - Rejected because fields like `wave` and `agent_id` assume iterative LLM agent swarms and would require synthetic placeholder values during deterministic `fast` / `deep` runs.

## Locked Decisions
1. **Additive 4-File Bundle:** `.kaira-audit/coverage-ledger.json` (`schemaVersion: 1`) added alongside `manifest.json` (optional `manifest.artifacts.coverageLedger`), `findings.sarif.json`, and `graph.json`. Legacy 3-file v1 bundles remain loadable in `kaira-audit view` (`coverageLedger: null`).
2. **Closed Statuses & Honest Completeness:** Units use `planned | covered | candidate | blocked | not_applicable | out_of_scope` with `evidenceKind` (`static-rules` vs `llm-verified` vs `none`) and top-level `completeness: "partial"` disclosure so static passes never imply semantic exhaustion.
3. **SHA-256 Multi-Run Carry-Forward (`--prior-ledger <path>`):** Compares current SHA-256 digests of `startingPaths` against prior runs to compute `priorStatus` (`new`, `prior_covered_same_source`, `prior_covered_changed_source`, `prior_confirmed_same_source`, `prior_confirmed_changed_source`, `prior_needs_validation`), reopening units whenever source changes.
4. **MIT Attribution & Validator:** Credit `cloudflare/security-audit-skill` (MIT) in `THIRD_PARTY_NOTICES.md` when landing `ledger-validator.mjs` in Slice `v2.2`; validator enforces `json-safety.mjs` bounds, canonical ID grammar, POSIX path safety, and `assertSecretSafePayload` (`exit 2` on failure).
5. **Viewer Coverage Tab:** Add a 3rd left-rail tab `Coverage` (`Triage` | `Coverage` | `Bundle & Files`) inside `index.html` with a status breakdown bar, partial-coverage banner, filterable `surface × attack_class` matrix, and click-to-highlight graph linkage onto `startingPaths` nodes (zero new HTTP endpoints).
