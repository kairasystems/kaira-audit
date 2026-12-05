# Stage 1 Reframe Gate & Scope Locks

- **Type:** `reframe` (HITL)
- **Status:** Decided (2026-12-05)

## Locked Product Shape & Boundaries
1. **Product Shape — Shape A: Graph-Backed SARIF Audit Workbench**
   - Stateless CLI produces deterministic SARIF v2.1.0 + companion graph/metrics bundles; CodeFlow UI visualizes artifacts. No webhook daemon or trend database.
2. **v1 Deployment Boundary — Local CLI + Localhost UI Only**
   - Localhost-only serving (`LOOPBACK_HOSTS`) for v1. Authenticated VPS hosting and remote viewing are explicitly deferred to v2.
3. **Upstream Fork Strategy — Clean Fork**
   - Preserve `braedonsaunders/codeflow` MIT attribution alongside Kaira Systems' copyright.
   - Free to decouple the CLI engine from the 998 KB single-file `index.html` monolith and prune unused `card/` GitHub Action code.

## Verified Domain Vocabulary (Carryover vs. Analogies That Break)
1. **SARIF v2.1.0 (OASIS Standard):** Canonical interchange for findings (`runs[]`, `tool.driver.rules[]`, `results[]`, `partialFingerprints`, `baselineState`). *Breaks:* SARIF `graphs` are too verbose for interactive force-directed topology + live health/blast metrics; pair SARIF findings with a compact companion graph payload.
2. **Secret-Safe Evidence-Only Reporting:** Record only `file`, `line`, `blob_oid`/`commit_sha`, `rule_id`, `in_head`, and non-secret metadata. *Breaks:* Standard scanners often emit raw matched lines in SARIF `region.snippet.text`; the adapter seam must strip/redact snippets for secret rules prior to persistence or UI display.
3. **Baseline Ratcheting (Differential Auditing):** Block on `new` findings while keeping legacy debt visible (`unchanged`/`absent`). *Breaks:* Line shifts break naive `file:line` fingerprints; requires stable content/symbol-anchored fingerprints that never leak secret values.
4. **Scanner Adapter Seam (Tiered Execution):** Uniform subprocess boundary mapping heterogeneous scanners (`floor-guard`, Git-history scanner, `ast-grep`, `ruff`/`clippy`/`mypy`, `osv-scanner`/`semgrep`, optional `second-opinion.mjs`) into SARIF. *Breaks:* Scanners vary widely in speed, availability, and determinism; requires explicit execution profiles (`fast`, `deep`, `forensics`, `llm`).
5. **Dual-Mode Execution (Producer / Viewer Split):** Deterministic CLI produces immutable audit bundles; UI stays strictly read-only. *Breaks:* Upstream `cli/codeflow.mjs` serves raw repo files for in-browser parsing; switching to CLI-produced bundles alters the `index.html` ingestion contract.
6. **Blast-Radius-Weighted Severity:** Combines structural blast radius (`calcBlast`) with finding severity to surface high-impact risk. *Breaks:* Static import/call graphs approximate structural reach, not proven runtime taint exploitability; label transparently as *blast-radius priority*.
7. **Upstream Monolith Boundary:** Upstream `card/lib/analyzer.js` executes slices of `index.html` in Node `vm.Script` with `TreeSitter`/`Babel`/`acorn` set to `undefined`. Decoupling unlocks real headless parsing and modular testing.
