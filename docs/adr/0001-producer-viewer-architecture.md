# ADR-0001: Producer–Viewer Architecture & Immutable Audit Bundle Contract

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** [Decide Producer-Viewer Architecture & Bundle Contract](../../docs/maps/kaira-audit/decide-producer-viewer-architecture.md), [GLOSSARY.md](../../GLOSSARY.md)

## Context
Kaira Audit forks `braedonsaunders/codeflow` (a 998 KB single-file browser app whose CLI serves raw repository files for in-browser parsing and whose `card/` GitHub Action executes slices of `index.html` inside Node `vm.Script` without AST parsers). Kaira Audit requires a deterministic, secret-safe local CLI that produces SARIF v2.1.0 + blast-radius-weighted graph artifacts for CI and local inspection.

## Decision
1. **Zero-Build Extracted Node ESM Engine + Thin Bundle-Injected `index.html` Viewer (Shape 1):**
   - Extract all parsing, graph/metrics calculation (`calcBlast`, `calcHealth`), scanning, redaction, and ratcheting into a pure Node `>=18` ESM engine (`src/engine/`) using the already-vendored `web-tree-sitter` WASMs, `acorn`, and `babel` directly (eliminating `vm.Script`).
   - Keep `package.json` free of runtime npm dependencies and retain the single-file `index.html` viewer patched at the minimal bundle-hydration seam (`applyPrebuiltBundle`, `GET /__kaira/bundle`, `localSourceKind = 'bundle'`).
2. **Paired 3-File On-Disk Audit Bundle:**
   - Default output directory `.kaira-audit/` (overridable via `--out <dir>`) containing:
     - `findings.sarif.json`: pure, spec-compliant SARIF v2.1.0 (directly consumable by GitHub Code Scanning and CI).
     - `graph.json`: compact structural graph, blast-radius, health, and summary stats (`content: null`).
     - `manifest.json`: bundle envelope (`schemaVersion`, `toolVersion`, `generatedAt`, `repo`, `profile`, `baselineRef`, artifact paths/hashes, summary counts).
3. **Strictly Immutable Bundle-Only Localhost Viewer:**
   - `kaira-audit view <bundle-dir>` binds strictly to loopback (`127.0.0.1`) and serves only static viewer assets plus `GET /__kaira/bundle`.
   - Remove `/__codeflow/file` and `/__codeflow/files` endpoints entirely so the viewer cannot read arbitrary repository files or expose raw secret lines.
4. **Fork Pruning Plan:**
   - Port the ReDoS-safe globber (`card/lib/exclude.js`) and file collector (`card/lib/collect.js`) into `src/engine/`, then delete `card/`.
   - Delete 5 obsolete tests (`card-analyzer-security.test.mjs`, `remove-debug-statement.test.mjs`, `parse-url.test.mjs`, `codeflow-repo-smoke.mjs`, `verify-brain-vault.mjs`), retain the 13 core tests and `tests/fixtures/three-cycles`, and replace the 9 monolith-coupled tests as the engine extracts.

## Considered Options
- **Modular Vite/TypeScript Frontend (`web/`) in v1 (Shape 2):** Rejected for v1 because rewriting ~18k lines of coupled upstream JSX/D3/Three.js adds high migration risk and a build/dependency toolchain before the bundle contract is proven. Because the viewer consumes only the immutable bundle contract, modularizing the UI later remains a clean, isolated swap.
- **Single Monolithic JSON Bundle / Graph Embedded in SARIF:** Rejected because embedding topology/metrics inside SARIF bloats or distorts standard SARIF ingestion, while wrapping SARIF inside a custom JSON breaks direct GitHub Code Scanning / CI upload.
- **On-Demand Redacted Source Preview in Viewer:** Rejected for v1 because any live repository file-read endpoint increases secret-leak blast radius and violates strict producer/viewer immutability.

## Consequences
- **Single owner per state piece:** Node CLI owns analysis and bundle generation; disk owns the immutable Audit Bundle; browser owns ephemeral view state only.
- **Zero-build, zero-dependency v1:** Fast local startup and straightforward CI execution on Node `>=18`.
- **Viewer edits stay scoped:** UI triage work happens inside `index.html` (or native ESM splits) until v1 proves the bundle contract and triage workflow.
