# Decide Producer-Viewer Architecture & Bundle Contract

- **Type:** `grill` + Stage 3 Dual-Shape Check (HITL)
- **Status:** Decided (2026-12-05)
- **Recorded In:** [ADR 0001: Producer–Viewer Architecture & Immutable Audit Bundle Contract](../../adr/0001-producer-viewer-architecture.md), [GLOSSARY.md](../../../GLOSSARY.md)

## Sharp Question
How should the decoupled Node CLI audit engine interface with the localhost CodeFlow UI, what is the canonical audit bundle schema (SARIF v2.1.0 + companion graph JSON vs SARIF-embedded), and how far do we decouple from the single-file `index.html` and `card/` directory?

## Locked Decisions
1. **Producer–Viewer Shape (Stage 3 Dual-Shape — Shape 1):**
   - Zero-build extracted Node `>=18` ESM engine (`src/engine/`, `src/cli/`) backed directly by vendored `web-tree-sitter` WASMs, `acorn`, and `babel` (no `vm.Script`, zero runtime npm dependencies).
   - Thin bundle-injected `index.html` viewer using the 3-touchpoint hydration seam (`applyPrebuiltBundle`, `GET /__kaira/bundle`, `localSourceKind = 'bundle'`). Modular frontend build (`web/` Vite/TS, Shape 2) deferred until after v1 proves the bundle contract.
   - **State ownership:** Node CLI owns analysis/redaction/ratcheting; on-disk Audit Bundle owns the immutable snapshot; browser viewer owns ephemeral UI state only.
2. **Canonical On-Disk Audit Bundle Layout:**
   - Default directory `.kaira-audit/` (overridable via `--out <dir>`) containing 3 paired files:
     - `findings.sarif.json` — pure SARIF v2.1.0 directly consumable by GitHub Code Scanning / CI.
     - `graph.json` — compact structural topology, blast-radius, health, and stats (`content: null`).
     - `manifest.json` — bundle envelope (`schemaVersion`, `toolVersion`, `generatedAt`, `repo`, `profile`, `baselineRef`, artifact paths/hashes, summary counts).
3. **Localhost Viewer Source-Read Policy:**
   - Strictly immutable bundle-only rendering for v1. Remove `/__codeflow/file` and `/__codeflow/files` completely so the loopback viewer cannot read raw repository source files.
4. **Pruning Plan (`card/` & Tests):**
   - Port `card/lib/exclude.js` and `card/lib/collect.js` into `src/engine/`, then delete `card/`.
   - Delete 5 obsolete test files (`card-analyzer-security.test.mjs`, `remove-debug-statement.test.mjs`, `parse-url.test.mjs`, `codeflow-repo-smoke.mjs`, `verify-brain-vault.mjs`), retain the 13 core tests and `tests/fixtures/three-cycles`, and replace the 9 monolith-coupled tests during engine extraction.
5. **Domain Model & ADR:**
   - Created initial [GLOSSARY.md](../../../GLOSSARY.md) (7 core terms) and [docs/adr/0001-producer-viewer-architecture.md](../../adr/0001-producer-viewer-architecture.md).
