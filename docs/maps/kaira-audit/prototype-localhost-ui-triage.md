# Prototype Localhost UI Triage UX & Blast-Radius Path Highlighting

- **Type:** `prototype` (HITL)
- **Status:** Decided (2026-12-07)
- **Recorded In:** [ADR 0005: Localhost UI Triage UX & Blast-Radius Path Highlighting](../../adr/0005-localhost-ui-triage-ux.md)

## Sharp Question
What interactive triage layout inside the read-only localhost `index.html` viewer makes SARIF findings, ratchet state filters (`new` vs `baseline` vs `waived`), secret-safe evidence inspection, and structural blast-radius path highlighting fast and unambiguous without accessing raw source files?

## Locked Decisions
1. **Graph-First Left Triage Rail + Full-Bleed Canvas + Dismissible Right Evidence Sheet (Prototype C) in `index.html`:**
   - Validated across 3 interactive localhost prototypes (A: Split Right-Rail, B: Bottom Sortable Table + Inspector, C: Graph-First Left Rail + Sheet); locked **Prototype C** while keeping ADR 0001 (`index.html` thin bundle seam) intact.
   - Left rail defaults to priority-sorted **Triage Queue** (`All` / `New` / `Baseline` / `Waived` + expired waivers, search, `J`/`K` stepping, and native `popover` **Facets** for `priorityTier`, SARIF `level`, and adapter provenance), with top-bar `toolExecutionNotifications` popover and `READ-ONLY BUNDLE · 0 RAW SOURCE` badge.
   - Selecting a finding opens the **Contextual Right Evidence Sheet** (`Esc`/`×` dismisses back to full-bleed graph).
2. **Secret-Safe Evidence Drawer Contract:**
   - Secret findings display a `CONTENT REDACTED — ZERO SECRET BYTES PERSISTED` shield, deterministic redacted template, and non-sensitive metadata (`file:line`, `in_head`, `enclosingSymbol`, `assignmentLhs`, `blob_oid`, `commit_sha`) with zero snippets or prefix/suffix previews; non-secret findings show bounded `<=160`-char scrubbed snippets, waiver/advisory badges, `<details>` score breakdown, and one-click `Copy kaira/v1` fingerprint copy.
3. **Blast-Radius Path Highlighting & Mandatory Non-Taint Transparency:**
   - Clicking a `graphMapped: true` finding highlights `SOURCE`, `H1` `directDependents` (solid purple), `H2`/`H3` `transitiveDependents` (dashed cyan), and toggleable `testDependents` (amber dashed, off by default), paired with **Isolate Subgraph**, **Blast Path to Entrypoint** breadcrumb strip, `graphMapped: false` unmapped banner, and the mandatory **"Structural Blast-Radius Priority (graph fan-in & surface cues — not runtime taint/exploitability)"** HUD label + native `popover="hint"` toggletip.
4. **Optional v1.1 Export Boundary:**
   - Archify v3.3.5 (`archify` / `archify-pr` / Explainer) JSON-IR -> shareable HTML+SVG blast-radius diagrams recorded as an optional v1.1 export feature on top of the immutable secret-safe bundle (never reopening ADR 0001 or capturing raw source).
