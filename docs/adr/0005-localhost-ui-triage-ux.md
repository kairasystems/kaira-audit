# ADR-0005: Localhost UI Triage UX & Blast-Radius Path Highlighting

- **Status:** Accepted
- **Date:** 2026-12-07
- **Related:** [Prototype Localhost UI Triage UX & Blast-Radius Path Highlighting](../../docs/maps/kaira-audit/prototype-localhost-ui-triage.md), [ADR 0001: Producer–Viewer Architecture & Immutable Audit Bundle Contract](0001-producer-viewer-architecture.md), [ADR 0002: Scanner Adapter Seam & Execution Profiles](0002-scanner-adapter-seam.md), [ADR 0003: Secret-Safe Redaction, Evidence-Only Schema & Baseline Ratcheting](0003-secret-safe-ratcheting.md), [ADR 0004: Blast-Radius Priority Scoring & Noise Suppression Rules](0004-blast-radius-scoring.md), [GLOSSARY.md](../../GLOSSARY.md)

## Context
Upstream CodeFlow's `index.html` viewer displays a flat security list that opens a generic drill-down modal without highlighting blast-radius paths, separating ratchet states (`new` vs `baseline` vs `waived` vs expired waivers), or enforcing secret-safe evidence presentation. Three contrasting interactive localhost prototypes (A: Split Right-Rail, B: Bottom Sortable Table + Permanent Inspector, C: Graph-First Left Triage Rail + Contextual Evidence Sheet) were built and evaluated against a realistic ADR 0001–0004 Audit Bundle.

## Decision
1. **Graph-First Left Triage Rail + Full-Bleed Canvas + Dismissible Right Evidence Sheet (Prototype C) in `index.html`:**
   - Preserves ADR 0001 unchanged: zero-build thin bundle-injected `index.html` operating strictly in read-only loopback bundle mode (`localSourceKind = 'bundle'`, zero repository source reads).
   - **Left Triage Rail (`~340px`, reusing `.sidebar` + `.sidebar-tabs`):** defaults to the priority-sorted **Triage Queue** in bundle mode (with a tab toggle to `Bundle & Files`), featuring ratchet filter buttons (`All`, `New`, `Baseline`, `Waived`, plus fail-closed `EXPIRED WAIVER` badges), text search, `J`/`K` keyboard stepping, and a native HTML `popover` **Facets** menu (`priorityTier`, SARIF `level`, adapter/run provenance) for progressive disclosure.
   - **Top Bar:** displays repository name, detected archetypes, a `READ-ONLY BUNDLE · 0 RAW SOURCE` badge, and a native `popover` for SARIF `toolExecutionNotifications` (missing/skipped optional adapters and advisory runs).
   - **Contextual Right Evidence Sheet (`~390px`, reusing `.right-panel`):** remains closed until a finding is selected so the graph canvas stays full-bleed during exploration; dismissible via `Esc` or `×` to immediately reclaim the canvas.
2. **Secret-Safe Evidence Drawer Contract (Zero Raw Source / Zero Secret Bytes):**
   - **Secret-class findings (`category === "secret"`):** render a prominent `CONTENT REDACTED — ZERO SECRET BYTES PERSISTED` shield, the deterministic redacted message template, and structured non-sensitive metadata (`file:line`, `in_head` live vs Git-history badge, `enclosingSymbol`, `assignmentLhs`, `blob_oid`, `commit_sha`). Raw snippets and prefix/suffix previews are strictly forbidden (ADR 0003).
   - **Non-secret findings:** render message, `file:line`, `enclosingSymbol`, and bounded single-line `region.snippet` (`<= 160` chars) with visual highlighting of `[REDACTED:...]` placeholders.
   - **Ratchet, Waiver & Score Controls:** display active waiver metadata (`owner`, `expires`, `reason`), expired-waiver fail-closed reactivation banners, `ADVISORY · NON-BLOCKING` tags for `llm` findings, one-click `Copy kaira/v1` fingerprint copy (with polite `aria-live` feedback), an expandable `<details>` score breakdown (`base + blastLift + exposureBoost - dampener`), and clickable `directDependents`/`transitiveDependents`/`testDependents` file chips.
3. **Blast-Radius Path Highlighting, Isolate Subgraph & Mandatory Non-Taint Transparency:**
   - Selecting a `graphMapped: true` finding highlights the target node (`SOURCE`), 1-hop production `directDependents` (`H1`, solid purple), 2–3 hop production `transitiveDependents` (`H2`/`H3`, dashed cyan respecting `prefers-reduced-motion`), and optional toggleable `testDependents` (`TEST`, amber dashed, off by default so test edges never inflate visual production blast radius).
   - Canvas HUD provides an **Isolate Subgraph** toggle (hide vs dim unrelated nodes), a **Test Edges** toggle, an on-canvas **Blast Path to Entrypoint** breadcrumb strip (`SRC → H1 → H2`), and reverse linkage (clicking any graph node selects/filters its findings).
   - `graphMapped: false` findings (manifests, lockfiles, historical `in_head: false` Git blobs) display a non-blocking canvas banner (`Not mapped to current code graph — blastScore: 0`) without breaking graph state.
   - Both the persistent canvas HUD and Evidence Sheet always display the mandatory ADR 0004 label **"Structural Blast-Radius Priority (graph fan-in & surface cues — not runtime taint/exploitability)"**, paired with a native `popover="hint"` toggletip (`beforetoggle` fallback + `aria-expanded` sync).
4. **Optional v1.1 Export Boundary (Archify JSON-IR):**
   - Portable standalone HTML/SVG/Route Share Card blast-radius diagrams and `archify-pr` / Explainer reports via globally installed Archify (`v3.3.5`) are scoped as an optional v1.1 export feature consuming only the immutable secret-safe Audit Bundle (`graph.json` + `findings.sarif.json`), never invoking Archify's raw-source `code-analysis` capture and never reopening ADR 0001.

## Considered Options
- **Prototype A (Split Right-Rail List ↔ Docked Drawer):** Rejected because replacing the findings list with the evidence drawer hides queue context when comparing findings, despite having the smallest diff to `index.html`.
- **Prototype B (Collapsible Bottom Sortable Table + Permanent Right Inspector):** Rejected as the default v1 layout because splitting the viewport vertically reduces graph canvas height on standard laptop screens.
- **Replacing `index.html` with Archify's Viewer in v1:** Rejected because Archify is designed for bounded authored diagrams/explainers rather than whole-repo SARIF triage dashboards, its `code-analysis` module captures raw source excerpts (violating ADR 0001/0003), and vendoring its Apache-2.0 viewer would reopen ADR 0001.

## Consequences
- **Progressive disclosure & graph dominance:** Full-bleed graph exploration by default with instant access to secret-safe evidence, `Isolate Subgraph`, and entrypoint path traces.
- **Clean `index.html` patch:** Reuses existing `.sidebar` (left) and `.right-panel` (right) containers with zero build toolchain or runtime npm dependencies.
- **Clear v1.1 export extension point:** Archify JSON-IR / `archify-pr` / Explainer exports can plug cleanly onto the immutable bundle contract without complicating v1.
