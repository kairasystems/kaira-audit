# Survey Upstream Analyzer, Vendored Parsers, and Deletion Surface

- **Type:** `research` (AFK)
- **Status:** Completed (2026-12-05)
- **Unblocks:** [Decide Producer-Viewer Architecture & Bundle Contract](decide-producer-viewer-architecture.md), [Decide Blast-Radius Severity Formula & Noise Suppression Rules](decide-blast-radius-scoring.md)

## Sharp Question
Which exact analyzer rules in `index.html` generate the false positives observed in `HANDOFF.md`, can the vendored `tree-sitter`/`acorn`/`babel` assets run headlessly in Node `>=18` without a browser, and what parts of `card/`, `scripts/`, and `tests/` should be retained vs deleted in our clean fork?

## Findings

### 1. False-Positive Root Causes & Upstream Bugs in `index.html`
- **Intentional CLI `console.log` flagged as debug patches (2 paths):**
  - `Parser.detectSecurity` (`:1812-1818`): raw regex `/console\.(log|debug|info)\(/g` (>3 hits), never exempts `cli/`, `bin/`, shebangs, `scripts/`, or tests.
  - `Parser.collectRemoveDebugStatementSuggestions` (`:5173-5334`, invoked unconditionally at `:8337`): flags even a single `console.log` in any JS/TS file as an `'appliable'` unified diff patch (no CLI/shebang/test filter). Directly conflicts with v1 no-auto-patching scope.
- **`0 test files` (4 inconsistent matchers):**
  - `Parser.isTestFile` (`:1242-1252`) misses `test-*.mjs`, `*-test.js`, `*_test.js/.ts/.mjs/.sh`, `*.smoke.js`, `verify-*.mjs`, `evals/`.
  - `card/lib/state.js:110-115` checks `\/(tests?|specs?|__tests__)\/` on repo-relative paths with no leading slash, missing root-level `tests/` directories.
  - `findTestImpact` (`:12224`) checks filename only; `Parser.detectLayer` (`:1353`) uses greedy `l.includes('/test')`.
- **React `Context Provider` on non-React repos (`:1391-1392`):**
  - `f.content.includes('Provider')` runs across *all* files with no React import or `f.isCode` gate (hits `ModelProvider`, `AuthProvider`, Markdown docs).
  - *Bonus bug (`:1421-1422`):* `vbaGodFiles` omits `Parser.isVBA(f.name)`, flagging any code file with `>20` functions as `'VBA God Module'`.
- **False-positive `TODO` findings (`:1838-1841`):**
  - Raw `/TODO|FIXME|HACK|XXX/` with no word boundaries, no comment scoping, and no `f.isCode` or non-production exemption (matches regex literals, strings, Markdown, identifiers like `HACKATHON`).
- **Built-in `Parser.detectSecurity` (`:1743-1890`) & `detectLayerViolations` (`:1637-1669`) flaws:**
  - `Hardcoded Secret` (`:1768-1772`) **persists raw matched line (`code: line.trim().substring(0,80)`)** — violates secret-safe evidence-only reporting.
  - `eval(` (`:1801-1804`) has no word boundary (matches `retrieval(`) and scans comments/docs; VBA rules (`:1819-1837`, e.g. `/Shell\s*\(/i`) never check `Parser.isVBA` (matches `runShell(` in JS/TS/Py/Go/Rust); `child_process` (`:1808-1811`) flags CLI tools unconditionally.
  - `detectLayer` (`:1348-1378`) defaults unrecognized directories (`cli/`, `bin/`, root `src/`) to `'utils'` (level 4), causing false `"utils should not import from services/ui"` layer violations.

### 2. Core Reusable Engine (`calcBlast`, `calcHealth`, Dependency Graph)
- **Line ranges in `index.html`:** `CODEFLOW_ANALYZER_START..END` is `:993-8479` (7,487 L); `CODEFLOW_METRICS_START..END` is `:8485-8590` (106 L).
- **`calcBlast` (`:8486-8570`) and `calcHealth` (`:8572-8589`):** Pure JS with **zero browser globals**.
  - `calcBlast` computes depth-1 `directDeps` + BFS `transitive` dependents (capped at depth 3), `impactScore = directDeps + sum(1/depth)`, `centrality`, and `level` (`critical`/`high`/`medium`/`low`).
  - *Known upstream bugs to fix in Kaira Audit:* `calcHealth` (`:8577-8580`) counts aggregate issue groups (`0` or `1`) instead of `items.length`; circular dependency detection (`:8298-8312`) only detects 2-node direct cycles (misses 3+ node cycles); `resolveCallDefinitions` (`:8149`) links globally unique function names even without an import; Markdown links invert `source`/`target` direction compared to code call edges.
- **Browser coupling inside `CODEFLOW_ANALYZER_START..END`:** Core `Parser`/`buildAnalysisData` have zero DOM dependencies; only `GitHub` client (`:3538-3754`) and `createAnalysisWorkerSource`/`runAnalysisData` (`:8393-8478`) touch `window`/`document`/`Worker`/`fetch` and can be stripped cleanly when extracting the Node engine.

### 3. Vendored Parsers in Node `>=18` (Empirically Verified)
- **`vendor/acorn/acorn.min.js` (`acorn@8.11.3`, 111 KB):** UMD — loads and parses cleanly via Node CJS `require()` / `createRequire()`.
- **`vendor/babel/babel.min.js` (`@babel/standalone@7.23.5`, 2.84 MB):** UMD — runs cleanly in Node for JSX/TSX/TS (lazy-load only when needed).
- **`vendor/tree-sitter/tree-sitter.js` (`web-tree-sitter@0.20.8`) + 18× `vendor/tree-sitter-wasms/tree-sitter-*.wasm`:** CJS + Emscripten Node WASM loader — empirically verified loading and parsing Python & TypeScript natively in Node `>=18` from disk!
  - *Huge opportunity:* Upstream `Parser.treeSitterGrammars` (`:1005-1024`) only enables `python`; the other 17 vendored `.wasm` grammars sit unused (`coverage: 'available'`).
- **Why `card/lib/analyzer.js` passed `undefined`:** Used restricted `vm.createContext(..., { wasm: false })`, omitted `setTimeout` (breaking `Parser._withTimeout`), and omitted `CODEFLOW_VENDOR_BASE` so WASM paths resolved against the wrong `cwd`. Passing host-loaded parsers into Node ESM avoids `vm.Script` entirely.

### 4. Deletion & Retention Surface (`card/` and `tests/`)
- **`card/` (GitHub Action + SVG card + PR receipt bot):** Zero runtime dependents outside `card/`. Safe to delete entirely after extracting/porting the clean ReDoS-safe globber (`card/lib/exclude.js`) and file walker pattern (`card/lib/collect.js`).
- **`tests/` (27 files total):**
  - **Retain & port to extracted Node engine (13 files):** `cli-codeflow.test.mjs`, `security-precision.test.mjs`, `layer-violation-direction.test.mjs`, `duplicate-function-resolution.test.mjs`, `codeflow-golden.test.mjs`, `large-repo-performance.test.mjs`, `numeric-fn-name.test.mjs`, `advertised-extensions.test.mjs`, `pascal-support.test.mjs` (if keeping Pascal), `exclude-patterns.test.mjs`, `md-extractors.test.mjs` + `md-extractors.mjs` (if keeping Markdown graph), `offline-assets.test.mjs`.
  - **Monolith/`card`/viewer-coupling tests — replace/retire during decoupling (9 files):** `code-canvas.test.mjs` (3,038 L), `graph3d-config.test.mjs`, `inline-babel-parse.smoke.js`, `html-inline-script-analysis.smoke.js`, `security-selfscan.test.mjs`, `sync-with-html.test.mjs`, `architecture-diagram.test.mjs`, `headless-analyze.test.mjs`, `snapshot-from-analysis.test.mjs` (keep `fixtures/three-cycles` for new cycle/health tests).
  - **Safe immediate deletion candidates (5 files):** `card-analyzer-security.test.mjs`, `remove-debug-statement.test.mjs` (1,431 L — upstream auto-patch feature), `parse-url.test.mjs`, `codeflow-repo-smoke.mjs`, `verify-brain-vault.mjs`.

## Key Takeaway for Frontier Decisions
The clean fork can extract a pure Node `>=18` graph/AST engine backed by the already-vendored `web-tree-sitter` WASMs + `acorn` (no `vm.Script` hack), delete `card/` and ~2,900 lines of debug auto-patching, and replace upstream's noisy regex security checks with the Scanner Adapter Seam + secret-safe SARIF pipeline.
