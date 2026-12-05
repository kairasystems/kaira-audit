# Survey Upstream UI & Localhost Server Seam

- **Type:** `research` (AFK)
- **Status:** Completed (2026-12-05)
- **Unblocks:** [Decide Producer-Viewer Architecture & Bundle Contract](decide-producer-viewer-architecture.md)

## Sharp Question
What is the exact runtime data contract between `cli/codeflow.mjs` and `index.html`, and what is the smallest clean seam for `index.html` (or an extracted viewer) to ingest and render pre-built SARIF + graph bundles instead of fetching raw source files and running analysis in-browser?

## Findings

### 1. CLI ↔ Browser Runtime Contract (`cli/codeflow.mjs`)
- **Boot & Loopback Binding:** `main()` (`cli/codeflow.mjs:483-511`) binds strictly to `127.0.0.1:<port>` (default `4173`) and opens `http://127.0.0.1:<port>/?cli=1`.
- **Security Guards (`createCodeflowServer`, `:405-417`):**
  - `isAllowedCliRequest(req)` (`:82-92`): returns `403` unless `Host` and optional `Origin` are loopback (`localhost`, `127.0.0.1`, `::1`, `::ffff:127.0.0.1`).
  - `safeRequestPath()` (`:266-280`) + `resolveSafeExistingPath()` (`:50-61`): prevents `..`, absolute paths, and symlink escapes via `fs.realpath()`.
- **HTTP Routes (`:419-465`):**
  - `GET /__codeflow/status`: `{ ok: true, root, name, watch }` (`Cache-Control: no-store`).
  - `GET /__codeflow/files`: `{ files: [{ path, name, folder, size }] }` skipping `IGNORE` and non-`TEXT_EXT`.
  - `GET /__codeflow/file?path=<rel>`: raw `text/plain` (2 MB cap, `X-Codeflow-Rev` header).
  - `GET /__codeflow/events`: SSE stream emitting `{"type":"change","path":"<rel>","rev":<n>}`.
  - `GET /*`: serves `/` → `index.html` and `./vendor/**` static assets from `uiRoot`.

### 2. UI Boot & Ingestion Pipeline (`index.html`)
- **Mode detection (`:12907-12919`, `:13163-13180`):** `?cli=1` is never actually read. On mount, `App` unconditionally probes `/__codeflow/status`; if `ok` (and no `?repo=` query), it runs `analyzeFromCli()` (`:13191-13291`) and opens `EventSource('/__codeflow/events')`.
- **Pipeline:** Fetches raw files → runs `Parser.detectLayer` + `Parser.extract` → runs `buildAnalysisData()` (`:8071-8387`) in an inline Web Worker (`createAnalysisWorkerSource`, `:8395-8437`) → calls `setData(dataObj)` (`:13274-13281`).
- **Derived metrics:** `calcHealth(data)` (`:8572-8589`, memoized at `:17325`) and `calcBlast(path, data.connections, data.files)` (`:8486-8570`, invoked in `selectFile` at `:14070-14096`).
  - *Subtle bug noted:* `calcHealth` at `:8577-8580` counts `data.issues.filter(i => i.title.includes('Circular')).length` (group count) instead of `items.length`, diverging from `card/lib/state.js:52-57`.

### 3. Core `data` Object Contract & Raw-File Independence
- **Major win:** `index.html` **already decouples UI state from raw source files**.
  - `buildAnalysisData()` explicitly sets `f.content = null` (`:8338`).
  - `compactAnalysisForCache()` (`:12040-12091`) strips `file.content`, all `code` snippets, and `refactorSuggestions` before saving to IndexedDB.
  - `applyCachedAnalysis(record)` (`:13010-13048`) already hydrates the full React + D3/3D visualization directly from pure JSON with zero `Parser` execution and zero raw file reads.
- **Required fields for all graph & triage views:**
  - `files[]`: `{ path, name, folder, layer, lines, churn?, isCode, content: null, complexity?, dependencies?, functions: [] }`
  - `connections[]`: `{ source, target, fn, count, functionKey? }`
  - `folders[]`, `tree` (built via `buildTree(files)` at `:3755`), `functions[]`, `fnStats{}`
  - `issues[]`, `securityIssues[]` (`{ severity: high|medium|low|info, title, file, path, line?, desc, code? }`), `patterns[]`, `suggestions[]`, `duplicates[]`, `layerViolations[]`, `deadFunctions[]`, `stats{ files, functions, connections, dead, patterns, security, duplicates, violations, skipped, loc, languages, parserModes }`.
- **Graceful degradation without raw source:**
  - File Preview Modal (`openFilePreview`, `:14268-14291`) and `Code` canvas cards (`renderCodeFileCard`, `:17080-17203`) degrade gracefully (`"Reopen this project to preview source"`).
  - All inline `issue.code` / `fn.code` snippet displays are guarded with `&&`, so secret-safe evidence-only findings work cleanly with `code: null` or redacted metadata.
  - Setting a non-null `localSourceKind` (e.g. `'bundle'`) automatically disables GitHub blame/PR/share links AND keeps `liveSourceKindForRead()` (`:14203-14210`) returning `null` so the UI never fetches `/__codeflow/file`.

### 4. Existing Serialization Formats & Smallest Bundle-Injection Seam
- **Existing formats:** IndexedDB cache record (`:11948-11960`), `card/analyze.js` `{ schemaVersion: 1, data, snapshot }` envelope, and export-only JSON reports (`exportJSON` `:16483`, `generateReport('json')` `:16489-16580`). Zero SARIF support exists today.
- **Smallest clean bundle seam (3 surgical touchpoints in `index.html`):**
  1. Add `analysisDataFromBundle(graphBundle, sarifLog)` + `applyPrebuiltBundle(bundle, meta)` beside `applyCachedAnalysis()` (`:13010-13048`), mapping SARIF v2.1.0 `runs[].results[]` into `securityIssues[]` / `issues[]` while preserving graph nodes/edges and setting `localSourceKind = 'bundle'`.
  2. Probe for a pre-built bundle at boot (`:12907-12919` / `:13163-13180`) via `GET /__kaira/bundle` (or `window.__KAIRA_BUNDLE__` / file picker), bypassing `analyzeFromCli()` and `/__codeflow/file`.
  3. Guard `liveSourceKindForRead()` (`:14203-14210`) for `'bundle'` mode so raw repo reads are blocked by construction; optionally drop browser parser scripts (`babel.min.js`, `acorn.min.js`, `tree-sitter.js`, `jsrsasign`, `jszip`) from the viewer HTML once analysis lives solely in Node.

## Key Takeaway for Frontier Decisions
Because `index.html` already hydrates cleanly from pure JSON via `applyCachedAnalysis()` and gracefully handles `content: null`, we can decouple the Node CLI audit engine from the browser UI with minimal UI surgery and zero need to serve raw source files over HTTP in bundle mode.
