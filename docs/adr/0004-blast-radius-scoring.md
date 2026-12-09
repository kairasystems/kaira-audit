# ADR-0004: Blast-Radius Priority Scoring & Noise Suppression Rules

- **Status:** Accepted
- **Date:** 2026-12-07
- **Related:** [Decide Blast-Radius Severity Formula & Noise Suppression Rules](../../docs/maps/kaira-audit/decide-blast-radius-scoring.md), [ADR 0001: Producer–Viewer Architecture & Immutable Audit Bundle Contract](0001-producer-viewer-architecture.md), [ADR 0002: Scanner Adapter Seam & Execution Profiles](0002-scanner-adapter-seam.md), [ADR 0003: Secret-Safe Redaction, Evidence-Only Schema & Baseline Ratcheting](0003-secret-safe-ratcheting.md), [GLOSSARY.md](../../GLOSSARY.md)

## Context
Upstream CodeFlow's `calcBlast` measures inbound graph importers only — systematically under-ranking externally exposed zero-fan-in entrypoints (HTTP routes, CLI bins) while inflating files imported by many unit tests. Simultaneously, upstream `Parser.detectSecurity`, `detectPatterns`, and `detectLayer` emit high-volume false positives (`console.log` in CLI tools, `Provider` substring hits on non-React repos, VBA rules firing on non-VBA code, raw `TODO` regexes, `0 test files` from inconsistent matchers, and `detectLayer` defaulting unrecognized paths to `utils`).

## Decision
1. **Continuous `0–100` Structural Blast-Radius Priority Formula (Shape 1, `structural-blast-v1`):**
   - Upstream SARIF `result.level` (`error` / `warning` / `note`) is **never mutated**, and `--fail-on` CI gating (ADR 0003) always keys strictly off raw `result.level`.
   - Populate SARIF v2.1.0 native `result.rank` (`0.0..100.0`, equal to integer `priorityScore`) alongside explainable `result.properties.kaira`:
     - `priorityModel`: `"structural-blast-v1"`
     - `priorityScore`: integer `0..100`
     - `priorityTier`: `"critical"` (`>= 80`) | `"high"` (`>= 60`) | `"medium"` (`>= 35`) | `"low"` (`< 35`)
     - `blastRadius`: `{ score: 0..100, tier: "critical"|"high"|"medium"|"low", directDependents, transitiveDependents, testDependents, relativeFanInPct, fnsUsed, graphMapped }`
     - `exposureCues`: string array of matched structural cues (`in_head_secret`, `entrypoint_surface`, `sensitive_domain`, `test_or_fixture_dampened`)
   - **Production-only `calcBlast` normalization:** exclude test files (via unified `isTestFile`) from `directDependents` and depth-3 BFS `transitiveDependents`; track inbound test edges separately as `testDependents`:
     - `impactScore = directDependents + sum_{depth=2..3}(1 / depth)`
     - `absNorm = min(1, log2(1 + impactScore) / log2(1 + 25))`
     - `relNorm = connectedProdFiles > 0 ? min(1, directDependents / connectedProdFiles) : 0`
     - `fnNorm = min(1, log2(1 + fnsUsed) / log2(1 + 8))`
     - `blastScore = round(100 * (0.55 * absNorm + 0.30 * relNorm + 0.15 * fnNorm))`
     - `blastTier`: `critical` (`blastScore >= 75 || directDependents >= 8`), `high` (`>= 50 || >= 4`), `medium` (`>= 20 || >= 2`), `low` (`< 20`).
     - Findings not mapped to a code graph node (manifests, lockfiles, historical `in_head: false` Git blobs) set `graphMapped: false` and `blastScore: 0` (never `NaN`).
   - **Additive band formula & monotonicity invariants:**
     - Base band: `error = 60`, `warning = 35`, `note`/`none = 15`.
     - `blastLift = round(25 * (blastScore / 100))` (`0..25`), forced to `0` for non-secret findings in test/fixture/doc files.
     - `exposureBoost` (capped at `+15`): `in_head_secret` (`+15`, floors `priorityScore >= 85`, exempt from test-file dampening), `entrypoint_surface` (`+8`: HTTP route/controller/API handler, CLI bin/shebang, package `exports`/`main`, Python route decorators), `sensitive_domain` (`+7`: path or enclosing symbol matching `auth|crypto|session|token|secret|password|permission|rbac|sql|query|db`).
     - Non-secret test/fixture/doc dampener: `-10` (clamped to `[5, 100]`).
     - `priorityScore = clamp(0, 100, base + blastLift + exposureBoost - dampener)`, floored to `85` for live `in_head` secrets.
     - Invariants: max `note` (`55`) never outranks any production `error` (`>= 60`); high-blast exposed `warning` (`<= 75`) may outrank an isolated internal leaf `error` (`60`) but never an exposed `error` (`75–100`); `llm` profile findings remain tagged `kaira.advisory = true` and non-blocking.
2. **Mandatory Non-Taint Transparency Rule:**
   - CLI summaries, SARIF run/tool metadata, and localhost UI tooltips/headers must explicitly label priority as **"Structural Blast-Radius Priority (graph fan-in & surface cues — not runtime taint/exploitability)"**.
3. **Multi-Label Repo-Archetype Detection & Overrides:**
   - Auto-detect multi-label archetypes (`cli`, `web-frontend`, `backend-service`, `library`) from repository manifests and markers (`package.json` `bin`/`exports`/deps, shebangs, `cli/`/`bin/`, `Cargo.toml`, `pyproject.toml`, route/UI markers).
   - In monorepos (`pnpm-workspace.yaml`, `package.json` `workspaces`, Cargo `[workspace]`), evaluate archetypes per workspace package root with repo-root fallback.
   - Declaratively overridable via `.kaira-audit.json` (`"archetypes": [...]`) or CLI `--archetype <list>`.
4. **Built-In `graph-ast` Rule Pruning, Noise Suppression & Graph Fixes:**
   - **Delete outright:** upstream `collectRemoveDebugStatementSuggestions` auto-patcher, upstream raw `Hardcoded Secret` regex (superseded by ADR 0003), and upstream `TODO|FIXME|HACK|XXX` security rule.
   - **Strict language, AST & comment gating:** retained built-in sinks (`eval(`, `Function(`, SQL concat/interpolation, `innerHTML`/`dangerouslySetInnerHTML`, Python `eval`/`exec`/`pickle`/`os.system`/`subprocess shell=True`) require code files, word boundaries, and comment/string exclusion; VBA rules (`Shell(`, `SendKeys`, `WScript.Shell`, `Application.Run`, `On Error Resume Next`, `vbaGodFiles`) strictly require `Parser.isVBA(path)`; React patterns (`Context Provider`, `Custom Hooks`, `HOC`) strictly require `web-frontend` archetype and an actual React/Preact import.
   - **Archetype noise suppression:** suppress `console.log`/`debug`/`info` in `cli` archetypes, `scripts/`, `bin/`, shebang files, and test files; suppress generic `child_process` import warnings in `cli` archetypes (flag only shell-invoking calls like `exec`/`execSync` or `shell: true`, never safe `execFile`/`execFileSync`).
   - **Unified `isTestFile`, `detectLayer`, `calcHealth`, and Tarjan SCC fixes:** unify all 4 upstream test matchers into one canonical `isTestFile(path)` covering root `tests/`, `test/`, `spec/`, `specs/`, `__tests__/`, `evals/`, `*.test.*`, `*.spec.*`, `*.smoke.*`, `test-*.*`, `*-test.*`, `*_test.*`, `*_spec.*`, `test_*.py`, `conftest.py`, `verify-*.mjs`, and `*Test`/`*Tests`/`*Spec` for JVM/C#/Swift; default unrecognized `detectLayer` paths (`cli/`, `bin/`, root `src/`) to `'unclassified'` (exempt from layer-violation checks) instead of `'utils'`; fix `calcHealth` to count `items.length` instead of aggregate group count (`0|1`); replace 2-node-only cycle detection with Tarjan's SCC (`>= 2` nodes, verified against `tests/fixtures/three-cycles`).

## Considered Options
- **Discrete `P0–P3` Matrix Only (Shape 2):** Rejected because coarse buckets still require tie-breaking across dozens of findings while losing native SARIF `result.rank` granularity.
- **Pure Graph Fan-In Without Exposure Cues:** Rejected because externally exposed leaf entrypoints (HTTP route handlers, CLI bins) have `0` internal importers and would be systematically under-ranked.
- **Dropping All Built-In Security Heuristics from `graph-ast`:** Rejected because zero-install `kaira-audit scan` (`fast` profile) would lose out-of-the-box detection for high-signal JS/Python injection sinks.
- **Keeping All Upstream Rules Demoted to `note`:** Rejected because `TODO` and CLI `console.log` noise would still clutter SARIF outputs and baseline diffs.

## Consequences
- **Explainable, monotonic triage:** Every `priorityScore` is decomposed into `blastRadius` and `exposureCues` without altering upstream SARIF `level` or CI `--fail-on` semantics.
- **Eliminated upstream false positives:** CLI `console.log`, non-React `Provider`, non-VBA `Shell(`, raw `TODO`, and bogus `utils` layer violations no longer pollute audit runs.
- **Accurate production blast radius:** Unit-test imports no longer inflate production blast-radius scores while remaining visible as `testDependents`.
