# ADR-0008: Packaging, CLI Surface, Dual MIT Attribution & Constraints Bootstrap

- **Status:** Accepted
- **Date:** 2026-12-07
- **Related:** [Decide Packaging, Dual MIT Attribution & Constraints Bootstrap](../../docs/maps/kaira-audit/decide-packaging-and-bootstrap.md), [ADR 0001: Producer–Viewer Architecture & Immutable Audit Bundle Contract](0001-producer-viewer-architecture.md), [ADR 0002: Scanner Adapter Seam & Execution Profiles](0002-scanner-adapter-seam.md), [ADR 0003: Secret-Safe Redaction, Evidence-Only Schema & Baseline Ratcheting](0003-secret-safe-ratcheting.md), [GLOSSARY.md](../../GLOSSARY.md)

## Context
Forking `braedonsaunders/codeflow` (MIT) into a private Kaira Systems zero-dependency Node `>=18` CLI requires clean packaging metadata, an explicit CI-safe CLI command surface, legally compliant dual MIT copyright attribution without leaking private remote host IPs, and non-circular repository guardrails (`CONSTRAINTS.md`) before implementation begins.

## Decision
1. **Scoped Private Package + Curated Engine Export Seam (Shape 1):**
   - `package.json`: `"name": "@kairasystems/kaira-audit"`, `"version": "0.1.0"`, `"private": true`, `"type": "module"`, `"license": "MIT"`, `"engines": { "node": ">=18" }`, and zero runtime `dependencies`.
   - `"bin": { "kaira-audit": "./cli/kaira-audit.mjs" }` (removes legacy `codeflow` bin alias and retires `cli/codeflow.mjs`).
   - `"exports": { ".": "./src/engine/index.mjs" }` — one curated programmatic seam for tests and future v1.1 Archify export without leaking internal module paths.
   - `"files": ["cli/", "src/", "index.html", "vendor/", "LICENSE", "THIRD_PARTY_NOTICES.md", "README.md"]`.
   - Omit `repository` URL (never embed private Tailscale IP addresses in `package.json`, docs, or source).
2. **Explicit 4-Command CLI Surface (`cli/kaira-audit.mjs`):**
   - `kaira-audit scan [dir]` — runs deterministic audit under `--profile fast|deep|forensics|llm` (default `fast`), emits `.kaira-audit/` 3-file bundle, applies baseline/waivers and `--fail-on` (`exit 0|1|2`), and supports `--update-baseline`, `--out`, `--baseline`, `--no-baseline`, `--with`, `--skip`, `--require`, `--archetype`, `--base`, `--max-commits`, `--all-refs`, `--llm-bin`, `--cache-dir`, `--no-cache`, `--llm-dry-run`, `--json`.
   - `kaira-audit view [bundle-dir]` — starts strictly loopback (`127.0.0.1`) read-only Viewer Session serving static assets + `GET /__kaira/bundle` (`--port`, `--no-open`; zero raw repository reads).
   - `kaira-audit baseline <status|update|prune> [dir]` — inspects `.kaira-audit.baseline.json` and `.kaira-audit.waivers.json` (expiry checks, pruning stale entries, ratchet status).
   - `kaira-audit doctor [dir]` — verifies Node `>=18`, `vendor/manifest.json` + vendored WASM/parser readability, `git`, optional external adapters on `PATH`, and `second-opinion.mjs` discovery (`exit 0` if core engine is healthy, `2` if core runtime/vendored assets are broken).
   - Bare `kaira-audit` (no subcommand) or `--help` prints usage and exits `0` (never launches a browser or scans implicitly in CI); unknown subcommands/flags exit `2`.
3. **Dual MIT Attribution & Private Remote Convention:**
   - Root `LICENSE` retains the full MIT license text with dual copyright lines:
     - `Copyright (c) 2026 Kaira Systems`
     - `Copyright (c) 2026 Braedon Saunders`
   - Root `THIRD_PARTY_NOTICES.md` attributes upstream `braedonsaunders/codeflow` (MIT, `Copyright (c) 2026 Braedon Saunders`) and links to `vendor/THIRD_PARTY_NOTICES.md` + `vendor/licenses/` for the 14 pinned browser/WASM assets (no duplicated vendor tables).
   - Private Git remote bootstrap is already live: `origin` tracks private `kairasystems/kaira-audit` (`main...origin/main`); `upstream` points to `https://github.com/braedonsaunders/codeflow.git` with push `DISABLED`.
4. **`CONSTRAINTS.md` Quality Bar, Non-Circular External Check & Static `AGENTS.md` (Materialized in Slice 1):**
   - Materialize `CONSTRAINTS.md`, `.constraintsignore` (ignoring `vendor/**` and `tests/fixtures/**`), `scripts/ast-grep/` rules, and a lean static `AGENTS.md` pointer file (`GLOSSARY.md`, `CONSTRAINTS.md`, `docs/adr/`) in Slice 1, verifying each enforced check against a deliberate violation and a clean control before calling it active.
   - **Floor (always enforced):** no suppression comments (`@ts-ignore`, `@ts-nocheck`, `@ts-expect-error`, `eslint-disable`, `biome-ignore`, `# noqa`, `# type: ignore`), no unimplemented stubs or empty `catch {}`, no skipped/deleted tests without approved exception, no secrets in source, never weaken `CONSTRAINTS.md`.
   - **Enforced checks (block at task end / CI; `<5s` fast loop, `<=90s` task end):**
     - Test suite: `node --test tests/*.test.mjs`
     - Floor guard: `node "<PLUGIN_ROOT>/scripts/floor-guard.mjs"`
     - External non-circular security check (`ast-grep` / `sg` via `scripts/ast-grep/sgconfig.yml`): bans `child_process.exec`, `execSync`, `shell: true`, `vm.Script`, `eval(`, `new Function`, and `/__codeflow/file` across `src/` and `cli/`.
     - Zero runtime dependencies check: `package.json` contains zero `dependencies`.
   - **Measured, not yet enforced (Ratchets):** test count (must not fall after Slice 1 pruning settles) and `src/` line coverage via `node --test --experimental-test-coverage` (must not fall), plus self-dogfooding `kaira-audit scan .` once Slice 3 lands.
   - **Exceptions:** require `ID | Rule | Path | Reason | Owner | Expires` in `CONSTRAINTS.md`.

## Considered Options
- **Unscoped CLI-Only Package Without `exports` (Shape 2):** Rejected because tests and future v1.1 Archify export benefit from one curated programmatic engine seam without leaking internal paths.
- **Publish-Ready Package Without `"private": true`:** Rejected to prevent accidental public npm publishing of an internal Kaira Systems repository.
- **2-Command Surface (`scan`, `view`) or Bare-Command Browser Auto-Launch:** Rejected because CI needs safe `--help` on bare invocation while local developers benefit from `doctor` and `baseline` helpers.
- **Consolidating All 14 Vendor Notices Into Root `THIRD_PARTY_NOTICES.md` or Splitting `LICENSE-UPSTREAM-CODEFLOW`:** Rejected to avoid duplicating `vendor/THIRD_PARTY_NOTICES.md` maintenance or deviating from standard dual-MIT layout.
- **Immediate Hard `>=80%` Changed-Line Coverage Gate vs Minimal Gate Without Coverage Ratchet:** Rejected in favor of measure-and-ratchet coverage paired with mandatory non-circular `ast-grep` security checks.

## Consequences
- **Safe private packaging with one clean seam:** `"private": true` blocks accidental npm publish while `"exports": { ".": "./src/engine/index.mjs" }` exposes one stable programmatic entry point.
- **CI-safe explicit CLI:** Bare invocation prints help without spawning servers; `doctor` and `baseline` cover day-to-day operational checks.
- **Clean legal & security hygiene:** Dual MIT attribution preserves upstream notices with zero duplicated vendor tables, private remote IPs stay out of tracked files, and `CONSTRAINTS.md` + `ast-grep` enforce non-circular guardrails from Slice 1.
