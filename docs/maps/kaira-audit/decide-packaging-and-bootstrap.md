# Decide Packaging, Dual MIT Attribution & Constraints Bootstrap

- **Type:** `grill` + Stage 3 Dual-Shape Check (HITL)
- **Status:** Decided (2026-12-07)
- **Recorded In:** [ADR 0008: Packaging, CLI Surface, Dual MIT Attribution & Constraints Bootstrap](../../adr/0008-packaging-attribution-and-constraints.md)

## Sharp Question
How should `kaira-audit` be packaged as a zero-dependency Node `>=18` CLI binary with dual MIT copyright attribution, `CONSTRAINTS.md` guardrails, and the private `kairasystems/kaira-audit` remote bootstrap?

## Locked Decisions
1. **Scoped Private Package + Curated Engine Export Seam (Stage 3 Dual-Shape — Shape 1):**
   - `package.json` uses `"name": "@kairasystems/kaira-audit"`, `"version": "0.1.0"`, `"private": true`, `"type": "module"`, `"license": "MIT"`, `"engines": { "node": ">=18" }`, zero runtime `dependencies`, `"bin": { "kaira-audit": "./cli/kaira-audit.mjs" }` (retiring legacy `codeflow` bin), `"exports": { ".": "./src/engine/index.mjs" }`, and `"files": ["cli/", "src/", "index.html", "vendor/", "LICENSE", "THIRD_PARTY_NOTICES.md", "README.md"]`.
   - Omit `repository` URL from `package.json` (never embed private Tailscale host IPs in tracked files).
2. **Explicit 4-Command CLI Surface:**
   - `kaira-audit scan [dir]`, `kaira-audit view [bundle-dir]`, `kaira-audit baseline <status|update|prune> [dir]`, and `kaira-audit doctor [dir]`.
   - Bare `kaira-audit` / `--help` prints usage and exits `0` (never launches a browser or scans implicitly in CI); unknown subcommands/flags exit `2`.
3. **Dual MIT Attribution & Verified Live Remotes:**
   - Root `LICENSE` retains MIT with dual copyright lines (`Copyright (c) 2026 Kaira Systems` + `Copyright (c) 2026 Braedon Saunders`).
   - Root `THIRD_PARTY_NOTICES.md` credits `braedonsaunders/codeflow` (MIT) and links to `vendor/THIRD_PARTY_NOTICES.md` + `vendor/licenses/` (no duplicated vendor tables).
   - Verified live Git remotes: `origin` is already configured and tracking private `kairasystems/kaira-audit` (`main...origin/main`); `upstream` (`braedonsaunders/codeflow`) push is `DISABLED`.
4. **`CONSTRAINTS.md` Quality Bar, External `ast-grep` Gate & Static `AGENTS.md` (Materialized in Slice 1):**
   - Enforce Floor + `node --test` + `floor-guard.mjs` + non-circular `ast-grep` security rules (`scripts/ast-grep/sgconfig.yml` banning `exec`/`execSync`/`shell:true`/`vm.Script`/`eval`/`new Function`/`/__codeflow/file` in `src/` & `cli/`) + zero-runtime-deps check (`<5s` fast loop, `<=90s` task end).
   - Track test count and `src/` line coverage (`node --test --experimental-test-coverage`) as measure-and-ratchet metrics, plus self-dogfooding `kaira-audit scan .` once Slice 3 lands.
   - Materialize and violation-test `CONSTRAINTS.md`, `.constraintsignore`, `scripts/ast-grep/`, and lean static `AGENTS.md` in Slice 1.
