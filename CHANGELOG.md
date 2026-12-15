# Changelog

All notable changes to `kaira-audit` (`@kairasystems/kaira-audit`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-15

### Added
- **Unified Kaira Engineering Kit interoperability:** Added `--capabilities` (`kaira-spoke/v1`), `--exclude-rules <csv>`, `.kaira.json#audit` config fallback + `.kaira/ignore`, and automatic `.kaira/reports/*.sarif` ingestion in `kaira-audit view` and `kaira-audit baseline` (`--reports <dir>`).
- **External `floor-guard` CLI spoke delegation:** `src/engine/adapters/floor-guard.mjs` now delegates to `kaira-kit`'s `floor-guard` (`--format sarif`) when installed, preserving `kaira/v1` fingerprints and explicitly noting minimal built-in fallback when unavailable.
- **Provenance-stamped SPDX 3.29 snapshot:** Replaced the 22-token hardcoded list in `hygiene-compliance.mjs` with `src/engine/data/spdx-3.29-snapshot.json` (102 licenses + SHA-256 provenance from `kaira-doc`).
- **Antigravity plugin & `ADR-0001` brand:** Added `plugin.json`, thin `agentskills.io` wrappers (`skills/kaira-audit-scan`, `skills/kaira-audit-triage`), Dual-Polarity `K // 02 AUDIT` (`0px`) SVG assets, and `ADR-0001` theme tokens in `index.html`.

### Changed
- `src/engine/ci-init.mjs`: Pinned generated GitHub/Forgejo Actions (`actions/checkout`, `actions/setup-node`, `actions/upload-artifact`) to full 40-character commit SHAs.
- `package.json`: Bumped `@kairasystems/kaira-audit` to `v1.1.0` and added `assets/`/`skills/`/`plugin.json` to `"files"` (keeping `"private": true` per `ADR-0008`).

## [1.0.4] - 2026-12-11

### Fixed
- **Node 18 + WSL2 9P/`bwrap` file-read compatibility:** Passed explicit byte offset `total` in `readJsonFileSafe` and `readJsonFileSafeSync` (`src/engine/json-safety.mjs`), and switched large-file reads (`index.html`, `/vendor/*`, `doctor`, `coverage-ledger`, and test fixtures) to `readFileSync` to prevent Node `v18.19.1` `fs/promises` read loops and silent buffer corruption on 9P mounts.
- **NDJSON adapter normalization:** Distinguished `JsonSafetyError` `code` (`'SYNTAX'` vs `'LIMIT'`) so `clippy` and `mypy` skip non-JSON compiler status lines while still failing closed on safety-limit violations.
- **Code simplification & cleanup:** Deduplicated `resolveDefaultLlmCacheDir` (`src/engine/llm-cache.mjs`) and `isSafeGitRef` (`src/engine/process-utils.mjs`), and removed dead `assertNoSymlinkEscapeSync` and unused imports.

## [1.0.3] - 2026-12-11

### Security
- **Adapter & process execution hardening:** Blocked untrusted `clippy` build scripts (`build.rs`, `build =`, `proc-macro = true`, `[workspace]`, `.cargo/config*`) + added `--offline`, isolated `mypy` with `--config-file <devNull> --no-site-packages`, hardened `gitleaks` forensics with fail-closed `.git/config`/`[include]`/worktree checks and `GIT_CONFIG_PARAMETERS`, and prevented Windows CWD/relative-`PATH` hijacking in `process-utils.mjs`.
- **Symlink & cache isolation:** Added `assertNoSymlinkEscape`, unified `pathIsInsideRoot`, and atomic `O_EXCL` (`wx`) writes across bundles, `ci init`, viewer bundle loading, and LLM cache (`hasSymlinkInChain` + host-local default cache outside `repoRoot`).
- **Viewer & reporter hardening:** Escaped 3D Force Graph tooltip fields and Mermaid HTML labels in `index.html`; added `Content-Security-Policy`, `X-Frame-Options: DENY`, `Cross-Origin-Resource-Policy: same-origin`, `Referrer-Policy: no-referrer`, and `Sec-Fetch-Site: cross-site` rejection in `src/viewer/server.mjs`; hardened Markdown code-span fencing and header/link escaping.
- **Redaction, prototype isolation & DoS bounds:** Redacted full/truncated PEM private keys, `ENCRYPTED PRIVATE KEY`, Bearer tokens, and URL credentials; checked object keys in `assertSecretSafePayload` and stripped/gated `rationale`/`suggestedFix` on `evidenceOnly` findings; stripped `__proto__`/`constructor`/`prototype` in `parseJsonSafe`; used null-prototype lookup tables in policy/scoring; and replaced recursive `globMatches`/Tarjan SCC and backtracking regexes with bounded linear/iterative implementations.
- **CI scaffolding:** Added `permissions: { contents: read }` and `--fail-on error` to `ci init` workflows.
- **Tests:** Added regression suite `tests/security-audit-hardening.test.mjs` (321/321 tests passing).

## [1.0.2] - 2026-12-11

### Added
- Deterministic Node ESM boundary rules in `detectSecurity` (`graph-ast/node-option-injection`, `graph-ast/node-redos-nested-quantifier`, `graph-ast/node-symlink-traversal`).
- Deterministic Python boundary and Windows MCP durability rules in `detectSecurity` (`graph-ast/python-archive-extract`, `graph-ast/python-ssrf-url-open`, `graph-ast/python-windows-mcp-stdio`, `graph-ast/python-control-plane-boundary`).
- Regression tests in `tests/security-rules-hardening.test.mjs` covering positive triggers and safe controls.

## [1.0.1] - 2026-12-10

### Added
- `doc-guard` OSS Tier 1 governance baseline, pinned GitHub Actions SHAs, and MADR ADR index (`docs/adr/README.md`).
- Package `author` and `homepage` metadata in `package.json`, plus `dev` branch CI triggers on Test and CodeQL workflows.

## [1.0.0] - 2026-12-08

### Added
- Deterministic, secret-safe zero-dependency Node.js (`>=18`) ESM producer CLI (`kaira-audit scan`) emitting `.kaira-audit/` audit bundles (`manifest.json`, `findings.sarif.json`, `graph.json`, `coverage-ledger.json`).
- Read-only loopback (`127.0.0.1`) localhost workbench viewer hydrated strictly from immutable audit bundles.
- Built-in AST/graph, Unicode smuggling, agent-surface, PII/SPDX hygiene, Git-history forensics, and external scanner adapters (`gitleaks`, `bandit`, `osv-scanner`, `semgrep`).
