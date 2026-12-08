<div align="center">

<img src="./assets/kaira-audit-social.svg" alt="Kaira Audit — Graph-Backed SARIF Security and Architecture Workbench" width="100%" />

# Kaira Audit

**Deterministic, secret-safe, graph-backed SARIF audit workbench CLI and read-only localhost viewer.**

[![Node >=18](https://img.shields.io/badge/Node-%3E%3D18%20ESM-339933?logo=node.js&logoColor=white)](./package.json)
[![Zero Runtime Deps](https://img.shields.io/badge/Dependencies-0%20runtime-00ff9d)](./package.json)
[![SARIF v2.1.0](https://img.shields.io/badge/Output-SARIF%20v2.1.0-22d3ee)](./docs/adr/0001-producer-viewer-architecture.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-a78bfa)](./LICENSE)

<img src="./assets/kaira-audit-ui.png" alt="Kaira Audit Read-Only Localhost Workbench" width="100%" />

</div>

---

## Overview

**Kaira Audit** (`@kairasystems/kaira-audit`) is a zero-dependency Node `>=18` ESM security and architecture audit workbench built by **Kaira Systems**. It separates deterministic audit production from visual inspection:

1. **Producer CLI (`kaira-audit scan`)** orchestrates built-in AST/graph analysis, Git-history forensics, external static/SAST/dependency scanners, and optional isolated LLM review into an immutable, secret-safe 3-file **Audit Bundle** (`.kaira-audit/`).
2. **Read-Only Loopback Viewer (`kaira-audit view`)** serves only that immutable Audit Bundle on `127.0.0.1` with zero raw repository file endpoints, letting engineers triage findings directly on interactive 2D/3D blast-radius graphs.

### Core Guarantees

- **Zero Runtime Dependencies:** Pure Node `>=18` ESM CLI and engine; pinned offline browser/WASM assets are checked in under [`vendor/`](./vendor/) with SHA-256 verification.
- **Secret-Safe Evidence-Only Reporting:** Secret-class findings hard-strip raw secret bytes, prefixes, snippets, and code flows, backed by a global recursive scrubber and a fail-closed pre-write leak guard (`exit 2`, zero disk writes).
- **Structural Blast-Radius Priority (`structural-blast-v1`):** Ranks findings on a continuous `0–100` scale using SARIF severity, production-only dependency fan-in (separating test dependents), and surface exposure cues — without mutating intrinsic SARIF `level` or overclaiming runtime exploitability.
- **Baseline Ratcheting & Expiring Waivers:** Auto-loads `.kaira-audit.baseline.json` with strict ratchet-down (refusing to silently baseline live `HEAD` secrets) and enforces mandatory expiry dates in `.kaira-audit.waivers.json`.
- **Zero-Shell Subprocess Execution:** External tools and Git forensics run exclusively via hardened `execFile`/`spawn` argv arrays (enforced statically by `ast-grep` rules in [`scripts/ast-grep/`](./scripts/ast-grep/)).

---

## Quick Start

### Prerequisites

- **Node.js `>=18`** (ESM, no `npm install` required)
- Optional external scanners on `PATH` (`ast-grep`, `ruff`, `mypy`, `cargo clippy`, `osv-scanner`, `semgrep`) — automatically discovered when repository markers match.

### Run Your First Audit

```bash
# 1. Verify runtime health, vendored WASM/browser assets, and available scanners
node cli/kaira-audit.mjs doctor

# 2. Run a deterministic fast audit (emits .kaira-audit/ bundle)
node cli/kaira-audit.mjs scan .

# 3. Inspect the immutable bundle in the read-only localhost workbench
node cli/kaira-audit.mjs view .kaira-audit
```

Or run a deeper profile:

```bash
# Deep static/SAST/dependency scan
node cli/kaira-audit.mjs scan . --profile deep

# Include hardened streaming Git-history secret & bloat forensics
node cli/kaira-audit.mjs scan . --profile forensics

# Preview optional cross-family LLM context packet with zero quota spend
node cli/kaira-audit.mjs scan . --profile llm --llm-dry-run
```

---

## CLI Reference

Bare invocation (`kaira-audit` or `kaira-audit --help`) prints usage and exits `0` — safe for CI pipelines.

| Command | Description |
| --- | --- |
| `kaira-audit scan [dir]` | Run deterministic audit under `--profile fast\|deep\|forensics\|llm`, write `.kaira-audit/` bundle, apply baseline/waivers and `--fail-on` gate |
| `kaira-audit view [bundle-dir]` | Start strictly loopback (`127.0.0.1`) read-only viewer serving static assets + `GET /__kaira/bundle` (`--port`, `--no-open`) |
| `kaira-audit baseline <status\|update\|prune> [dir]` | Inspect baseline ratchet status, update `.kaira-audit.baseline.json`, or prune resolved/expired entries |
| `kaira-audit doctor [dir]` | Verify Node `>=18`, `vendor/manifest.json` + WASM readability, `git`, optional external adapters, and `second-opinion.mjs` discovery |

### Key `scan` Flags

- `--profile <fast|deep|forensics|llm>` — Execution profile (default: `fast`).
- `--out <dir>` — Output directory for the 3-file Audit Bundle (default: `.kaira-audit`).
- `--fail-on <error|warning|note|none>` — Exit `1` threshold for new unwaived findings (default: `error`).
- `--with <adapters>` / `--skip <adapters>` / `--require <adapters>` — Fine-tune adapter selection (`--require` fails closed with `exit 2` if a required tool is missing or fails).
- `--baseline <path>` / `--no-baseline` / `--update-baseline` — Control differential baseline ratcheting.
- `--base <ref>` / `--max-commits <n>` / `--all-refs` — Scope diff-first review and Git-history forensics bounds.
- `--llm-dry-run` / `--no-cache` / `--cache-dir <dir>` — Control optional advisory LLM execution and local cache.
- `--json` — Emit machine-readable JSON summary to stdout.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean run (or all findings baselined, waived, or below `--fail-on` threshold) |
| `1` | Policy failure (new finding at/above `--fail-on`, expired waiver, or refused live `HEAD` secret baseline) |
| `2` | Operational failure (invalid CLI flags, missing `--require` adapter, broken vendor assets, or pre-write secret leak guard trip) |

---

## Architecture

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                     Producer CLI (cli/kaira-audit.mjs)                     │
│  ┌────────────────┐  ┌──────────────────┐  ┌────────────────────────────┐ │
│  │ Built-in AST & │  │ External Adapters│  │ Central Redaction Gate &   │ │
│  │ Git Forensics  │─▶│ (execFile argv)  │─▶│ Blast-Radius Scorer (v1)   │ │
│  └────────────────┘  └──────────────────┘  └─────────────┬──────────────┘ │
└──────────────────────────────────────────────────────────┼────────────────┘
                                                           │ Atomic Write
                                                           ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                Immutable 3-File Audit Bundle (.kaira-audit/)               │
│     manifest.json    ·    findings.sarif.json (v2.1.0)    ·    graph.json  │
└──────────────────────────────────────────────────────────┬─────────────────┘
                                                           │ GET /__kaira/bundle
                                                           ▼
┌────────────────────────────────────────────────────────────────────────────┐
│           Read-Only Loopback Viewer (127.0.0.1 · index.html)               │
│   Triage Rail · 2D/3D Blast-Radius Graph · Secret-Safe Evidence Sheet      │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## Scanner Adapters & Profiles

| Adapter | Kind | Default Profiles | Activation / Notes |
| --- | --- | --- | --- |
| `graph-ast` | Built-in | `fast`, `deep`, `forensics`, `llm` | Headless Node ESM dependency graph, Tarjan SCC cycles, archetypes, precision security rules |
| `floor-guard` | Built-in | `fast`, `deep`, `forensics`, `llm` | Enforces `CONSTRAINTS.md` floor rules (suppressions, stubs, skipped tests, weakened gates) |
| `git-forensics` | Built-in | `forensics` | Hardened streaming `git cat-file --batch` secret history & binary/pack bloat detection |
| `ast-grep` | External | `fast`, `deep`, `forensics`, `llm` | Runs when `sgconfig.yml` or `scripts/ast-grep/sgconfig.yml` is present |
| `ruff` | External | `deep` | Python linter; marker-gated on `pyproject.toml`, `ruff.toml`, or `.py` files |
| `mypy` | External | `deep` | Python static type checker; marker-gated on Python project files |
| `clippy` | External | `deep` | Rust linter; marker-gated on `Cargo.toml` |
| `osv-scanner` | External | `deep` | Dependency vulnerability scanner; marker-gated on lockfiles |
| `semgrep` | External | `deep` | Multi-language SAST; marker-gated when installed on `PATH` |
| `second-opinion` | Opt-in LLM | `llm` | Pre-scrubbed context packet, empty-`cwd` subprocess, strictly advisory (`warning` cap, non-blocking, baseline-excluded) |

Missing optional external binaries emit a SARIF `toolExecutionNotifications` note and exit `0` unless explicitly demanded with `--require <adapter>`.

---

## Configuration, Baselines & Waivers

### `.kaira-audit.json` (Declarative Only — No Executable Hooks)

```json
{
  "profile": "fast",
  "failOn": "error",
  "exclude": ["dist/**", "coverage/**"],
  "adapters": {
    "skip": ["semgrep"],
    "require": ["ast-grep"]
  },
  "forensics": {
    "maxCommits": 1000,
    "maxBlobs": 10000
  }
}
```

### `.kaira-audit.baseline.json` & `.kaira-audit.waivers.json`

- **Structural Fingerprints (`kaira/v1`):** Stable across line shifts and computed with **zero secret bytes**.
- **Ratchet-Down:** Resolved findings are automatically pruned on `kaira-audit baseline update`; live `in_head: true` secrets are refused from silent baselining.
- **Expiring Waivers:** Every waiver requires `fingerprint`, `owner`, `reason`, and an ISO `expires` date. Expired waivers automatically reactivate and fail CI.

---

## Interactive Workbench Views

Launch `node cli/kaira-audit.mjs view .kaira-audit` to inspect bundles locally with zero network requests:

- **Triage Rail & Facets:** Filter findings by ratchet state (`All`, `New`, `Baseline`, `Waived`), priority tier, SARIF level, adapter, or clicked graph node.
- **Visualizations:** Switch between **Blast-Radius Graph (2D)**, **3D Graph**, **Hotspot Treemap**, **Dependency Matrix**, **Layered Tree**, **Dependency Flow**, **Cluster**, **Bundle**, and **Block Diagram**.
- **Blast-Radius Path Isolation:** Highlight `SRC → H1 → H2/H3` production dependents with optional `Isolate Subgraph` and `Test Edges` toggles.
- **Secret-Safe Evidence Sheet:** Displays redacted secret shields (`CONTENT REDACTED — ZERO SECRET BYTES PERSISTED`), scrubbed snippets for non-secret findings, `Copy kaira/v1` fingerprint button, and expandable score breakdowns.
- **Offline Assets:** Refresh pinned browser & Tree-sitter WASM dependencies under `vendor/` via `node scripts/vendor-browser-deps.mjs`.

---

## Supported Languages

Kaira Audit's built-in AST and heuristic parsers analyze functions, imports, and dependencies across:

| Language | Extensions |
| --- | --- |
| JavaScript | `.js`, `.jsx`, `.mjs`, `.cjs` |
| TypeScript | `.ts`, `.tsx`, `.mts`, `.cts` |
| HTML (inline scripts) | `.html`, `.htm`, `.xhtml` |
| Python | `.py` |
| Java | `.java` |
| Go | `.go` |
| Ruby | `.rb` |
| PHP | `.php` |
| Vue / Svelte | `.vue`, `.svelte` |
| Rust | `.rs` |
| C / C++ | `.c`, `.h`, `.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh`, `.hxx` |
| C# | `.cs` |
| Swift | `.swift` |
| Kotlin | `.kt`, `.kts` |
| Scala | `.scala`, `.sc` |
| Groovy | `.groovy`, `.gvy` |
| Elixir / Erlang | `.ex`, `.exs`, `.erl`, `.hrl` |
| Haskell | `.hs`, `.lhs` |
| Lua / R / Julia / Dart / Perl | `.lua`, `.r`, `.R`, `.jl`, `.dart`, `.pl`, `.pm` |
| Shell / PowerShell | `.sh`, `.bash`, `.zsh`, `.fish`, `.ps1`, `.psm1`, `.psd1` |
| F# / OCaml / Clojure / Elm | `.fs`, `.fsi`, `.fsx`, `.ml`, `.mli`, `.clj`, `.cljs`, `.cljc`, `.elm` |
| VBA | `.vba`, `.bas`, `.cls`, `.xlsm`, `.xlsb`, `.xlam` |
| Delphi / FreePascal / Object Pascal | `.pas`, `.pp`, `.dpr`, `.dpk`, `.lpr`, `.inc` |
| Markdown (wiki & relative links) | `.md` |

---

## Development & Verification

```bash
# Run full test suite (Node built-in test runner, zero dependencies)
npm test

# Verify runtime & vendored assets
npm run doctor

# Run static security rules across src/ and cli/
npm run lint:security
```

### Architecture & Governance Docs

- [Documentation Index](./docs/README.md)
- [Domain Glossary (`GLOSSARY.md`)](./GLOSSARY.md)
- [Enforced Constraints (`CONSTRAINTS.md`)](./CONSTRAINTS.md)
- [Architecture Decision Records (`docs/adr/`)](./docs/adr/)

---

## License & Notices

Licensed under the [MIT License](./LICENSE). See [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md) and [`vendor/THIRD_PARTY_NOTICES.md`](./vendor/THIRD_PARTY_NOTICES.md) for upstream and vendored third-party attributions.
