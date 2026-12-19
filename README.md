<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/github-header-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./assets/github-header-light.svg" />
  <img alt="Kaira Audit — Graph-Backed SARIF Security &amp; Architecture Workbench" src="./assets/github-header-light.svg" width="100%" />
</picture>

# Kaira Audit

**Deterministic, secret-safe, graph-backed SARIF audit workbench CLI and read-only localhost viewer.**

[![Release v1.0.5](https://img.shields.io/badge/Release-v1.0.5-003580)](https://github.com/kairasystems/kaira-audit/releases/tag/v1.0.5)
[![Node >=18](https://img.shields.io/badge/Node-%3E%3D18%20ESM-0F172A?logo=node.js&logoColor=white)](./package.json)
[![Zero Runtime Deps](https://img.shields.io/badge/Dependencies-0%20runtime-003580)](./package.json)
[![SARIF v2.1.0](https://img.shields.io/badge/Output-SARIF%20v2.1.0-334155)](./docs/adr/0001-producer-viewer-architecture.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-0F172A)](./LICENSE)

<img src="./assets/kaira-audit-ui.png" alt="Kaira Audit Read-Only Localhost Workbench" width="100%" />

</div>

---

## Overview

**Kaira Audit** (`@kairasystems/kaira-audit`) is a zero-dependency Node `>=18` ESM security and architecture audit workbench built by **Kaira Systems**. It separates deterministic audit production from visual inspection:

1. **Producer CLI (`kaira-audit scan`)** orchestrates built-in AST/graph, Unicode smuggling, agent-surface, PII/SPDX hygiene, Git-history forensics, external static/SAST/dependency scanners, and optional two-stage Hunter -> Verifier LLM review into an immutable, secret-safe **4-file Audit Bundle** (`.kaira-audit/`: `manifest.json`, `findings.sarif.json`, `graph.json`, `coverage-ledger.json`) plus optional redacted Markdown (`report.md`) and JUnit (`junit.xml`) reports.
2. **Read-Only Loopback Viewer (`kaira-audit view`)** serves only that immutable Audit Bundle on `127.0.0.1` (retaining legacy 3-file v1 bundle compatibility) with zero raw repository file endpoints, letting engineers inspect findings and coverage ledgers directly on interactive 2D/3D blast-radius and directional source-trace graphs.

### Core Guarantees

- **Zero Runtime Dependencies:** Pure Node `>=18` ESM CLI and engine; pinned offline browser/WASM assets are checked in under [`vendor/`](./vendor/) with SHA-256 verification.
- **Pre-Parse Bounded JSON Safety:** All config, artifact, and bundle JSON reads enforce strict UTF-8 validation, payload byte limits, maximum nesting depth (`<= 64`), collection bounds, Windows reserved device checks, and escaped diagnostics (`json-safety.mjs`).
- **Secret-Safe Evidence & Zero-Snippet PII Hygiene:** Secret-class findings hard-strip raw secret bytes, prefixes, snippets, and code flows, while `hygiene-compliance`, `unicode-smuggle`, and `agent-surface` report zero-snippet PII, `\u`-escaped invisible Unicode smuggling, and agent/MCP boundary risks — backed by a global recursive scrubber and a fail-closed pre-write leak guard (`exit 2`, zero disk writes).
- **Deterministic Coverage Ledger (`coverage-ledger.json`):** Seeds audit coverage units from entrypoints, agent surfaces, and repo archetypes across 8 attack packs, verifies ledger schemas before disk write and on viewer load, and supports SHA-256 `--prior-ledger` carry-forward across runs.
- **Structural Blast-Radius Priority (`structural-blast-v1`):** Ranks findings on a continuous `0–100` scale using SARIF severity, production-only dependency fan-in (separating test dependents), and surface exposure cues — without mutating intrinsic SARIF `level` or overclaiming runtime exploitability.
- **Baseline Ratcheting & Expiring Waivers:** Auto-loads `.kaira-audit.baseline.json` with strict ratchet-down (allowing `category: "pii"` ratcheting while refusing to silently baseline live `in_head` secrets) and enforces mandatory expiry dates in `.kaira-audit.waivers.json`.
- **Zero-Shell Subprocess Execution:** External tools and Git forensics run exclusively via hardened `execFile`/`spawn` argv arrays (enforced statically by `ast-grep` rules in [`scripts/ast-grep/`](./scripts/ast-grep/)).

---

## Quick Start

### Prerequisites

- **Node.js `>=18`** (ESM, no `npm install` required)
- Optional external scanners on `PATH` (`ast-grep`, `gitleaks`, `bandit`, `ruff`, `mypy`, `cargo clippy`, `osv-scanner`, `semgrep`) — automatically discovered when repository markers match.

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

# Emit SARIF bundle plus redacted Markdown and JUnit XML CI reports
node cli/kaira-audit.mjs scan . --profile deep --format sarif,markdown,junit

# Scaffold CI workflow templates (defaults to Forgejo; supports github or both)
node cli/kaira-audit.mjs ci init --platform github
```

---

## CLI Reference

Bare invocation (`kaira-audit`, `kaira-audit --help`, or `-v, --version`) prints usage/version and exits `0` — safe for CI pipelines.

| Command | Description |
| --- | --- |
| `kaira-audit scan [dir]` | Run deterministic audit under `--profile fast\|deep\|forensics\|llm`, write `.kaira-audit/` 4-file bundle (+ optional `--format` reports), apply baseline/waivers and `--fail-on` gate |
| `kaira-audit view [bundle-dir]` | Start strictly loopback (`127.0.0.1`) read-only viewer serving static assets + `GET /__kaira/bundle` (`--port`, `--no-open`) |
| `kaira-audit baseline <status\|update\|prune> [dir]` | Inspect baseline ratchet status, update `.kaira-audit.baseline.json`, or prune resolved/expired entries |
| `kaira-audit ci init [dir]` | Scaffold Forgejo-first CI workflow templates (`--platform forgejo\|github\|both`, `--profile`, `--force`) |
| `kaira-audit doctor [dir]` | Verify Node `>=18`, `vendor/manifest.json` + WASM readability, `git`, optional external adapters, and `second-opinion.mjs` discovery |

### Key `scan` Flags

- `--profile <fast|deep|forensics|llm>` — Execution profile (default: `fast`).
- `--out <dir>` — Output directory for the 4-file Audit Bundle (default: `.kaira-audit`).
- `--format <list>` / `--report-out <path>` — Comma-separated outputs (`sarif,json,markdown,junit`) and custom Markdown/JUnit output path.
- `--fail-on <error|warning|note|none>` — Exit `1` threshold for new unwaived findings (default: `error`).
- `--with <adapter>` / `--skip <adapter>` / `--require <adapter>` — Fine-tune adapter selection (`--require` fails closed with `exit 2` if a required tool is missing or fails).
- `--baseline <path>` / `--no-baseline` / `--update-baseline` — Control differential baseline ratcheting.
- `--prior-ledger <path>` — Carry forward SHA-256 source-verified coverage state from a prior `coverage-ledger.json`.
- `--archetype <list>` — Override detected repository archetypes (`cli`, `web-frontend`, `backend-service`, `library`) for attack-pack routing.
- `--base <ref>` / `--max-commits <n>` / `--all-refs` — Scope diff-first review and Git-history forensics bounds.
- `--llm-dry-run` / `--fail-on-confirmed-llm` / `--no-cache` / `--cache-dir <dir>` — Control optional Hunter -> Verifier LLM execution, opt-in confirmed-finding gate, and local cache.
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
│                Immutable 4-File Audit Bundle (.kaira-audit/)               │
│  manifest.json · findings.sarif.json (v2.1.0) · graph.json · coverage-ledger.json │
│              (+ optional redacted report.md / junit.xml reports)           │
└──────────────────────────────────────────────────────────┬─────────────────┘
                                                           │ GET /__kaira/bundle
                                                           ▼
┌────────────────────────────────────────────────────────────────────────────┐
│           Read-Only Loopback Viewer (127.0.0.1 · index.html)               │
│  Triage & Coverage Rails · 2D/3D Blast & Trace Graph · Secret-Safe Sheet   │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## Scanner Adapters & Profiles

| Adapter | Kind | Default Profiles | Activation / Notes |
| --- | --- | --- | --- |
| `graph-ast` | Built-in | `fast`, `deep`, `forensics`, `llm` | Headless Node ESM dependency graph, Tarjan SCC cycles, archetypes, and deterministic security rules (Node ESM boundaries, Python extraction/SSRF/control-plane boundaries, and Windows MCP stdio durability) |
| `floor-guard` | Built-in | `fast`, `deep`, `forensics`, `llm` | Enforces `CONSTRAINTS.md` floor rules (suppressions, stubs, skipped tests, weakened gates) |
| `unicode-smuggle` | Built-in | `fast`, `deep`, `forensics`, `llm` | Detects BiDi override and Unicode Tag smuggling with `\u`-escaped zero-raw-byte diagnostics |
| `agent-surface` | Built-in | `fast`, `deep`, `forensics`, `llm` | Audits `.mcp.json`, skills, agent manifests, and hooks for shell-exec, credential, and injection cues |
| `hygiene-compliance` | Built-in | `deep`, `forensics`, `llm` | Zero-snippet PII checks (`category: "pii"`) plus SPDX, `LICENSE`, and `THIRD_PARTY_NOTICES.md` attribution validation |
| `git-forensics` | Built-in | `forensics` | Hardened streaming `git cat-file --batch` secret history & binary/pack bloat detection |
| `ast-grep` | External | `fast`, `deep`, `forensics`, `llm` | Runs when `sgconfig.yml` or `scripts/ast-grep/sgconfig.yml` is present |
| `gitleaks` | External | `deep`, `forensics` | Working-tree (`dir`) and `git` history secret scanning with RAM secret stripping and deduplication |
| `bandit` | External | `deep` | Python SAST scanner; marker-gated on Python project files |
| `ruff` | External | `deep` | Python linter; marker-gated on `pyproject.toml`, `ruff.toml`, or `.py` files |
| `mypy` | External | `deep` | Python static type checker; marker-gated on Python project files |
| `clippy` | External | `deep` | Rust linter; marker-gated on `Cargo.toml` |
| `osv-scanner` | External | `deep` | Dependency vulnerability scanner; marker-gated on lockfiles |
| `semgrep` | External | `deep` | Multi-language SAST; marker-gated when installed on `PATH` |
| `second-opinion` | Opt-in LLM | `llm` | Archetype-routed attack packs + two-stage Hunter -> fresh-context Verifier (`maxCalls <= 3` default), pre-scrubbed PII/secret packets, directional `codeFlows`, advisory by default (`--fail-on-confirmed-llm` opt-in) |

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
  },
  "llm": {
    "verifierPreset": "balanced",
    "maxCalls": 3,
    "failOnConfirmed": false
  }
}
```

### `.kaira-audit.baseline.json` & `.kaira-audit.waivers.json`

- **Structural Fingerprints (`kaira/v1`):** Stable across line shifts and computed with **zero secret bytes**.
- **Ratchet-Down:** Resolved findings are automatically pruned on `kaira-audit baseline update`; `category: "pii"` findings can be baselined without persisting raw PII, while live `in_head: true` secrets are refused from silent baselining.
- **Expiring Waivers:** Every waiver requires `fingerprint`, `owner`, `reason`, and an ISO `expires` date. Expired waivers automatically reactivate and fail CI.

---

## Interactive Workbench Views

Launch `node cli/kaira-audit.mjs view .kaira-audit` to inspect bundles locally with zero network requests:

- **Triage & Coverage Rails (`Triage` | `Coverage` | `Bundle & Files`):** Filter findings by ratchet state (`All`, `New`, `Baseline`, `Waived`), priority tier, SARIF level, adapter, or clicked graph node; inspect SHA-256-verified coverage ledgers across 8 attack packs with partial-coverage disclosure and click-to-highlight `startingPaths` (preserving legacy 3-file v1 bundle compatibility).
- **Visualizations:** Switch between **Blast-Radius Graph (2D)**, **3D Graph**, **Hotspot Treemap**, **Dependency Matrix**, **Layered Tree**, **Dependency Flow**, **Cluster**, **Bundle**, and **Block Diagram**.
- **Blast-Radius & Directional Source Traces:** Highlight `SRC → H1 → H2/H3` production dependents and directional LLM `ENTRYPOINT → PROPAGATION → SINK` `codeFlows` paths on 2D/3D canvases (respecting `prefers-reduced-motion`) with optional `Isolate Subgraph` and `Test Edges` toggles.
- **Secret-Safe Evidence Sheet:** Displays redacted secret shields (`CONTENT REDACTED — ZERO SECRET BYTES PERSISTED`), scrubbed snippets for non-secret findings, verifier trace/condition/validation-blocker cards, `Copy kaira/v1` fingerprint button, and expandable score breakdowns.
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

Contribution rules, AI disclosure, and support triage follow [`kairasystems/.github`](https://github.com/kairasystems/.github/blob/main/CONTRIBUTING.md) ([`AI_POLICY.md`](https://github.com/kairasystems/.github/blob/main/AI_POLICY.md), [`SUPPORT.md`](https://github.com/kairasystems/.github/blob/main/SUPPORT.md), [`CODE_OF_CONDUCT.md`](https://github.com/kairasystems/.github/blob/main/CODE_OF_CONDUCT.md)). Report security issues privately per [SECURITY.md](./SECURITY.md).

Licensed under the [MIT License](./LICENSE). See [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md) and [`vendor/THIRD_PARTY_NOTICES.md`](./vendor/THIRD_PARTY_NOTICES.md) for upstream and vendored third-party attributions.

---

*Built by Kaira Systems — 100% MIT open source. Selective architecture reviews & deterministic engineering collaborations: [kairasystems.fi](https://kairasystems.fi/#contact) ([org contact](https://github.com/kairasystems/.github/blob/main/SUPPORT.md)).*
