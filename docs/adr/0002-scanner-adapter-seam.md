# ADR-0002: Scanner Adapter Seam & Execution Profiles

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** [Decide Scanner Adapter Seam & Execution Profiles](../../docs/maps/kaira-audit/decide-scanner-adapter-seam.md), [ADR 0001: Producer–Viewer Architecture & Immutable Audit Bundle Contract](0001-producer-viewer-architecture.md), [GLOSSARY.md](../../GLOSSARY.md)

## Context
Kaira Audit must orchestrate heterogeneous built-in analyzers, external static/SAST/dependency CLI tools, Git-history forensics, and optional cross-family LLM review into a single deterministic, secret-safe SARIF v2.1.0 bundle. Because Kaira Audit will frequently be run against untrusted or partially configured repositories, executing repo-local code or unguarded shell commands during scanning is an unacceptable security risk, and missing optional binaries must degrade cleanly without breaking deterministic CI pipelines.

## Decision
1. **Static Built-In Adapter Registry + Central Runner (Shape 1):**
   - Register all scanners as static built-in ESM adapter modules under `src/engine/adapters/<id>.mjs`. Each adapter owns only repo-marker detection, argv/env construction (for external CLIs) or in-process execution (for built-ins), and pure normalization of native output into internal findings.
   - A central `src/engine/runner.mjs` owns all orchestration: profile selection, `PATH` binary discovery, subprocess execution strictly via `execFile` (never a shell), scrubbed env allowlists, stdout/stderr buffer bounds, per-adapter timeouts, exit-code classification, and a **mandatory post-adapter secret-redaction choke point** before SARIF emission.
   - Optional `.kaira-audit.json` config is strictly declarative (adapter enable/disable toggles, timeout overrides, `require` list) — no repo-local JS plugins or arbitrary shell hooks in v1.
2. **Execution Profiles & Overrides:**
   - Four profiles with **`fast` as the deterministic default** for `kaira-audit scan`:
     - `fast` *(default)*: `graph-ast` + `floor-guard` + working-tree secret-pattern scan + fast auto-detected linters (`ast-grep`, `ruff`).
     - `deep`: `fast` + heavier language/SAST/dependency scanners (`mypy`, `clippy`, `osv-scanner`, `semgrep`).
     - `forensics`: `fast` + Git-history secret & binary-bloat scan (`git-forensics`).
     - `llm`: opt-in only (never included in `fast`/`deep`/`forensics`) — runs `second-opinion` cross-family review, strictly non-blocking.
   - CLI supports `--profile <name>` plus `--with <adapter>` and `--skip <adapter>` overrides.
3. **Missing Binary, Timeout, and Exit-Code Semantics:**
   - External adapters are only eligible when matching repository markers exist (e.g., `Cargo.toml` for `clippy`, `pyproject.toml` for `ruff`/`mypy`).
   - Missing eligible external binaries emit a warning and a SARIF `invocations[].toolExecutionNotifications` entry (`level: "note"`) and allow the run to continue.
   - Passing `--require <adapter>` (or listing it in config `require`) enforces fail-closed behavior if the adapter is missing, crashes, or exceeds its timeout (default `30s` for `fast` adapters; `120s` for `deep`, `forensics`, and `llm` adapters).
   - Process exit codes distinguish outcomes: `0` = pass, `1` = findings/ratchet policy failure, `2` = required adapter or execution/tooling error.
4. **Concrete v1 Adapter Set & SARIF `runs[]` Layout:**
   - **Built-in (3):** `graph-ast`, `floor-guard`, `git-forensics`.
   - **Optional External (6):** `ast-grep`, `ruff`, `mypy`, `clippy`, `osv-scanner`, `semgrep`.
   - **Opt-in LLM (1):** `second-opinion`.
   - Emit **one SARIF `run` per executed adapter** inside `findings.sarif.json` (native SARIF v2.1.0 & GitHub Code Scanning compatible, preserving clean per-tool `tool.driver` provenance and `toolExecutionNotifications`).

## Considered Options
- **Dynamic Plugin / Lifecycle Hook Pipeline (Shape 2):** Rejected for v1 because loading repo-local `.kaira-audit.config.mjs` modules or shell-command hooks introduces arbitrary code execution when auditing untrusted repositories and weakens centralized timeout and secret-redaction guarantees.
- **Single Merged SARIF `run` Across All Scanners:** Rejected because collapsing heterogeneous tools into one `tool.driver` loses native per-scanner rule provenance and complicates per-tool `toolExecutionNotifications` reporting.

## Consequences
- **Safe on untrusted repos:** Zero arbitrary repo-local code or shell execution during scans.
- **One canonical redaction gate:** Every adapter's findings pass through `runner.mjs` before hitting disk, preventing individual adapters from leaking raw secret lines.
- **Testable seam:** Each adapter's `normalize()` function can be unit-tested deterministically from saved CLI stdout/stderr fixtures without requiring external binaries in CI.
