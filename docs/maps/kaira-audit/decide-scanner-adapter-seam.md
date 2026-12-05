# Decide Scanner Adapter Seam & Execution Profiles

- **Type:** `grill` + Stage 3 Dual-Shape Check (HITL)
- **Status:** Decided (2026-12-05)
- **Recorded In:** [ADR 0002: Scanner Adapter Seam & Execution Profiles](../../adr/0002-scanner-adapter-seam.md), [GLOSSARY.md](../../../GLOSSARY.md)

## Sharp Question
What is the canonical scanner adapter contract (discovery, missing-binary handling, timeout/sandboxing, SARIF normalization, execution profiles), and which concrete adapters ship in v1 MVP?

## Locked Decisions
1. **Adapter Architecture (Stage 3 Dual-Shape — Shape 1):**
   - Static built-in ESM adapter registry (`src/engine/adapters/<id>.mjs`) + central `src/engine/runner.mjs`.
   - `runner.mjs` owns `PATH` discovery, `execFile` subprocess execution (no shell), env allowlist, buffer caps, timeouts, exit-code classification, and the mandatory post-adapter secret-redaction choke point.
   - Optional `.kaira-audit.json` is declarative-only (toggles, timeouts, `require`) — no repo-local JS plugins or arbitrary shell hooks in v1 (safe on untrusted repos).
2. **Execution Profiles & Default:**
   - 4 profiles with **`fast` as default** for `kaira-audit scan`:
     - `fast` *(default)*: `graph-ast`, `floor-guard`, working-tree secret-pattern scan, plus fast auto-detected linters (`ast-grep`, `ruff`).
     - `deep`: `fast` + `mypy`, `clippy`, `osv-scanner`, `semgrep`.
     - `forensics`: `fast` + `git-forensics` (Git-history secrets & binary bloat).
     - `llm`: opt-in only (`second-opinion`), strictly non-blocking.
   - CLI overrides via `--profile <name>`, `--with <adapter>`, and `--skip <adapter>`.
3. **Missing Binaries, Timeouts & Exit-Code Semantics:**
   - External adapters trigger only when matching repo markers exist.
   - Missing eligible binary -> warn + SARIF `invocations[].toolExecutionNotifications` (`note`) and continue.
   - `--require <adapter>` missing/crash/timeout (`30s` fast / `120s` deep, forensics, llm) -> fail-closed with exit code `2` (`0` = pass, `1` = findings/ratchet failure, `2` = tool/execution error).
4. **Concrete v1 Adapter Set & SARIF `runs[]` Layout:**
   - **3 built-ins:** `graph-ast`, `floor-guard`, `git-forensics`.
   - **6 optional externals:** `ast-grep`, `ruff`, `mypy`, `clippy`, `osv-scanner`, `semgrep`.
   - **1 opt-in LLM:** `second-opinion`.
   - Emit **one SARIF `run` per executed adapter** inside `findings.sarif.json`.
5. **Domain Model & ADR:**
   - Added **Execution Profile** to [GLOSSARY.md](../../../GLOSSARY.md) and recorded [docs/adr/0002-scanner-adapter-seam.md](../../adr/0002-scanner-adapter-seam.md).
