# Decide Optional Cross-Family LLM Audit Mapping & Caching Policy

- **Type:** `grill` + Stage 3 Dual-Shape Check (HITL)
- **Status:** Decided (2026-12-07)
- **Recorded In:** [ADR 0007: Optional Cross-Family LLM Audit Mapping, Secret Isolation & Caching Policy](../../adr/0007-llm-audit-policy.md), [GLOSSARY.md](../../../GLOSSARY.md)

## Sharp Question
How should the opt-in `second-opinion` (`llm` profile) adapter map cross-family LLM findings into non-blocking SARIF results, enforce cost/token/caching controls, and guarantee zero secret leakage in prompts or outputs?

## Locked Decisions
1. **Pre-Scrubbed Context Packet + Isolated `second-opinion.mjs` Subprocess (Stage 3 Dual-Shape — Shape 1):**
   - `kaira-audit` excludes credential/binary/lockfile paths, runs the ADR 0003 central secret scrubber + fail-closed pre-send leak guard (`exit 2` if tripped) before any LLM dispatch, and invokes `second-opinion.mjs` via `runner.mjs` (`execFile`, zero shell, scrubbed env) with `--prompt-file <scrubbedPacket> --cwd <emptyTmpDir>` (never `--allow-tools`, `--file`, `--base`, `--uncommitted`, or `--allow-ultra`).
   - Binary discovery uses only host-trusted sources (`--llm-bin`, `KAIRA_SECOND_OPINION_BIN`, installed `kaira-kit` path, or `PATH`) — never repo-local `.kaira-audit.json`.
2. **Diff-First + Top-K Blast-Radius Fallback Scoping:**
   - `--profile llm` runs `fast` first, attaching a compact `<= 4 KiB` structural context header (archetypes, entrypoints, top-10 blast hubs, redacted `fast` finding dedupe list).
   - Reviews scrubbed `--base <ref>` / uncommitted diff when present (`scopeMode: "diff"`), falling back to top-K (`default 8`) highest-blast-radius/exposed production files on clean trees (`scopeMode: "top-k"`).
3. **SARIF Mapping, Grounding Gate & Baseline Exclusion:**
   - Strict JSON output mapped to closed `llm/*` taxonomy; drops findings for files outside the sent packet and `confidence: "low"` hits (`minConfidence: "medium"`, cap `20` findings/run); clamps out-of-range lines to `file-only` `note`.
   - Hard-caps SARIF `level` at `"warning"` (never `"error"`), stamps `properties.kaira.advisory: true` + `confidence`/`rationale`/`suggestedFix`/`llmMeta`, scores via ADR 0004 (`priorityScore <= 75`), and runs ADR 0003 post-adapter scrubbing.
   - Strictly non-blocking (`--fail-on` ignores `kaira.advisory === true`) and **excluded from `.kaira-audit.baseline.json`** (zero baseline churn); optional expiring waivers in `.kaira-audit.waivers.json` remain supported for UI muting without failing CI on expiry.
4. **Deterministic Local Cache, Budget Controls & Degradation:**
   - Cache in `<outDir>/cache/llm/<sha256>.json` (default `.kaira-audit/cache/llm/`, `--cache-dir`, `--no-cache`, `7d` TTL), keyed on `SHA-256(cacheSchemaVer + preset + resolvedModel + effort + promptTemplateVer + scrubbedPacketUtf8)` (zero raw secrets; never caches failures).
   - Default preset `diff` (Codex `gpt-6.2-sol` @ `medium`), max `1` call/run, payload caps `64 KiB` (Codex) / `12 KiB` (Claude), `--effort ultra` permanently blocked, plus `--llm-dry-run`.
   - Missing binary / empty scope → SARIF `note` skip; timeout (`120s`), provider error, or unparseable JSON → SARIF `warning` degradation (exit `2` only if `--require second-opinion`).
   - Added **Advisory Finding** to [GLOSSARY.md](../../../GLOSSARY.md) and recorded [docs/adr/0007-llm-audit-policy.md](../../adr/0007-llm-audit-policy.md).
