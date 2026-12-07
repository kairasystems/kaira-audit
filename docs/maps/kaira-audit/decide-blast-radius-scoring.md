# Decide Blast-Radius Severity Formula & Noise Suppression Rules

- **Type:** `grill` + Stage 3 Dual-Shape Check (HITL)
- **Status:** Decided (2026-12-07)
- **Recorded In:** [ADR 0004: Blast-Radius Priority Scoring & Noise Suppression Rules](../../adr/0004-blast-radius-scoring.md), [GLOSSARY.md](../../../GLOSSARY.md)

## Sharp Question
How should structural graph blast radius (`calcBlast`) combine with scanner SARIF severity without mutating or obscuring upstream severity, and what repo-archetype heuristics eliminate upstream CodeFlow false positives?

## Locked Decisions
1. **Continuous `0–100` Structural Blast-Radius Priority Formula (Stage 3 Dual-Shape — Shape 1, `structural-blast-v1`):**
   - Upstream SARIF `result.level` and `--fail-on` CI gating are never mutated.
   - Emit SARIF `result.rank` (`0..100`) plus `result.properties.kaira.{priorityModel, priorityScore, priorityTier, blastRadius, exposureCues}`.
   - Production-only `calcBlast` normalization excludes test files from `directDependents`/`transitiveDependents` (tracked separately as `testDependents`) and combines log/relative fan-in + `fnsUsed` into `blastScore` (`0..100`), with `graphMapped: false` fallback for unmapped files.
   - Additive band formula (`error=60`, `warning=35`, `note=15` + `0..25` `blastLift` + `0..15` `exposureBoost` − `10` non-secret test dampener), with live `in_head` secrets floored at `85` and exempt from dampening.
2. **Mandatory Non-Taint Transparency Rule:**
   - CLI summaries, SARIF metadata, and UI tooltips explicitly label priority as **"Structural Blast-Radius Priority (graph fan-in & surface cues — not runtime taint/exploitability)"**.
3. **Multi-Label Repo-Archetype Detection & Overrides:**
   - Auto-detect `cli`, `web-frontend`, `backend-service`, and `library` (per workspace package root in monorepos, repo-root fallback), overridable via `.kaira-audit.json` or `--archetype`.
4. **Built-In `graph-ast` Pruning, Noise Suppression & Graph Fixes:**
   - Delete upstream debug auto-patcher, raw `Hardcoded Secret` regex, and `TODO` security rule.
   - Gate retained JS/Python sinks by code/word-boundary/comment-exclusion, VBA rules by `Parser.isVBA`, React patterns by `web-frontend` + React/Preact import, and `console.log`/generic `child_process` by `cli`/scripts/tests archetype rules.
   - Unify `isTestFile`, default unrecognized `detectLayer` paths to `'unclassified'`, fix `calcHealth` item counting, and upgrade cycle detection to Tarjan's SCC (`tests/fixtures/three-cycles`).
   - Added **Repo Archetype** to [GLOSSARY.md](../../../GLOSSARY.md) and recorded [docs/adr/0004-blast-radius-scoring.md](../../adr/0004-blast-radius-scoring.md).
