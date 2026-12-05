# Decide Blast-Radius Severity Formula & Noise Suppression Rules

- **Type:** `grill` (HITL)
- **Status:** Ready (unblocked by [Survey Upstream Analyzer, Vendored Parsers, and Deletion Surface](survey-upstream-analyzer-and-tests.md))

## Sharp Question
How should structural graph blast radius (`calcBlast`) combine with scanner SARIF severity without mutating or obscuring upstream severity, and what repo-archetype heuristics eliminate upstream CodeFlow false positives?

## Decisions To Lock
- Priority/ranking formula combining SARIF `level` (`error`/`warning`/`note`) + `calcBlast` fan-in/centrality + exposure cues (preserved separately as `kaira.blastRadius` and `kaira.priorityScore` in SARIF `properties`).
- Explicit transparency rule: UI and CLI present priority as *structural blast-radius priority*, never proven runtime taint reachability.
- Repo-archetype detection & noise suppression rules for CLI apps vs web/React apps vs libraries (fixing `console.log`, test-file discovery, React `Context Provider`, and `TODO` false positives).
- Records ADR `docs/adr/0004-blast-radius-scoring.md`.
