# Decide Two-Stage Adversarial LLM Verification, Source-Trace Rendering & Quota Guardrails

- **Type:** `grill` + Stage 3 Dual-Shape Check (HITL)
- **Status:** Decided (2026-12-08)
- **Recorded In:** [ADR 0011: Two-Stage Adversarial LLM Verification, Source-Trace Graph Rendering & Quota Guardrails](../../adr/0011-adversarial-llm-verification-and-traces.md), [ADR 0007](../../adr/0007-llm-audit-policy.md), [GLOSSARY.md](../../../GLOSSARY.md)

## Sharp Question
How should `--profile llm` evolve from single-pass advisory review into an adversarial Hunter -> Independent Verifier pipeline with `entrypoint -> sink` graph traces while keeping ADR 0007's secret isolation, bounded quota, and CI predictability intact?

## Stage 3 Dual-Shape Check
- **Shape 1 (Chosen — 4A): Bounded Two-Stage Empty-`cwd` Isolated `second-opinion.mjs` Pipeline (1 Hunter + `<= 2` Batched Fresh-Context Verifiers)**
  - Runs 1 archetype-routed **Hunter** call followed by a deterministic grounding gate and up to `2` priority-sorted batched **Independent Verifier** calls in separate empty-`cwd` subprocesses (`maxCalls <= 3` default), reusing `second-opinion.mjs` discovery, ADR 0003 redaction, and per-stage disk caching.
- **Shape 2 (Rejected): Unbounded Multi-Wave Agent Loop with Dynamic Target Execution**
  - Rejected because iterative multi-wave agent loops blow past quota/timeout budgets and executing target-controlled code without an OS sandbox violates standing invariant #6.

## Locked Decisions
1. **Archetype-Routed Hunter & Deterministic Mid-Stage Gate:** Hunter injects only attack-class packs matching detected `Repo Archetype` / `ai-agent` surfaces and emits structured candidates (`trace[]` with `entrypoint | propagation | sink`, `conditions[]` 9-kind enum, `crossedBoundary`, `impactedPrincipal`). Ungrounded paths/lines are dropped deterministically before Stage 2.
2. **Independent Verifier (`verifier !== hunter`) & Quota Caps:** Verifier executes in a fresh `second-opinion.mjs` invocation seeing only scrubbed target slices + candidate claim/trace (zero Hunter reasoning chain). Defaults: Hunter `diff` (`gpt-6.2-sol` @ `medium`), Verifier `deep` (`gpt-6.2-astra` @ `medium`), `0%` default Claude/Antigravity quota, hard cap `maxCalls <= 3` (configurable ceiling `1..5`), `--effort ultra` permanently banned.
3. **Three-Verdict SARIF & CI Policy:**
   - `confirmed` -> `level: "warning"`, SARIF `codeFlows` + `properties.kaira.{advisory: true, verdict, trace, conditions, remediation}`.
   - `needs_validation` -> forced `level: "note"` (zero inflated severity) + `validationBlocker`.
   - `rejected` -> omitted from SARIF `results[]`, recorded in `coverage-ledger.json` and `llmMeta`.
   - Remains non-blocking (`advisory: true`, excluded from `.kaira-audit.baseline.json`) by default; opt-in `--fail-on-confirmed-llm` exits `1` only on unsuppressed `verdict === "confirmed"`.
4. **2D/3D Graph Trace Rendering:** Selecting a trace-bearing finding highlights directional `ENTRYPOINT -> PROPAGATION -> SINK` paths on the 2D/3D canvas (respecting `prefers-reduced-motion`) and renders clickable trace steps in the Evidence Sheet under the ADR 0004 non-taint transparency label.
