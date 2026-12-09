# ADR-0011: Two-Stage Adversarial LLM Verification, Source-Trace Graph Rendering & Quota Guardrails

- **Status:** Accepted
- **Date:** 2026-12-08
- **Related:** [Decide Two-Stage Adversarial LLM Verification, Source-Trace Rendering & Quota Guardrails](../../docs/maps/kaira-audit-v2/decide-adversarial-llm-verification.md), [ADR 0007: Optional Cross-Family LLM Audit Mapping, Secret Isolation & Caching Policy](0007-llm-audit-policy.md), [ADR 0004: Blast-Radius Priority Scoring & Noise Suppression Rules](0004-blast-radius-scoring.md), [ADR 0010: Deterministic Coverage Ledger Contract, Multi-Run Carry-Forward & Viewer Coverage UX](0010-coverage-ledger-and-viewer-ux.md), [GLOSSARY.md](../../GLOSSARY.md)

## Context
ADR 0007 established a strictly secret-isolated, single-shot advisory review (`second-opinion`, `1` call/run). While safe and deterministic, single-pass LLM review cannot separate plausible hypotheses from source-verified boundary violations, lacks structured `entrypoint -> propagation -> sink` path traces for graph visualization, and risks inflating severity on unverified dynamic assumptions.

## Decision
1. **Controlled Evolution of ADR 0007 (`Hunter -> Independent Verifier`, Shape 1):**
   - Preserves 100% of ADR 0007's security isolation invariants unchanged: pre-send file denylist, central secret + PII scrubbing, fail-closed pre-send leak guard (`exit 2`), empty-`cwd` (`0600`) physical workspace isolation, trusted host-only `second-opinion.mjs` discovery, `--effort ultra` permanent ban, and `--llm-dry-run` preview.
   - Replaces single-pass review inside `src/engine/adapters/second-opinion.mjs` with a two-stage adversarial pipeline enforcing the core invariant: **the verifier is never the hunter**.
2. **Stage 1 Archetype-Routed Hunter & Deterministic Mid-Stage Grounding Gate:**
   - Injects concise checklists from `src/engine/attack-packs/` matching only the repository's detected `Repo Archetype` (`cli`, `web-frontend`, `backend-service`, `library`) and `ai-agent` surface cues into the `<= 4 KiB` structural header + scrubbed diff/top-K packet.
   - Hunter emits structured candidate claims (`ruleId`, `file`, `line`, `confidence`, `crossedBoundary`, `impactedPrincipal`, `trace[]`, `conditions[]`, `message`, `rationale`, `suggestedFix`), where each `trace[]` item requires `{ kind: "entrypoint" | "propagation" | "sink", file, line, scope, description }` and `conditions[]` uses the closed 9-kind enum (`authentication_level`, `authorization_role`, `user_interaction`, `system_configuration`, `network_routing`, `environmental_dependency`, `data_state`, `timing_dependency`, `third_party_dependency`).
   - A deterministic mid-stage gate drops ungrounded files/lines/traces, updates `coverage-ledger.json` candidates, and advances only surviving candidates to Stage 2.
3. **Stage 2 Independent Verifier, Budget Guardrails & Per-Stage Caching:**
   - Invokes a **fresh** isolated `second-opinion.mjs` subprocess receiving only the scrubbed target slices for candidate trace files plus the candidate claim/trace (never the Hunter's reasoning transcript).
   - **Models & quota:** Hunter defaults to `llm.preset: "diff"` (Codex `gpt-6.2-sol` @ `medium`); Verifier defaults to `llm.verifierPreset: "deep"` (Codex `gpt-6.2-astra` @ `medium`), keeping default Antigravity/Claude quota usage at `0%`.
   - **Call cap evolution (superseding ADR 0007's `maxCalls: 1`):** default hard cap is **`maxCalls <= 3` per run** (`1` Hunter + up to `2` priority-sorted batched Verifier calls covering surviving candidates; declaratively configurable up to ceiling `5`). If surviving candidates exceed the batch cap, remaining candidates record `needs_validation` with `validationBlocker.missingFact = "verifier_budget_cap"`.
   - **Per-stage cache keys:** `<outDir>/cache/llm/` stores Hunter and Verifier results under separate zero-secret SHA-256 keys (`stage + "\0" + cacheSchemaVersion + "\0" + preset + "\0" + model + "\0" + effort + "\0" + promptTemplateHash + "\0" + packetHash`).
4. **Three-Verdict Contract (`confirmed` / `needs_validation` / `rejected`), SARIF `codeFlows` & CI Gate:**
   - **`confirmed`:** emitted at `level: "warning"` with native SARIF v2.1.0 `codeFlows` (all location `region.snippet` fields scrubbed/omitted for secret safety) and `properties.kaira.{ advisory, verdict: "confirmed", trace, conditions, remediation }`.
   - **`needs_validation`:** forced to `level: "note"` (never inflated severity) with `validationBlocker` (`missingFact` + safe local/owner verification plan). Any hypothesis requiring unsandboxed target execution or unseen runtime infrastructure stays `needs_validation` per standing invariant #6.
   - **`rejected`:** omitted from SARIF `results[]` and recorded only in `coverage-ledger.json` and `llmMeta` counts.
   - **CI gating & baseline:** `advisory: true` findings remain non-blocking and excluded from `.kaira-audit.baseline.json` by default (ADR 0007); explicit opt-in `--fail-on-confirmed-llm` (or `llm.failOnConfirmed: true` in `.kaira-audit.json`) exits `1` strictly on unsuppressed `verdict === "confirmed"` findings.
5. **2D/3D Blast-Radius Graph Source-Trace Overlay (`index.html`):**
   - Selecting any finding carrying `trace[]` highlights directional `ENTRYPOINT -> PROPAGATION -> SINK` edges and step badges on the 2D/3D Blast-Radius Graph (respecting `prefers-reduced-motion`) and renders clickable step cards in the right Evidence Sheet alongside the mandatory ADR 0004 non-taint transparency label.

## Considered Options
- **Keeping Single-Shot `maxCalls: 1` Only:** Rejected because single-pass Hunter output cannot verify multi-file `entrypoint -> sink` chains independently without high false-positive rates.
- **Unbounded Multi-Wave Agent Loops With Dynamic Execution:** Rejected because unbounded agent loops violate strict quota caps and executing target code without an OS-enforced sandbox violates standing invariant #6.
- **Making `confirmed` LLM Findings Fail CI at `error` by Default:** Rejected to preserve deterministic CI stability unless teams explicitly opt into `--fail-on-confirmed-llm`.

## Consequences
- **Higher signal-to-noise advisory findings:** Independent verification filters false positives and grounds true chains with explicit preconditions.
- **Honest severity discipline:** Unresolved dynamic/deployment assumptions remain `needs_validation` at `note` level.
- **Bounded, cacheable cost:** `maxCalls <= 3` default with `0%` default Claude quota and per-stage caching prevents surprise token burn.
