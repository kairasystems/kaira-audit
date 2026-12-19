---
diataxis: reference
owner: "@mikaodell"
last_reviewed: "2026-12-09"
audience: public
review_cadence_days: 90
---

# Kaira Audit Documentation

Architecture decisions, domain vocabulary, enforced quality constraints, and implementation history for **Kaira Audit** (`@kairasystems/kaira-audit`).

## Core References

| Document | Purpose |
| --- | --- |
| [`README.md`](../README.md) | Quick start, CLI commands, profiles, scanner adapters, configuration, and workbench views |
| [`GLOSSARY.md`](../GLOSSARY.md) | Shared domain language and core invariants |
| [`CONSTRAINTS.md`](../CONSTRAINTS.md) | Enforced engineering quality bar, static security gates, and measured ratchets |
| [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) | Upstream MIT attribution and vendored offline asset notices |
| [`explanation/zero-secret-sarif-and-blast-radius.md`](./explanation/zero-secret-sarif-and-blast-radius.md) | Canonical essay: producer–viewer split, fail-closed redaction, blast-radius priority, and static demo hydration |

## Architecture Decision Records (ADRs)

| ADR | Title |
| --- | --- |
| [ADR 0001](./adr/0001-producer-viewer-architecture.md) | Producer–Viewer Architecture & Immutable Audit Bundle Contract |
| [ADR 0002](./adr/0002-scanner-adapter-seam.md) | Scanner Adapter Seam & Execution Profiles |
| [ADR 0003](./adr/0003-secret-safe-ratcheting.md) | Secret-Safe Redaction, Evidence-Only Schema & Baseline Ratcheting |
| [ADR 0004](./adr/0004-blast-radius-scoring.md) | Blast-Radius Priority Scoring & Noise Suppression |
| [ADR 0005](./adr/0005-localhost-ui-triage-ux.md) | Localhost UI Triage UX & Blast-Radius Path Highlighting |
| [ADR 0006](./adr/0006-git-history-forensics.md) | Git-History Forensics Scope, Streaming Bounds & Attribution |
| [ADR 0007](./adr/0007-llm-audit-policy.md) | Optional Cross-Family LLM Audit Mapping, Secret Isolation & Caching Policy |
| [ADR 0008](./adr/0008-packaging-attribution-and-constraints.md) | Packaging, CLI Surface, Dual MIT Attribution & Constraints Bootstrap |
| [ADR 0009](./adr/0009-deterministic-surface-and-json-bounds.md) | Deterministic Unicode, Agent-Surface & PII/SPDX Hygiene Scanners and Pre-Parse JSON Bounds |
| [ADR 0010](./adr/0010-coverage-ledger-and-viewer-ux.md) | Deterministic Coverage Ledger Contract, Multi-Run Carry-Forward & Viewer Coverage UX |
| [ADR 0011](./adr/0011-adversarial-llm-verification-and-traces.md) | Two-Stage Adversarial LLM Verification, Source-Trace Graph Rendering & Quota Guardrails |
| [ADR 0012](./adr/0012-enterprise-adapters-reporters-and-ci-init.md) | External Gitleaks & Bandit Adapters, Multi-Format Reporters & Forgejo-First CI Scaffolding |

## Implementation Roadmap

- [`docs/maps/kaira-audit.md`](./maps/kaira-audit.md) — v1 Vertical implementation slices (Slices 1–7) and locked design decisions.
- [`docs/maps/kaira-audit-v2.md`](./maps/kaira-audit-v2.md) — v2 Horizon Map, locked decisions (ADRs 0009–0012), and vertical implementation slices (`v2.1`–`v2.4`).
