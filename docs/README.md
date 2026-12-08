# Kaira Audit Documentation

Architecture decisions, domain vocabulary, enforced quality constraints, and implementation history for **Kaira Audit** (`@kairasystems/kaira-audit`).

## Core References

| Document | Purpose |
| --- | --- |
| [`README.md`](../README.md) | Quick start, CLI commands, profiles, scanner adapters, configuration, and workbench views |
| [`GLOSSARY.md`](../GLOSSARY.md) | Shared domain language and core invariants |
| [`CONSTRAINTS.md`](../CONSTRAINTS.md) | Enforced engineering quality bar, static security gates, and measured ratchets |
| [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) | Upstream MIT attribution and vendored offline asset notices |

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

## Implementation Roadmap

- [`docs/maps/kaira-audit.md`](./maps/kaira-audit.md) — Vertical implementation slices (Slices 1–7) and locked design decisions.
