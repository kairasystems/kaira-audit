# Kaira Audit Domain Glossary

Shared domain language for Kaira Audit. Terms here describe concepts and invariants independent of implementation details.

- **Audit Run**: A single deterministic execution of Kaira Audit against a target repository under a chosen execution profile, producing one immutable Audit Bundle.
- **Audit Bundle**: The self-contained, immutable snapshot emitted by an Audit Run, pairing standardized security/quality findings with structural repository topology and run metadata.
- **Evidence-Only Finding**: A reported issue that records location, rule identity, provenance, and non-sensitive context, while guaranteeing that raw secret values or sensitive source lines are never persisted or displayed.
- **Blast-Radius Priority**: A ranking signal combining a finding's intrinsic severity with the structural reach of the affected file in the repository's dependency graph; it indicates potential structural impact rather than proven runtime exploitability.
- **Baseline Ratchet**: Differential auditing against a prior reference run that separates newly introduced findings from pre-existing debt, allowing teams to block regressions without hiding legacy issues.
- **Waiver**: A time-bounded, owner-attributed exception with a stated justification that temporarily suppresses a specific finding until its mandatory expiry date, after which the finding automatically reactivates.
- **Scanner Adapter**: A uniform boundary that normalizes an external or built-in analysis tool's results into standardized findings under a consistent profile and failure policy.
- **Execution Profile**: A named tier of analysis scope and latency budget (such as fast baseline, deep analysis, history forensics, or opt-in LLM review) that selects which Scanner Adapters participate in an Audit Run.
- **Viewer Session**: A strictly read-only, loopback-only local inspection session that renders a single Audit Bundle without accessing raw repository source files.
- **Repo Archetype**: One or more structural classifications detected for a repository or monorepo package (such as CLI tool, web frontend, backend service, or library) that calibrate noise suppression rules and entrypoint exposure cues without altering intrinsic finding severity.
- **Advisory Finding**: A non-blocking, model-generated finding that augments deterministic scanners with cross-cutting rationale and confidence metadata while never failing CI policy gates or entering the committed baseline.
