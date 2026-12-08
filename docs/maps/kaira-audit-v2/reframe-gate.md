# Stage 1 Reframe Gate & Scope Locks (Kaira Audit v2)

- **Type:** `reframe` (HITL)
- **Status:** Decided (2026-12-08)

## Locked Product Shape & Boundaries (1A)
1. **Product Shape — Shape A: Coverage-Led Deterministic Audit Workbench**
   - Stateless Node `>=18` ESM CLI (`0` runtime dependencies, `0` shell/`eval`/`vm.Script`) plus strictly read-only loopback (`127.0.0.1`) viewer.
   - Rejects **Shape B (Dynamic Sandbox Harness)** requiring OS-enforced build/fuzzer execution and **Shape C (Stateful Posture Service)** requiring hosted databases or webhook daemons.
2. **Additive 4-File Audit Bundle Contract**
   - `.kaira-audit/` retains `manifest.json`, `findings.sarif.json`, and `graph.json`, and adds `coverage-ledger.json` (`manifest.artifacts.coverageLedger` optional so legacy 3-file v1 bundles continue loading cleanly in `kaira-audit view`).
3. **CLI Surface & Scope**
   - Full `v2.1–v2.4` scope locked: adds `kaira-audit ci init` and `kaira-audit scan --format sarif|json|markdown|junit` (`--report-out <path>`).
4. **Git Remote & Privacy Rule**
   - `origin` (Forgejo) is the primary development platform; `github` is a manual-approval release mirror only (never pushed automatically). Zero private Tailscale IPs or internal URLs in tracked files.

## Verified Domain Vocabulary (Carryover vs. Analogies That Break)
1. **Coverage Ledger (`cloudflare/security-audit-skill`, MIT):** *Carries over:* machine-validated `surface × trust_boundary × attack_class` matrix with explicit states (`planned`, `covered`, `candidate`, `blocked`, `not_applicable`, `out_of_scope`) preventing implied completeness. *Breaks:* upstream assumes multi-wave LLM agent runs (`wave`, `agent_id`); Kaira Audit derives units deterministically from `graph-ast` + `Repo Archetype` even in zero-LLM `fast` runs.
2. **Adversarial 3-Verdict Verification (`cloudflare/security-audit-skill`, MIT):** *Carries over:* fresh-context Independent Verifier (`verifier !== hunter`), closed verdicts (`confirmed`, `needs_validation`, `rejected`), and required `entrypoint -> propagation -> sink` trace + `conditions`. *Breaks:* SARIF v2.1.0 lacks a native 3-state verdict; mapped to SARIF `codeFlows` + `properties.kaira.{verdict, trace, conditions}` inside ADR 0007's empty-`--cwd` isolated runner.
3. **Agent Attack Surface (`NVIDIA/SkillEvaluator`, clean-room Node ESM):** *Carries over:* auditing `.mcp.json`, `SKILL.md`, `AGENTS.md`, `.claude/`, `.gemini/`, `.cursor/`, `.github/copilot*`, and hooks for unpinned `npx -y` / remote MCPs, `sh -c`, broad permissions, prompt injections, and exfiltration URLs. *Breaks:* `graph-ast` only builds code ASTs; requires a dedicated deterministic parser routed to `AI-AND-LLM`.
4. **Unicode Smuggling & Trojan Source (`NVIDIA/SkillEvaluator`, clean-room Node ESM):** *Carries over:* detecting BiDi overrides (`CVE-2021-42574`), Unicode Tags (`U+E0000–U+E007F`), zero-width chars, and invisible operators. *Breaks:* raw SARIF snippets would leak invisible code points into terminals and the UI; diagnostics and snippets must escape control/invisible code points to `\uXXXX` / `\u{XXXXX}`.
5. **Evidence-Only PII & Pre-Parse JSON Bounds:** *Carries over:* zero-raw-character PII reporting + pre-parse `MAX_INPUT_BYTES` / `nestingDepth` / Windows reserved device-name guards. *Breaks:* `ratchet.mjs` blocks baselining live `in_head: true` secrets; PII uses `category: "pii"` with the same `snippet: null` leak guard while permitting `.kaira-audit.baseline.json` ratcheting.

## Destination
Extend `kaira-audit` v2 with deterministic Unicode, agent-surface, and PII/SPDX hygiene scanners, hardened pre-parse JSON safety bounds, a graph-derived `coverage-ledger.json` (+ Viewer Coverage Panel), a bounded two-stage `Hunter -> Verifier` LLM pipeline (`entrypoint -> sink` graph traces), `gitleaks`/`bandit` adapters, and Forgejo/GitHub CI scaffolding while preserving every v1 standing invariant.

## Out of Scope
- Python runtime dependencies, Postgres/vector databases, or Dockerized live-agent benchmark harnesses.
- Unsandboxed execution of target-controlled builds, tests, browsers, or fuzzers.
- Multi-tenant SaaS, hosted remote viewer, or unapproved auto-patching.
- Automated pushes to the `github` release mirror without explicit user approval.
