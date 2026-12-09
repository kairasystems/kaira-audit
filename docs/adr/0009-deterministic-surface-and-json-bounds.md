# ADR-0009: Deterministic Unicode, Agent-Surface & PII/SPDX Hygiene Scanners and Pre-Parse JSON Bounds

- **Status:** Accepted
- **Date:** 2026-12-08
- **Related:** [Decide Deterministic Security Surface Expansion & Pre-Parse JSON Bounds](../../docs/maps/kaira-audit-v2/decide-deterministic-surface-and-bounds.md), [ADR 0002: Scanner Adapter Seam & Execution Profiles](0002-scanner-adapter-seam.md), [ADR 0003: Secret-Safe Redaction, Evidence-Only Schema & Baseline Ratcheting](0003-secret-safe-ratcheting.md), [GLOSSARY.md](../../GLOSSARY.md)

## Context
Kaira Audit v1 scans source ASTs, working-tree credentials, `floor-guard` quality invariants, and Git history, but leaves three deterministic blind spots exposed: (1) Trojan Source BiDi overrides (`CVE-2021-42574`), Unicode Tag prompt-injection blocks, and zero-width steganography; (2) executable/instruction-bearing AI agent and MCP configurations (`.mcp.json`, `SKILL.md`, `AGENTS.md`, IDE/agent directories, and hooks); and (3) evidence-only PII/SPDX compliance checks plus pre-parse JSON resource/control-character bounds on untrusted repository inputs.

## Decision
1. **Built-In `unicode-smuggle` Adapter (`fast` Profile, `<50 ms` Budget):**
   - Clean-room Node `>=18` ESM scanner in `src/engine/adapters/unicode-smuggle.mjs` registered in the `fast` profile (no external binaries or runtime dependencies).
   - **High-severity findings (`level: "error"`):** BiDi directional overrides (`CVE-2021-42574`: `U+061C`, `U+200E–U+200F`, `U+202A–U+202E`, `U+2066–U+2069`) and Unicode Tag blocks (`U+E0000–U+E007F` hidden ASCII prompt injection) across source files, configs, Markdown, and agent skills.
   - **Medium-severity findings (`level: "warning"`):** zero-width steganography (`U+034F`, `U+180E`, `U+200B–U+200D`, `U+2060`, mid-file `U+FEFF`) and invisible math/layout operators (`U+2061–U+2064`) in code, configs, and agent artifacts (with contextual dampening in localized natural-language documentation).
   - **Safe diagnostic rendering:** never emit raw invisible or directional code points in SARIF messages or `region.snippet`; escape every flagged code point to printable ASCII `\uXXXX` / `\u{XXXXX}` notation.
2. **Built-In `agent-surface` Adapter (`fast` Profile):**
   - Clean-room static zero-execution scanner in `src/engine/adapters/agent-surface.mjs` targeting `.mcp.json`, `mcp.json`, `**/SKILL.md`, `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.claude/**`, `.gemini/**`, `.cursor/**`, `.github/copilot*`, plugin manifests, and agent/Git hook definitions.
   - **Rules:** shell-executing MCP arguments (`sh -c`, `cmd /c`, `powershell -Command`), prompt-injection override directives, and suspicious exfiltration URLs emit `level: "error"`; unpinned `npx -y` / unauthenticated remote HTTP MCP endpoints (escalating to `error` when paired with ambient credential env forwarders) and wildcard/root filesystem or shell permissions emit `level: "warning"`.
   - Emits an `ai-agent` surface cue so downstream coverage ledgers and attack-pack routers include `AI-AND-LLM` checks automatically.
3. **Built-In `hygiene-compliance` Adapter (`deep` Profile Default, Opt-In via `--with hygiene-compliance`):**
   - Implements evidence-only PII detection and SPDX/notice hygiene checks in `src/engine/adapters/hygiene-compliance.mjs`.
   - **New `category: "pii"` contract:** detects personal emails (excluding standard placeholder domains and noreply addresses), IBANs (validated with mod-97 checksum), SSN/national-ID patterns, and payment-card candidates (Luhn validated). Forces `snippet: null`, deterministic redacted message templates, and `assertSecretSafePayload` leak-guard verification just like `category: "secret"`, while permitting `.kaira-audit.baseline.json` ratcheting (preserving ADR 0003's strict ban on silently baselining unwaived `in_head: true` `category: "secret"` credentials).
   - **SPDX & Attribution Hygiene (`level: "warning"`):** verifies presence of valid SPDX `license` metadata in manifests and consistency of root `LICENSE` / `THIRD_PARTY_NOTICES.md`.
4. **Hardened Pre-Parse JSON & Diagnostic Safety Bounds (`src/engine/json-safety.mjs`):**
   - Enforces fatal UTF-8 decoding (`new TextDecoder('utf-8', { fatal: true })`) and a single-pass character-stream preflight before `JSON.parse` across `config.mjs`, `ratchet.mjs`, `bundle.mjs`, `viewer/server.mjs`, and JSON-consuming external adapters:
     - `maxInputBytes`: `5 MiB` for configs/baselines/waivers/ledgers, `50 MiB` for SARIF/graph artifacts.
     - Structural limits: `maxDepth: 64`, `maxCollectionItems: 10000`, `maxObjectFields: 2000`, `maxPreflightValues: 500000`.
   - Rejects Windows reserved device identifiers (`CON`, `PRN`, `AUX`, `NUL`, `CLOCK$`, `COM1–9`, `LPT1–9`) in agent/artifact/path identifiers and escapes Unicode control, surrogate, line/paragraph separator, and default-ignorable code points in all emitted error and diagnostic strings.

## Considered Options
- **External Python/CLI Wrappers for Unicode & Agent Scanning:** Rejected because it breaks Kaira Audit's zero-runtime-dependency `fast` scan invariant and prevents deterministic `<50 ms` execution on clean Node `>=18` environments.
- **Running `hygiene-compliance` Inside `fast` and Blocking `in_head` PII Baselining:** Rejected to keep `fast` low-noise on repositories containing legitimate maintainer emails or synthetic test fixtures, while keeping live credential policy strictly scoped to `category: "secret"`.
- **Post-`JSON.parse` Schema Validation Alone:** Rejected because `JSON.parse` executes before post-parse checks, exposing the process to oversized payloads, extreme nesting depth, and unescaped control characters inside parser diagnostics.

## Consequences
- **Zero-install coverage of modern AI & supply-chain surfaces:** `kaira-audit scan` (`fast`) catches Unicode smuggling and risky MCP/skill configs out of the box in milliseconds.
- **Consistent zero-raw-character hygiene:** PII findings share `redaction.mjs`'s fail-closed leak guard without conflating maintainer emails with rotated live secrets.
- **Hardened untrusted-repo parsing:** All JSON readers share one bounded preflight and control-character-escaped diagnostic seam.
