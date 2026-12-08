# Decide Deterministic Security Surface Expansion & Pre-Parse JSON Bounds

- **Type:** `grill` + Stage 3 Dual-Shape Check (HITL)
- **Status:** Decided (2026-12-08)
- **Recorded In:** [ADR 0009: Deterministic Unicode, Agent-Surface & PII/SPDX Hygiene Scanners and Pre-Parse JSON Bounds](../../adr/0009-deterministic-surface-and-json-bounds.md), [GLOSSARY.md](../../../GLOSSARY.md)

## Sharp Question
How should Kaira Audit v2 expand deterministic static coverage for Unicode smuggling, AI agent/MCP surfaces, and PII/SPDX hygiene while hardening JSON parsing and diagnostics against untrusted repositories?

## Stage 3 Dual-Shape Check
- **Shape 1 (Chosen — 2A): In-Process Zero-Dep Built-In ESM Scanners + Character-Stream Pre-Parse `json-safety.mjs` Gate**
  - `unicode-smuggle` and `agent-surface` run directly in Node `>=18` ESM inside `fast` (`<50 ms` budget); `hygiene-compliance` runs by default in `deep` (or via `--with hygiene-compliance`); one shared `src/engine/json-safety.mjs` preflight gate protects every JSON boundary before `JSON.parse`.
- **Shape 2 (Rejected): External Python/CLI Wrappers + Post-`JSON.parse` Schema Validation**
  - Rejected because external wrappers violate zero-dependency out-of-the-box `fast` scanning, and post-parse checks cannot prevent pathological JSON nesting/size spikes or unescaped control-character injection in parser error messages.

## Locked Decisions
1. **`unicode-smuggle` in `fast` (`<50 ms`):** BiDi directional overrides (`CVE-2021-42574`) and Unicode Tags (`U+E0000–U+E007F`) emit `error`; zero-width steganography and invisible math/layout operators emit `warning` (with contextual dampening in localized prose docs); every emitted snippet/diagnostic escapes unsafe code points as `\uXXXX` / `\u{XXXXX}`.
2. **`agent-surface` in `fast`:** Static zero-execution scanner over `.mcp.json`, `mcp.json`, `SKILL.md`, `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.claude/`, `.gemini/`, `.cursor/`, `.github/copilot*`, plugin manifests, and hooks; flags shell-executing MCP args, unpinned `npx -y` / remote MCP servers, prompt-injection overrides, exfiltration URLs, and over-broad permissions; emits `ai-agent` surface cues for coverage routing.
3. **`hygiene-compliance` in `deep`:** Introduces `category: "pii"` (zero raw bytes, `snippet: null`, `assertSecretSafePayload` protected, eligible for `.kaira-audit.baseline.json` ratcheting) plus SPDX `license` / `LICENSE` / `THIRD_PARTY_NOTICES.md` checks (`warning`).
4. **Hardened JSON & Diagnostic Bounds (`src/engine/json-safety.mjs`):** Fatal UTF-8 decode, pre-parse character-stream caps (`maxInputBytes`, `maxDepth: 64`, `maxCollectionItems`, `maxObjectFields`, `maxPreflightValues`), Windows reserved device-name guards, and diagnostic control-character escaping across `config.mjs`, `ratchet.mjs`, `bundle.mjs`, `viewer/server.mjs`, and adapter normalizers.
