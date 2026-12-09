# ADR-0003: Secret-Safe Redaction, Evidence-Only Schema & Baseline Ratcheting

- **Status:** Accepted
- **Date:** 2026-12-07
- **Related:** [Decide Secret-Safe Redaction & Baseline Ratcheting Semantics](../../docs/maps/kaira-audit/decide-secret-safe-ratcheting.md), [ADR 0002: Scanner Adapter Seam & Execution Profiles](0002-scanner-adapter-seam.md), [GLOSSARY.md](../../GLOSSARY.md)

## Context
Kaira Audit emits SARIF v2.1.0 bundles, committed baselines, and localhost viewer payloads across heterogeneous built-in and external scanners. Upstream CodeFlow persisted raw matched secret lines (`code: line.trim().substring(0, 80)`), and naive baseline hashing risks leaking credentials via unsalted hashes or causing false regressions on line shifts.

## Decision
1. **Tiered Evidence-Only Redaction + Global Defense-in-Depth Scrubbing + Pre-Write Leak Guard:**
   - **Secret-class findings** (`kaira.category === "secret"`, secret rules, or hits flagged by the central secret detector in `runner.mjs`): hard-strip `region.snippet`, `contextRegion`, `codeFlows` snippets, `fixes`, `relatedLocations[].physicalLocation.region.snippet`, and raw regex captures; replace `message.text` with a fixed deterministic template (e.g., `"Potential <ruleName> detected in <uri>:<startLine> (content redacted)"` or the commit/blob variant for Git history).
   - **Non-secret findings:** retain bounded single-line `region.snippet` (capped at 160 chars) and `message.text` so the read-only localhost viewer keeps triage context without reading repository files, while running a recursive central secret scrubber over every emitted SARIF result, notification, and manifest string field (replacing accidental secret patterns or high-entropy credential assignments with `[REDACTED:<patternId>]`).
   - **Fail-closed pre-write leak guard:** before writing `findings.sarif.json`, `graph.json`, `manifest.json`, or `.kaira-audit.baseline.json`, assert no secret-class finding retains snippets or raw captures; if tripped, abort immediately with exit code `2` and write nothing.
2. **Evidence-Only Schema for Secret Findings (Zero Secret Characters):**
   - Store only location, provenance, and non-sensitive structural metadata: `file` (POSIX repo-relative `artifactLocation.uri`), `line` (`region.startLine`, optional `startColumn`), `rule_id` (`ruleId`), `in_head` (`boolean`), `blob_oid` (`string | null`), `commit_sha` (`string | null`), `enclosingSymbol` (`string | null`), and non-secret `assignmentLhs` identifier (only when matching `/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/`).
   - Explicitly forbid prefix/suffix secret previews (e.g., `sk_l...9a2f`) or raw capture fragments anywhere on disk or in UI payloads.
3. **Line-Shift-Resilient Structural Fingerprints (`partialFingerprints['kaira/v1']`):**
   - Compute `kaira/v1 = SHA-256(toolId + "\0" + ruleId + "\0" + normalizedUri + "\0" + enclosingSymbolOrFileScope + "\0" + structuralAnchor)` with zero raw secret bytes ever entering the hash:
     - **Working-tree secret findings:** `structuralAnchor` = safe `assignmentLhs` (or `""`) + occurrence index within `enclosingSymbol` (or file scope). Omit `primaryLocationLineHash`.
     - **Git-history secret findings:** `SHA-256(toolId + "\0" + ruleId + "\0" + normalizedUri + "\0" + blob_oid + "\0" + occurrenceIndexInBlob)` (commits/blobs are immutable).
     - **Non-secret findings:** `structuralAnchor` = whitespace-normalized finding line + occurrence index within `enclosingSymbol` (survives line shifts above the finding).
4. **Dedicated Slim Baseline (Shape 1), Auto-Load, and Strict Ratchet-Down:**
   - Canonical committed baseline file: `.kaira-audit.baseline.json` (deterministically sorted minimal JSON containing `schemaVersion`, `generatedAt`, and `entries: [{ fingerprint, toolId, ruleId, uri, level }]` — zero snippets or graph payloads).
   - `kaira-audit scan` auto-loads `.kaira-audit.baseline.json` when present at repo root (`--baseline <path>` overrides and accepts either `.kaira-audit.baseline.json` or a prior `findings.sarif.json`; `--no-baseline` disables baseline comparison). Explicit missing or corrupt baseline/waiver JSON fails closed with exit code `2`.
   - Matched findings are annotated with SARIF `baselineState` (`"unchanged" | "new" | "updated"`).
   - `--update-baseline` enforces strict ratchet-down: rewrites `.kaira-audit.baseline.json` with only currently active baselineable findings (auto-pruning fixed/absent findings).
   - **Live working-tree secrets (`in_head: true`) cannot be silently baselined:** `--update-baseline` excludes unwaived `in_head: true` secrets and exits `1` if any remain so they must be fixed or explicitly time-boxed via waiver. Historical-only secrets (`in_head: false`) may enter the baseline.
5. **Central Expiring Waivers (`.kaira-audit.waivers.json`) & CLI Policy / Exit Codes:**
   - Waivers live exclusively in `.kaira-audit.waivers.json` (isolated for CODEOWNERS review; no inline `// kaira-ignore` source comments in v1).
   - Every waiver requires `reason` (non-empty), `owner` (non-empty), `expires` (mandatory ISO `YYYY-MM-DD`, no permanent waivers), and target: exact `fingerprint` (mandatory for all secret-class findings — never wildcard-waive secrets), or optional `ruleId` + `uri` glob for non-secret rules only.
   - Active waivers map to SARIF `result.suppressions[]` (`kind: "external"`, `status: "accepted"`, `justification`, `properties.kaira.{owner,expires}`). Expired waivers (`expires < today` UTC) fail closed: the finding resurfaces as active and CI fails with exit code `1`.
   - `--fail-on <level>` defaults to `error` (`error | warning | note | none`); `llm` profile findings remain non-blocking per ADR 0002.
   - Process exit codes (consistent with ADR 0002): `0` = pass; `1` = policy failure (active/new unsuppressed finding >= `--fail-on`, unwaived `in_head: true` secret, or expired waiver); `2` = tooling/config error (required adapter missing/failed/timed out, corrupt/missing explicit baseline or waiver file, or pre-write leak guard violation).

## Considered Options
- **Zero Snippets Globally:** Rejected because ADR 0001 prohibits the localhost viewer from reading repo files; scrubbing short non-secret snippets preserves triage usability without risking secret leaks.
- **Keyed HMAC-SHA256 Fingerprints / Location-Only Fingerprints:** Rejected because HMAC requires CI key distribution and breaks on rotation, while location-only fingerprints break on every line insertion above a finding.
- **Raw `findings.sarif.json` as Committed Baseline (Shape 2):** Rejected because timestamps, invocations, and line shifts create noisy PR diffs and frequent Git merge conflicts.
- **Inline Expiring Comments & Baselining Live Secrets:** Rejected because inline pragmas fragment auditability across 18 languages and undermine `floor-guard` discipline, while silently baselining active `in_head` secrets normalizes unrotated credentials in HEAD.

## Consequences
- **Zero secret leakage:** No raw secret bytes, prefixes, or unsalted secret hashes can reach disk or the localhost UI; baselines and waivers are safe to commit publicly.
- **Auditable exceptions:** Security waivers live in one CODEOWNERS-reviewable file with mandatory expiration.
- **Active remediation for live secrets:** Credentials present in HEAD always require removal or an audited, time-boxed waiver.
