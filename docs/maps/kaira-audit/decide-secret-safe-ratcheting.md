# Decide Secret-Safe Redaction & Baseline Ratcheting Semantics

- **Type:** `grill` + Stage 3 Dual-Shape Check (HITL)
- **Status:** Decided (2026-12-07)
- **Recorded In:** [ADR 0003: Secret-Safe Redaction, Evidence-Only Schema & Baseline Ratcheting](../../adr/0003-secret-safe-ratcheting.md), [GLOSSARY.md](../../../GLOSSARY.md)

## Sharp Question
What mechanical invariants guarantee zero secret leakage across SARIF outputs, baselines, and localhost UI views, and how do finding fingerprints, baseline ratcheting, and CI exit codes behave?

## Locked Decisions
1. **Redaction Boundary & Pre-Write Leak Guard:**
   - Tiered evidence-only redaction in `runner.mjs`: secret-class findings hard-strip `region.snippet`, `contextRegion`, `codeFlows` snippets, `fixes`, `relatedLocations` snippets, and raw captures, replacing `message.text` with a fixed template.
   - Non-secret findings retain bounded single-line snippets (160 chars) and messages scrubbed recursively by a central defense-in-depth secret filter (`[REDACTED:<patternId>]`).
   - Fail-closed pre-write leak guard aborts with exit `2` (writing nothing) if any secret-class finding retains snippets or raw captures.
2. **Evidence-Only Secret Schema (Zero Secret Characters):**
   - Records `file`, `line`, `rule_id`, `in_head`, `blob_oid`, `commit_sha`, `enclosingSymbol`, and safe non-secret `assignmentLhs` identifier; forbids prefix/suffix secret previews everywhere.
3. **Line-Shift-Resilient Structural Fingerprints (`partialFingerprints['kaira/v1']`):**
   - Zero secret bytes ever enter the hash: working-tree secrets hash `toolId + ruleId + uri + enclosingSymbol + assignmentLhs + occurrenceIndex` (omitting `primaryLocationLineHash`); Git-history secrets hash `toolId + ruleId + uri + blob_oid + occurrenceIndexInBlob`; non-secrets hash `toolId + ruleId + uri + enclosingSymbol + normalizedLine + occurrenceIndex`.
4. **Slim Committed Baseline (Stage 3 Dual-Shape — Shape 1) & Ratchet-Down:**
   - Canonical `.kaira-audit.baseline.json` (deterministically sorted minimal JSON; auto-loaded if present; `--baseline <path>` also accepts prior `findings.sarif.json`; `--no-baseline` disables).
   - `--update-baseline` enforces strict ratchet-down (auto-prunes fixed findings) and refuses to baseline unwaived live `in_head: true` secrets (exits `1` if any remain; `in_head: false` historical secrets are baselineable).
5. **Central Expiring Waivers & CLI Policy / Exit Codes:**
   - Dedicated `.kaira-audit.waivers.json` (CODEOWNERS-friendly, no inline source comments) requiring `reason`, `owner`, mandatory ISO `expires` (`YYYY-MM-DD`), and exact `fingerprint` for secrets (optional `ruleId + uri` glob for non-secrets only).
   - `--fail-on` defaults to `error` (`llm` stays non-blocking); exit codes `0` = pass, `1` = policy failure / unwaived `in_head` secret / expired waiver, `2` = tool/config/pre-write-guard error.
   - Added **Waiver** to [GLOSSARY.md](../../../GLOSSARY.md) and recorded [docs/adr/0003-secret-safe-ratcheting.md](../../adr/0003-secret-safe-ratcheting.md).
