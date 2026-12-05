# Decide Secret-Safe Redaction & Baseline Ratcheting Semantics

- **Type:** `grill` (HITL)
- **Status:** Ready

## Sharp Question
What mechanical invariants guarantee zero secret leakage across SARIF outputs, baselines, and localhost UI views, and how do finding fingerprints, baseline ratcheting, and CI exit codes behave?

## Decisions To Lock
- Hard redaction boundary: which SARIF fields are stripped/scrubbed (`region.snippet`, `contextRegion`, `message.text`, raw regex captures) for secret-class rules before disk write.
- Evidence-only schema for secret findings (`file`, `line`, `blob_oid`/`commit_sha`, `rule_id`, `in_head`, non-secret structural metadata).
- Stable `partialFingerprints` algorithm resilient to line shifts without hashing raw secrets unsalted or storing secret substrings.
- Baseline file format, ratchet modes (`--baseline`, `--update-baseline`, `--fail-on`), suppression/waiver syntax with mandatory expiry, and CLI exit code contract.
- Records ADR `docs/adr/0003-secret-safe-ratcheting.md`.
