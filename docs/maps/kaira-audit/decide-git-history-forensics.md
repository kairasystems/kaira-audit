# Decide Git-History Forensics Scope & Performance Bounds

- **Type:** `grill` + Stage 3 Dual-Shape Check (HITL)
- **Status:** Decided (2026-12-07)
- **Recorded In:** [ADR 0006: Git-History Forensics Scope, Streaming Bounds & Attribution](../../adr/0006-git-history-forensics.md)

## Sharp Question
How should the built-in `git-forensics` adapter bound commit/packfile scanning on large repositories, detect binary bloat, and classify `in_head` vs historical-only secret findings without timing out or blowing memory?

## Locked Decisions
1. **Unique-Blob Streaming Architecture (Stage 3 Dual-Shape — Shape 1):**
   - Pipeline: `git ls-tree -r -l -z HEAD` → bounded `git log --raw --no-abbrev --no-renames --no-textconv --no-ext-diff -z` → single `git cat-file --batch-check` (exact sizes & bloat without reading bodies) → single backpressured `git cat-file --batch` (skip NUL-byte binaries and Git LFS pointers; scan each unique text blob `<= 512 KiB` once).
   - Shared zero-shell `spawn(..., { shell: false })` streaming helper in `src/engine/runner.mjs` with hardened read-only flags (`-c core.fsmonitor=false -c core.pager=cat -c core.quotePath=false --no-pager --no-optional-locks`, `GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0`, `LC_ALL=C`) so untrusted `.git/config` hooks/drivers never execute.
2. **Default Bounds, Shallow-Clone & Truncation Policy:**
   - Defaults: `HEAD` ancestry, `maxCommits: 1000`, `maxBlobs: 10000`, `maxBlobBytes: 512 KiB`, `softTimeoutMs: 90s` (inside ADR 0002's `120s` hard timeout); overridable via `.kaira-audit.json` `forensics` config and `--max-commits` / `--all-refs`.
   - Shallow clones or hit bounds emit partial findings + SARIF `toolExecutionNotifications` (`level: "warning"`) + `manifest.json` `partialHistory: true` (never silent, never exit-2 on shallow CI checkouts).
   - Non-Git directories or missing `git` binary emit SARIF `toolExecutionNotifications` (`level: "note"`) and skip unless `--require git-forensics` (exit `2`).
3. **`in_head` Attribution, Deduplication & Ownership Split:**
   - Ephemeral RAM-only per-run `crypto.randomBytes(32)` HMAC-SHA256 against `HEAD` blobs (never persisted) accurately classifies `in_head: true` even after surrounding-line edits, deduplicates by `blob_oid`, and collapses repeated commits for the same `(ruleId, path)` secret to the earliest introducing `commit_sha`.
   - Single-owner split: `fast` working-tree scan owns live working-tree secrets; `git-forensics` owns `in_head: false` historical secrets (`level: "error"`, baselineable per ADR 0003) and binary/packfile bloat, falling back to emitting `in_head: true` `HEAD` secrets only if working-tree secret scanning is skipped.
4. **Binary-Bloat & Packfile Thresholds:**
   - Tracked blobs (excluding Git LFS pointers, deduplicated by `blob_oid`, baselineable): `>= 1 MiB` → `warning`, `>= 10 MiB` → `error`.
   - Packfile / object store (`git count-objects -v`): `warning` when total `.git` store `>= 100 MiB` or deleted historical blobs account for `>= 50%` of scanned blob bytes (gated on `>= 10 MiB` total).
   - Recorded in [docs/adr/0006-git-history-forensics.md](../../adr/0006-git-history-forensics.md); no new `GLOSSARY.md` terms required.
