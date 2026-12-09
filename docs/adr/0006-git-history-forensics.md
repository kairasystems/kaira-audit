# ADR-0006: Git-History Forensics Scope, Streaming Bounds & Attribution

- **Status:** Accepted
- **Date:** 2026-12-07
- **Related:** [Decide Git-History Forensics Scope & Performance Bounds](../../docs/maps/kaira-audit/decide-git-history-forensics.md), [ADR 0002: Scanner Adapter Seam & Execution Profiles](0002-scanner-adapter-seam.md), [ADR 0003: Secret-Safe Redaction, Evidence-Only Schema & Baseline Ratcheting](0003-secret-safe-ratcheting.md), [ADR 0004: Blast-Radius Priority Scoring & Noise Suppression Rules](0004-blast-radius-scoring.md), [GLOSSARY.md](../../GLOSSARY.md)

## Context
The built-in `git-forensics` adapter (`src/engine/adapters/git-forensics.mjs`, executed in the `forensics` profile or via `--with git-forensics`) must scan Git history for leaked credentials and binary/packfile bloat on arbitrarily large or untrusted repositories without exhausting memory, breaching ADR 0002's `120s` adapter timeout, executing repo-local Git hooks/drivers, or leaking secret bytes on disk (ADR 0003).

## Decision
1. **Unique-Blob Metadata Walk + Hardened Streaming `cat-file --batch` Pipeline (Shape 1):**
   - **Stage A (`HEAD` index):** run `git ls-tree -r -l -z HEAD` to index `HEAD` tree `blob_oid`s and paths.
   - **Stage B (bounded history walk):** stream `git log --raw --no-abbrev --no-renames --no-textconv --no-ext-diff -z --format="COMMIT%x00%H%x00%ct"` over the target ref scope, collecting unique `blob_oid`s paired with their earliest introducing `commit_sha` in the traversed window, latest path, and commit occurrence count.
   - **Stage C (size & bloat pass):** pipe unique `blob_oid`s into one streaming `git cat-file --batch-check="%(objectname) %(objecttype) %(objectsize)"` process to detect oversized/binary bloat without reading blob bodies into memory and filter out blobs `> maxBlobBytes` from secret scanning.
   - **Stage D (secret scan pass):** stream only eligible blobs (`<= maxBlobBytes`) through one backpressured `git cat-file --batch` process, skipping binary blobs (NUL byte in first 8 KiB) and Git LFS pointer files (`version https://git-lfs.github.com/spec/v1`), scanning each unique text blob at most once.
   - **Hardened zero-shell streaming execution:** `src/engine/runner.mjs` exposes a shared `spawn(..., { shell: false })` streaming helper (extending ADR 0002's zero-shell & scrubbed-env contract) that always passes `-c core.fsmonitor=false -c core.pager=cat -c core.quotePath=false --no-pager --no-optional-locks` with `GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0`, and `LC_ALL=C` so malicious `.git/config` hooks, fsmonitor helpers, pagers, or textconv/ext-diff drivers can never execute on untrusted repos.
2. **Default Traversal Bounds, Shallow-Clone & Truncation Policy:**
   - **Defaults:** `HEAD` ancestry only (`allRefs: false`), `maxCommits: 1000`, `maxBlobs: 10000`, `maxBlobBytes: 524288` (`512 KiB`), and `softTimeoutMs: 90000` (`90s` soft cutoff inside ADR 0002's `120s` hard timeout so partial results flush deterministically).
   - **Overrides:** declarative `.kaira-audit.json` under `forensics: { maxCommits, maxBlobs, maxBlobBytes, softTimeoutMs, allRefs, bloatWarnBytes, bloatErrorBytes, packWarnBytes }` plus CLI flags `--max-commits <N>` (`0` = unlimited) and `--all-refs`.
   - **Shallow clones & truncation:** when `git rev-parse --is-shallow-repository` returns `true` or any bound (`maxCommits`, `maxBlobs`, `softTimeoutMs`) is reached, emit all partial findings collected plus a SARIF `invocations[].toolExecutionNotifications` entry (`level: "warning"`) and set `partialHistory: true` in bundle `manifest.json`. Never silently claim completeness and never fail shallow CI checkouts with exit `2`.
   - **Non-Git directory or missing `git` binary:** emit a SARIF `toolExecutionNotifications` entry (`level: "note"`) and skip gracefully unless `--require git-forensics` is set (exit `2`, per ADR 0002).
3. **`in_head` Attribution, Ephemeral Deduplication & Single-Owner Split:**
   - **Ephemeral RAM-only per-run HMAC:** scan `HEAD` tree text blobs first to build an in-memory `Set` of HMAC-SHA256 digests keyed with a fresh `crypto.randomBytes(32)` per-run key (strictly RAM-only; discarded on adapter exit; zero secret bytes or digests ever persisted to disk, logs, SARIF, or baselines per ADR 0003).
   - Historical matches whose ephemeral HMAC appears in `HEAD` are attributed `in_head: true` even if surrounding lines changed in later commits (`blob_oid` differs); all other historical matches are attributed `in_head: false` (`graphMapped: false`, `blastScore: 0` per ADR 0004).
   - Deduplicate repeated commits per `blob_oid` (scanned once) and collapse multiple historical blobs containing the same credential on the same `(ruleId, path)` to the **earliest introducing `commit_sha`** in the window (recording `occurrencesInHistory` in `properties.kaira` and using that blob's `blob_oid` for the ADR 0003 `kaira/v1` fingerprint).
   - **Single-owner split with `fast` working-tree scan:** the working-tree secret scanner (`fast`) owns live working-tree secrets (`in_head: true`, `graphMapped: true`, `enclosingSymbol`, `assignmentLhs`), while `git-forensics` owns historical-only secrets (`in_head: false`) and binary/packfile bloat — suppressing `in_head: true` secret findings whenever working-tree secret scanning is active to prevent duplicate live-secret entries. If working-tree secret scanning is explicitly skipped (`--skip`), `git-forensics` automatically emits `in_head: true` `HEAD` secrets so coverage stays intact.
   - **SARIF `level` for historical secrets:** `in_head: false` secrets emit `level: "error"` so newly discovered historical leaks fail `--profile forensics` CI (exit `1`) until rotated and either rewritten out of history or explicitly baselined via `--update-baseline` (ADR 0003).
4. **Binary-Bloat & Packfile Detection Thresholds and SARIF `level` Mapping:**
   - **Tracked blob size rules** (evaluated across `HEAD` and unique historical blobs via `cat-file --batch-check`, ignoring Git LFS pointers, tagged `binary` via NUL-byte or known binary/archive/media/DB extension set, deduplicated by `blob_oid`, baselineable via `.kaira-audit.baseline.json`):
     - `>= 1 MiB` (`1048576` B) and `< 10 MiB` → `level: "warning"` (surfaces vendored assets such as 1–5 MiB `.wasm`/image files without breaking default `--fail-on error` CI).
     - `>= 10 MiB` (`10485760` B) → `level: "error"` (blocks accidental repo-wreckers such as archives, SQL dumps, media, or model weights).
     - Historical deleted blobs record `in_head: false`, `graphMapped: false`, earliest introducing `commit_sha`, and `blob_oid`.
   - **Packfile / `.git` object store health** (`git count-objects -v` + scanned blob size totals):
     - Emit `level: "warning"` if total `.git` object store (`size + size-pack`) `>= 100 MiB` (`packWarnBytes`) or if deleted historical blobs account for `>= 50%` of scanned blob bytes (gated on total scanned blob size `>= 10 MiB` to avoid noise on tiny repositories).

## Considered Options
- **Unified Patch Diff Streaming (`git log -p`, Shape 2):** Rejected because `git log -p` re-scans identical blobs across merges/cherry-picks, incurs higher Git diff CPU overhead, and requires a separate pass anyway to obtain immutable `blob_oid`s (ADR 0003) and binary byte sizes.
- **All Local Refs (`--all`) / Fail-Closed Shallow Clones by Default:** Rejected because multi-branch local refs make scans non-deterministic across developer machines, and failing closed on shallow clones breaks default depth-1 CI checkouts.
- **Strict `blob_oid ∈ HEAD` Without Ephemeral Value Tracking:** Rejected because editing any unrelated line in a file with a live secret changes `blob_oid`, misclassifying older blobs as `in_head: false` and emitting duplicate historical findings per edit.
- **Warning-Only Bloat or `>= 5 MiB` Strict Binary-Extension Error Gate:** Rejected because warning-only never blocks accidental 50 MiB archives/DB dumps in CI, while a `>= 5 MiB` binary gate creates unnecessary friction for legitimate 1–5 MiB vendored `.wasm`/media assets.

## Consequences
- **Bounded memory & predictable latency:** Each unique blob is inspected at most once via backpressured streams, oversized/binary bodies are never loaded into RAM, and the `90s` soft cutoff emits partial findings cleanly before the `120s` hard timeout.
- **Safe on untrusted repositories:** Hardened zero-shell `git` plumbing invocations block repo-local `.git/config` hook, fsmonitor, pager, and diff-driver execution.
- **Zero duplicate live secrets & accurate `in_head` semantics:** Clear ownership split with `fast` working-tree secret scanning plus RAM-only ephemeral HMAC matching guarantees accurate `in_head` classification without ever persisting secret bytes or digests.
