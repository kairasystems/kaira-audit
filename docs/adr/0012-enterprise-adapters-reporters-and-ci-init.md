# ADR-0012: External Gitleaks & Bandit Adapters, Multi-Format Reporters & Forgejo-First CI Scaffolding

- **Status:** Accepted
- **Date:** 2026-12-08
- **Related:** [Decide External Gitleaks & Bandit Adapters, Multi-Format Reporters & Forgejo-First CI Scaffolding](../../docs/maps/kaira-audit-v2/decide-enterprise-ci-and-adapters.md), [ADR 0002: Scanner Adapter Seam & Execution Profiles](0002-scanner-adapter-seam.md), [ADR 0003: Secret-Safe Redaction, Evidence-Only Schema & Baseline Ratcheting](0003-secret-safe-ratcheting.md), [ADR 0008: Packaging, CLI Surface, Dual MIT Attribution & Constraints Bootstrap](0008-packaging-attribution-and-constraints.md), [GLOSSARY.md](../../GLOSSARY.md)

## Context
Teams adopting Kaira Audit in CI pipelines need optional integration with industry-standard `gitleaks` (working-tree and Git-history secrets) and `bandit` (Python SAST), human-readable PR Markdown summaries and JUnit XML test-report artifacts alongside SARIF v2.1.0, and one-command workflow scaffolding that respects Kaira Systems' Forgejo-first (`origin`) development workflow without ever hardcoding private host IPs.

## Decision
1. **Zero-Shell `gitleaks` & `bandit` External Adapters (Extending ADR 0002):**
   - **`gitleaks` (`src/engine/adapters/gitleaks.mjs`):**
     - Registered in **`deep`** (invoked via `execFile` in working-tree `dir` mode `--no-git` with `--report-format json --report-path -` or temp file inside isolated dir) and **`forensics`** (invoked in `git` mode bounded by `maxCommits` / `--log-opts`).
     - **Immediate RAM stripping:** `normalize()` discards `Secret`, `Match`, and raw `Context` fields before returning finding objects, marks every finding `category: "secret"`, assigns `in_head` (`true` in `deep`, derived via `blob_oid`/`commit_sha` in `forensics`), and routes every hit through ADR 0003's `redactFinding` and `assertSecretSafePayload` pre-write leak guard.
     - **Single-owner deduplication:** in `deep`, suppress `gitleaks` duplicates matching `(normalizedUri, startLine)` already emitted by built-in `secrets`; in `forensics`, deduplicate against `git-forensics` on `(blob_oid || commit_sha, normalizedUri, startLine)`.
   - **`bandit` (`src/engine/adapters/bandit.mjs`):**
     - Eligible in **`deep`** strictly when Python markers (`pyproject.toml`, `requirements*.txt`, `setup.py`, or `.py` files) exist.
     - Executes `bandit -f json -q -r . -x .git,node_modules,.venv,vendor` strictly via `execFile` (`shell: false`), mapping `B*` test IDs to `bandit/<test_id>` and Bandit severities (`HIGH` -> `error`, `MEDIUM` -> `warning`, `LOW` -> `note`).
   - Add both `gitleaks` and `bandit` binary checks to `kaira-audit doctor`.
2. **Post-Redaction Bundle-Derived Multi-Format Reporters (Shape 1):**
   - Extend `kaira-audit scan` with `--format <list>` (comma-separated subset of `sarif`, `json`, `markdown`, `junit`; default `sarif`) and optional `--report-out <path>` override.
   - The canonical `.kaira-audit/` Audit Bundle (`manifest.json`, `findings.sarif.json`, `graph.json`, `coverage-ledger.json`) is always produced; when requested, `src/engine/reporters/markdown.mjs` emits `<outDir>/report.md` and `src/engine/reporters/junit.mjs` emits `<outDir>/junit.xml` (or `--report-out`).
   - **Strict safety boundary:** reporters consume **exclusively** the post-redaction, post-leak-guard SARIF, Manifest, and Coverage-Ledger objects (never raw adapter output), escape XML/Markdown/control characters via `json-safety.mjs` helpers, and pass `assertSecretSafePayload` before atomic write.
3. **Forgejo-First `kaira-audit ci init` Subcommand (Extending ADR 0008 to 5 Commands):**
   - CLI adds `kaira-audit ci init [dir] [--platform forgejo|github|both] [--profile fast|deep|forensics] [--force]`.
   - **Platform auto-detection:** defaults to **`forgejo`** when `.forgejo/` exists, when both `.forgejo/` and `.github/` exist, or when neither exists; selects `github` automatically only when `.github/` exists without `.forgejo/`.
   - **Template invariants:** emits pinned Node `>=18` workflow YAML (`.forgejo/workflows/kaira-audit.yml` and/or `.github/workflows/kaira-audit.yml`) running `kaira-audit doctor`, `kaira-audit scan --profile <profile> --format sarif,markdown,junit`, and artifact upload of redacted `.kaira-audit/` outputs.
   - **Zero secrets / zero private IPs / fail-closed overwrite:** never embeds private Tailscale IPs or internal remote URLs (ADR 0008), and exits `2` without overwriting if target workflow files already exist unless `--force` is passed.

## Considered Options
- **Running `gitleaks` Only in `forensics`:** Rejected because `deep` security reviews benefit from `gitleaks`'s curated working-tree rule catalog when paired with strict `(path, line)` deduplication against built-in `secrets`.
- **Implementing Markdown/JUnit as a Separate `kaira-audit report` Command Only:** Rejected because CI workflows want single-invocation `--format sarif,markdown,junit` execution inside `kaira-audit scan`.
- **Defaulting `ci init` to GitHub Actions:** Rejected because Forgejo (`origin`) is the primary active development platform per team workflow rules.

## Consequences
- **Stronger ecosystem parity:** Teams with `gitleaks` and `bandit` installed gain deeper secret/Python coverage under the same zero-shell, zero-leak contract.
- **Zero-drift CI reporting:** PR summaries (`report.md`) and CI test panels (`junit.xml`) derive from the exact redacted bundle verified by `assertSecretSafePayload`.
- **Frictionless Forgejo onboarding:** `kaira-audit ci init` scaffolds safe workflows in one command without risking accidental private-IP leaks or overwrites.
