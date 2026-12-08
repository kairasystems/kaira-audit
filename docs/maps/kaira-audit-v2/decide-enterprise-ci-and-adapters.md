# Decide External Gitleaks & Bandit Adapters, Multi-Format Reporters & Forgejo-First CI Scaffolding

- **Type:** `grill` + Stage 3 Dual-Shape Check (HITL)
- **Status:** Decided (2026-12-08)
- **Recorded In:** [ADR 0012: External Gitleaks & Bandit Adapters, Multi-Format Reporters & Forgejo-First CI Scaffolding](../../adr/0012-enterprise-adapters-reporters-and-ci-init.md), [ADR 0002](../../adr/0002-scanner-adapter-seam.md), [ADR 0003](../../adr/0003-secret-safe-ratcheting.md), [ADR 0008](../../adr/0008-packaging-attribution-and-constraints.md)

## Sharp Question
How should Kaira Audit v2 integrate external `gitleaks` and `bandit` scanners, emit PR-ready Markdown and JUnit XML reports, and scaffold CI workflows cleanly for Forgejo-first development?

## Stage 3 Dual-Shape Check
- **Shape 1 (Chosen — 5A): Post-Redaction Bundle-Derived Reporters + Declarative Template `ci init` + Zero-Shell `gitleaks`/`bandit` Adapters**
  - `gitleaks` and `bandit` plug into the existing `runner.mjs` `execFile` seam with immediate RAM stripping of raw secret fields; `markdown` and `junit` formatters render exclusively from the post-redaction, post-leak-guard bundle objects; `kaira-audit ci init` emits deterministic static workflow YAML templates.
- **Shape 2 (Rejected): Raw Adapter Output Passthrough + Dynamic CI API Provisioning**
  - Rejected because forwarding native tool outputs or querying remote Forgejo/GitHub APIs risks secret leaks, adds network/auth coupling, and breaks zero-dependency offline guarantees.

## Locked Decisions
1. **`gitleaks` (`deep` + `forensics`) & `bandit` (`deep`):**
   - `gitleaks` runs `dir` mode under `deep` (deduplicated on `(normalizedUri, startLine)` against built-in `secrets`) and bounded `git` mode under `forensics` (deduplicated on `(blob_oid || commit_sha, normalizedUri, startLine)` against `git-forensics`); `normalize()` immediately discards raw `Secret`/`Match`/`Context` strings in RAM and enforces `category: "secret"` `redactFinding` + `assertSecretSafePayload`.
   - `bandit` runs Python-marker-gated (`bandit -f json -q -r .`) under `deep`; both register in `kaira-audit doctor`.
2. **Multi-Format Scan Outputs (`--format sarif|json|markdown|junit`):**
   - Comma-separated formats (default `sarif`), optional `--report-out <path>` override (defaults to `<outDir>/report.md` and `<outDir>/junit.xml`). All outputs derive solely from post-redaction SARIF/Manifest/Coverage-Ledger data, escape control/XML/Markdown characters, and pass `assertSecretSafePayload`.
3. **Forgejo-First `kaira-audit ci init`:**
   - Adds 5th CLI command `kaira-audit ci init [dir] [--platform forgejo|github|both] [--profile fast|deep|forensics] [--force]`.
   - Auto-detection prefers **`forgejo`** whenever `.forgejo/` exists, both exist, or neither exists; emits `.forgejo/workflows/kaira-audit.yml` and/or `.github/workflows/kaira-audit.yml` with zero private IPs and fail-closed `exit 2` if target files exist without `--force`.
