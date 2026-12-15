---
name: kaira-audit-scan
description: "Run deterministic, secret-safe AST/graph, secret, PII/SPDX, agent-surface, and Git-history security audits with kaira-audit and report prioritized findings without leaking raw secrets."
license: MIT
compatibility: "Node.js >=18 ESM; zero runtime dependencies."
metadata:
  version: "1.1.0"
  category: "security-audit"
  tags: "sast,secrets,sarif,forensics,blast-radius"
---

# Kaira Audit Scan

Run deterministic security, architecture, and hygiene audits using `kaira-audit` (`cli/kaira-audit.mjs` or `kaira-audit` on `PATH`).

## Workflow

1. **Check runtime health:** Run `kaira-audit doctor --json` to verify vendored WASM/browser assets and available optional adapters (`ast-grep`, `ruff`, `bandit`, `gitleaks`, `semgrep`, `osv-scanner`).
2. **Select profile:**
   - `fast` (default): AST/graph, working-tree secrets, Unicode smuggling, agent-surface, `floor-guard` spoke, `ast-grep`, `ruff`.
   - `deep`: adds PII/SPDX hygiene, `bandit`, `mypy`, `clippy`, `osv-scanner`, `semgrep`, `gitleaks`.
   - `forensics`: adds Git-history secret and binary-bloat forensics.
3. **Execute scan:** Run `kaira-audit scan . --profile <fast|deep|forensics> --format sarif,markdown --json`.
4. **Report safely:** Summarize `manifest.summary`, top blast-radius findings, and coverage ledger gaps. Never print raw secret values or bypass `.kaira-audit/` redaction.
