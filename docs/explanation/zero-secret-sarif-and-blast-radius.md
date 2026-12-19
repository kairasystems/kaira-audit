---
diataxis: explanation
owner: "@mikaodell"
last_reviewed: "2026-12-19"
audience: public
review_cadence_days: 90
---

# Zero-Secret SARIF v2.1.0 & Local Blast-Radius Graphs

Most security scanners blur two distinct responsibilities: producing findings from untrusted repositories and rendering them interactively for humans. When a viewer also reads arbitrary source files or caches raw secret snippets, the audit tool itself becomes a leakage path.

`kaira-audit` (`@kairasystems/kaira-audit`, MIT, Node.js `>=18` ESM, zero runtime dependencies) separates those responsibilities around an immutable, secret-safe **4-file Audit Bundle**.

## Producer-Viewer Separation

1. **Producer CLI (`cli/kaira-audit.mjs`):** Runs built-in scanners (`graph-ast`, `floor-guard`, `unicode-smuggle`, `agent-surface`, `hygiene-compliance`, and `git-forensics` in `--profile forensics`), discovers optional external binaries via `execFile` argv arrays (zero shell execution), and supports opt-in two-stage Hunter -> Verifier LLM review (`--profile llm`).
2. **Pre-Write Redaction Gate (`src/engine/redaction.mjs`, `src/engine/bundle.mjs`):** Strips raw secret bytes, prefixes, snippets, and code flows from secret-class findings, sets `content: null` on every file entry in `graph.json`, and runs `assertSecretSafePayload` before creating directories or writing bytes to disk. A surviving secret match trips `PreWriteLeakGuardError` (`exit 2`, zero disk writes).
3. **Atomic 4-File Audit Bundle (`.kaira-audit/`):** Persists `findings.sarif.json` (SARIF v2.1.0), `graph.json`, `coverage-ledger.json`, and `manifest.json` with SHA-256 digests.
4. **Read-Only Loopback Viewer (`src/viewer/server.mjs`):** Binds strictly to loopback hosts (`127.0.0.1` / `localhost` / `::1`) with `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and a locked `Content-Security-Policy`, serving static vendored assets and `GET /__kaira/bundle` with zero raw repository file endpoints.

## Structural Blast-Radius Priority (`structural-blast-v1`)

SARIF severity alone cannot tell an engineer whether a finding sits inside an isolated utility or a central production module. `kaira-audit` computes a transparent `0-100` priority score combining intrinsic SARIF level, production-only dependency fan-in (separating test dependents), and surface exposure cues — without mutating intrinsic SARIF `level` or claiming runtime exploitability.

## Zero-Gate Static Demo Hydration (Slice 1)

To let engineers inspect a real bundle in under 10 seconds without installing Node.js or running a local server, `scripts/export-static-demo.mjs` (staged on branch `dev` alongside `.github/workflows/pages.yml`) validates a 4-file bundle's SHA-256 digests, escapes inline JSON script-breakout characters (`<`, `>`, `&`, `\u2028`, `\u2029`), and embeds the bundle as `window.__KAIRA_BUNDLE__` inside `index.html` for GitHub Pages with zero `/__kaira/bundle` `fetch` calls.

The bundled demo fixture (`tests/fixtures/security-precision-world`) contains `18` files, `9` findings (`4` error, `3` warning, `2` note), `8` coverage units, and `0` graph connections/cycles — proving precision security findings cleanly, while graph-heavy scenarios live in separate fixtures (`web-app-world`, `three-cycles`) and full self-scans.

## Sharp Edges & Honest Non-Goals

- Findings are **not** guarantees that every vulnerability is detected; report what the bundle proves (`every finding`), not omniscience.
- Live `in_head` secrets are refused from silent baselining, whereas `category: "pii"` findings can be ratcheted without storing raw PII.
- Missing optional external scanners (`gitleaks`, `bandit`, `osv-scanner`, `semgrep`) emit a SARIF `toolExecutionNotifications` note and exit `0` unless explicitly required with `--require <adapter>`.
- The static demo exporter does not replace running `kaira-audit scan` against your own repository locally or in CI.

## Reproduce Locally (`"private": true` — Clone + Node)

```sh
git clone https://github.com/kairasystems/kaira-audit.git
cd kaira-audit
node cli/kaira-audit.mjs doctor
node cli/kaira-audit.mjs scan .
node cli/kaira-audit.mjs view .kaira-audit
```
