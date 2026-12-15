---
name: kaira-audit-triage
description: "Launch the read-only localhost kaira-audit viewer (unifying .kaira-audit/ and .kaira/reports/*.sarif from kaira-doc and kaira-kit) and manage baseline ratchets or expiring waivers. User-invoked only."
license: MIT
compatibility: "Node.js >=18 ESM; read-only loopback 127.0.0.1 viewer."
disable-model-invocation: true
metadata:
  version: "1.1.0"
  category: "security-triage"
  tags: "sarif,viewer,baseline,waivers,triage"
---

# Kaira Audit Triage

Interactive triage and baseline maintenance for unified Kaira Engineering Kit SARIF findings.

## Workflow

1. **Launch unified read-only viewer:** Run `kaira-audit view .kaira-audit` (automatically ingests sibling `.kaira/reports/*.sarif` from `kaira-doc` and `kaira-kit`, or pass `--reports <dir>`).
2. **Inspect baseline & waivers:** Run `kaira-audit baseline status --json` to check active entries and expired waivers.
3. **Ratchet or prune:**
   - Ratchet down: `kaira-audit baseline update` (never baselines live `in_head` secrets; preserves external `kaira/v1` fingerprints).
   - Prune resolved entries: `kaira-audit baseline prune`.
4. **Record intentional waivers** in `.kaira-audit.waivers.json` with `owner`, `reason`, and ISO `YYYY-MM-DD` `expires`.
