# Security Policy

Follow the organization-wide private vulnerability reporting policy in [`kairasystems/.github/SECURITY.md`](https://github.com/kairasystems/.github/blob/main/SECURITY.md). Do **not** open public GitHub issues, discussions, or pull requests for suspected vulnerabilities.

For `kaira-audit`, we aim to acknowledge private reports within 48 hours.

## Supported Versions

| Version | Supported |
|---|---|
| `1.x` | Yes |

## `kaira-audit` Scope

- `kaira-audit` ships zero runtime npm dependencies and separates deterministic `.kaira-audit/` bundle production from its loopback-only (`127.0.0.1`) viewer.
- The viewer intentionally serves only static bundle assets and never reads arbitrary repository files.
