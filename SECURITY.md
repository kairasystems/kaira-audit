# Security Policy

## Reporting a Vulnerability

Do **not** open public GitHub issues, discussions, or pull requests for suspected security vulnerabilities in `kaira-audit`.

Report security issues privately to the repository maintainer via GitHub Private Vulnerability Reporting or direct maintainer contact, including reproduction steps, affected commit or version, and impact details. We aim to acknowledge reports within 48 hours.

## Supported Versions

| Version | Supported |
|---|---|
| `1.x` | Yes |

## Scope

- `kaira-audit` ships zero runtime npm dependencies and separates deterministic `.kaira-audit/` bundle production from its loopback-only (`127.0.0.1`) viewer.
- The viewer intentionally serves only static bundle assets and never reads arbitrary repository files.
