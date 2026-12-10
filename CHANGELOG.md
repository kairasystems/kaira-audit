# Changelog

All notable changes to `kaira-audit` (`@kairasystems/kaira-audit`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2026-12-10

### Added
- `doc-guard` OSS Tier 1 governance baseline, pinned GitHub Actions SHAs, and MADR ADR index (`docs/adr/README.md`).
- Package `author` and `homepage` metadata in `package.json`, plus `dev` branch CI triggers on Test and CodeQL workflows.

## [1.0.0] - 2026-12-08

### Added
- Deterministic, secret-safe zero-dependency Node.js (`>=18`) ESM producer CLI (`kaira-audit scan`) emitting `.kaira-audit/` audit bundles (`manifest.json`, `findings.sarif.json`, `graph.json`, `coverage-ledger.json`).
- Read-only loopback (`127.0.0.1`) localhost workbench viewer hydrated strictly from immutable audit bundles.
- Built-in AST/graph, Unicode smuggling, agent-surface, PII/SPDX hygiene, Git-history forensics, and external scanner adapters (`gitleaks`, `bandit`, `osv-scanner`, `semgrep`).
