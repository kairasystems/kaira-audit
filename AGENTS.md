# Kaira Audit

Deterministic, secret-safe graph-backed SARIF audit workbench CLI and read-only localhost viewer (Node `>=18` ESM, zero runtime dependencies).

## Navigation
- Domain terms & invariants: `GLOSSARY.md`
- Quality bar & enforced checks: `CONSTRAINTS.md`
- Architecture decisions: `docs/adr/`
- Implementation roadmaps: `docs/maps/kaira-audit.md` (v1), `docs/maps/kaira-audit-v2.md` (v2)

## Standing Invariants
- Zero runtime `dependencies` in `package.json`; Node `>=18` ESM only.
- Never use shell execution (`exec`, `execSync`, `shell: true`), `vm.Script`, `eval`, or `new Function` in `src/` or `cli/`.
- Viewer is strictly read-only, loopback-only (`127.0.0.1`), and never exposes `/__codeflow/file*` endpoints or raw secret lines.

## Canonical Checks
- Tests: `npm run test:slice1` (full suite: `npm test`)
- Health check: `npm run doctor`
- Static security rules: `npm run lint:security`
