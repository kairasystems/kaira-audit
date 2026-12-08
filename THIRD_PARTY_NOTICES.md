# Third-Party Notices

Kaira Audit (`@kairasystems/kaira-audit`) is a fork of **CodeFlow** (`braedonsaunders/codeflow`), licensed under the MIT License (`Copyright (c) 2026 Braedon Saunders`). The full MIT license text and dual copyright notice are preserved in [`LICENSE`](./LICENSE).

## Vendored Browser & WASM Assets

Pinned offline browser and WASM parser assets distributed under `vendor/` are attributed with exact package versions, licenses, and SHA-256 digests in [`vendor/THIRD_PARTY_NOTICES.md`](./vendor/THIRD_PARTY_NOTICES.md), with full license texts checked in under [`vendor/licenses/`](./vendor/licenses/).

## Clean-Room Design & Methodology Attributions

- **Cloudflare `security-audit-skill`** (`cloudflare/security-audit-skill`, MIT License): Kaira Audit's deterministic `coverage-ledger.json` schema discipline, explicit partial-coverage completeness invariants, and zero-dependency validator approach in `src/engine/coverage-ledger.mjs` and `src/engine/ledger-validator.mjs` draw inspiration from `cloudflare/security-audit-skill`.
