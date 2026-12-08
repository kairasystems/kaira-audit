# Constraints

Last reviewed: 2026-12-08 by @kairasystems

## Floor (always enforced, no setup required)
- No new suppression comments: `@ts-ignore`, `@ts-nocheck`, `@ts-expect-error`, `eslint-disable`, `biome-ignore`, `# noqa`, `# type: ignore`
- No unimplemented stubs: `throw new Error("Not implemented")`, `raise NotImplementedError`, empty `catch {}`
- No skipped or deleted tests (`it.skip`, `@pytest.mark.skip`, removed assertions) without an approved reason
- No secrets in source
- This file is never weakened to make a change pass

## Enforced with numbers
| Dimension | Rule | Checked by | Runs at |
|---|---|---|---|
| Tests | Zero test failures in active suite | `node --test tests/exclude-patterns.test.mjs tests/cli-kaira-audit.test.mjs tests/offline-assets.test.mjs` | every edit, task end, CI |
| Floor | Zero shortcuts to green | `node "<PLUGIN_ROOT>/scripts/floor-guard.mjs"` | task end, PR |
| Security: static | Zero banned exec/shell/vm/eval/raw-file-endpoint patterns in `src/` and `cli/` | `ast-grep scan --config scripts/ast-grep/sgconfig.yml src cli` | task end, CI |
| Packaging | Zero runtime `dependencies` in `package.json` (`<= 0`) | `node -e "import('node:fs').then(fs=>{const p=JSON.parse(fs.readFileSync('package.json','utf8'));if(Object.keys(p.dependencies||{}).length>0)process.exit(1)})"` | task end, CI |
| Runtime health | Core engine and vendored assets healthy (`exit 0`) | `node cli/kaira-audit.mjs doctor` | task end, CI |
| Latency | Fast loop `<= 5` s; task end `<= 90` s | Wall-clock run of fast tests and task-end checks | task end |

## Measured, not yet enforced (Ratchets)
| Metric | Today | Direction |
|---|---|---|
| Slice 1+ engine & CLI test count | 142 | must not fall |
| `src/` + `cli/` line coverage | 91.19% | must not fall |
| Self-dogfooding scan (`kaira-audit scan .`) | pass (Slice v2.4) | must not regress |

## Exceptions
| ID | Rule | Path | Reason | Owner | Expires |
|---|---|---|---|---|---|
