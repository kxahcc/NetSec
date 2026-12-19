# Machine-consumed Release Gates

Files in this directory are read by scripts and tests. Do not move or rename one
without updating all callers in the same commit.

- `release-closure-ledger.json`
- `release-capability-baseline.json`
- `release-regression-baseline.json`
- `release-runtime-baseline.json`
- `runtime-ownership.json`
- `runtime-ownership-audit.json`
- `g2-mechanism-acceptance.json`

Only machine-consumed gate JSON remains here. V2-era narrative gate documents
were moved to `ref/docs-archive/v2/gates/`; test-only manifests and metric
baselines live under `tests/fixtures/runtime-v3/`, not in `configs/`.
