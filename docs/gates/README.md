# Machine-consumed Release Gates

Files in this directory are V3 machine-consumed gate artifacts. Do not move or
rename one without updating all callers in the same commit.

- `runtime-v3-phase3-acceptance.json`

Test-only manifests and baselines live under `tests/fixtures/runtime-v3/`
(`r1-gate.json`, `metrics-baseline.json`, `capability-baseline.json`,
`regression-baseline.json`). V2 closure/history gate JSON was moved to
`ref/docs-archive/v2/gates/` and is not part of V3 Git.

Only machine-consumed gate JSON remains here. V2-era narrative gate documents
were moved to `ref/docs-archive/v2/gates/`; test-only manifests and metric
baselines live under `tests/fixtures/runtime-v3/`, not in `configs/`.
