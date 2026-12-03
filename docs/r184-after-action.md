# R184 clean acceptance run and checkpoint continuation

## Result

R184 is a failed acceptance run and must not be presented as a successful final stage lock.

- Engagement: `eng_r184_dvwa_20261203`
- Host run: `host_asset_url_bafd3a744caf88caff06_handoff_401ec0cdb3a064fc`
- Initial build: `96d8802ad749`
- Recovery build: `02f93795bc3b`
- Final status: `budget_exhausted / settlement_coverage_incomplete`
- Findings: 16 unique, evidence binding 100%
- Oracle recall: core 5/6, extended 5/8
- Cache: 92.15%
- Turns: 160, Host model calls: 176
- Report: `reportdoc_78e4e248870358b41e95:r1` (draft, complete content)
- Active tasks / leases at rest: `0 / 0`

## Checkpoint continuation

The initial run stopped at turn 124 with 30 blocking debts. The operator raised the persisted Host
budget from 96 to 144 and resumed the same checkpoint; no new engagement was created and Stage 1
did not rerun. The resumed session advanced from turn 124 to turn 160.

This proved that a terminal budget checkpoint can be reopened only with an explicit budget increase,
the evidence ledger survives resume, and the worker can rearm. Findings improved from 14 to 16 and
blocking debt fell from 30 to 24. Brute force and `/hackable/users/` were recovered.

## Why it failed

At terminal state the ledger still had 24 blocking debts: 10 `surface_review`, 7 `mechanism`, 4
`evidence_triage`, 2 `endpoint_visit` and 1 `proof`. Missing required capabilities were file upload
(core), weak-ID, CSP bypass and authenticated phpinfo.

The scorecard remained `0.6429 / FAIL`. The run recorded 37 contract failures, 14 model-contract
failure facts, 3 decision-loop breakers, 5 invalid-argument calls and one duplicate successful
browser action. Artifact parseability was `0.939`, below the `0.95` gate.

The first resume attempt also exposed a lifecycle defect: the HostRunRecord moved to `running` before
the terminal checkpoint authorization write failed, leaving a running record without a claimable
target task. A no-process cancel/prepare/start sequence recovered the same run, but start must roll
back the record when post-launch state persistence fails.

## Decision

There is no authorization for another live run from this state. Before any future run, close the
ledger's open settlement, contract-recovery, artifact-resolution and start-rollback entries; make
settlement debt-aware; and rerun replay, capability, behavior, scorecard and release gates from a
clean same-build package.

Artifacts: `docs/r184-dvwa-oracle.json`, `docs/r184-acceptance-scorecard.json`,
`docs/r184-host-contract-replay.json`, `docs/r184-host-contract-trace.json.gz`,
`docs/r184-behavior-trace.json.gz`, `docs/r184-final-state.json.gz`, `docs/r184-events.json.gz`,
and `docs/r184-run-report.md`.
