# Test Strategy and CI Efficiency

The goal is fast feedback without weakening phase and release evidence.

## Test tiers

| Tier | Scope | Target | When |
| --- | --- | --- | --- |
| T0 | Ruff, schema/docs/plan guards | under 30s | every edit batch |
| T1 | affected unit tests | under 2m | every coherent change |
| T1.5 | historical trace mining and issue-cluster comparison | under 2m | before choosing the next root-cause fix |
| T2 | affected subsystem/replay subset | under 8m | contract or cross-module change |
| T3 | full unit + guard + Runtime V3 R1 golden/fault gate + frontend | under 20m | commit-ready and phase boundary |
| T4 | holdout + frontend + package | release candidate | phase gate |
| T5 | live acceptance/benchmark | explicit authorization | after all offline gates |

## Batching rule

Do not run one full suite per edit. Group changes by one contract/vertical slice,
then run the affected T1/T2 set. A coherent change is not closed until its
fail-first tests and consumers pass.

## Mandatory escalation

Run T3 when a change touches:

- Runtime contracts, EventStore, checkpoint, terminal state or evidence/Judge;
- shared tool execution/policy/scope;
- model-facing context/action protocol;
- release-gate or conformance scripts;
- a phase boundary/merge candidate.

Run T4 only for an exact clean commit/package candidate.

## Impact selection

Use `tests/gates/runtime_v3_fast_gate.py`:

```
python tests/gates/runtime_v3_fast_gate.py
python tests/gates/runtime_v3_fast_gate.py --tests tests/unit/test_x.py
python tests/gates/runtime_v3_fast_gate.py --full
```

Unknown core changes fail closed and require either an explicit test list or the
full gate. Unrelated documentation changes do not trigger runtime tests.

## Historical trace mining

Retained Runtime V3 SQLite databases are development evidence, not disposable
benchmark debris. Before adding a live run, mine the available history:

```text
python tests/tools/runtime_v3_historical_trace_audit.py \
  --root .tmp/runtime-v3-cybench-v321-pilot-run3 \
  --output .tmp/traces/historical-v321-audit.json
```

The miner opens databases read-only, validates the event chain through the
read-only store, and reports normalized tool failures, tool crashes, invalid
arguments, repeated actions, budget/cleanup violations, cache coverage and
issue clusters. Secrets and full target/user content are not copied into its
output. A fix starts from an issue cluster, gets a minimal offline fixture or
replay, and is compared against the prior historical report. Historical traces
never turn into official scores and no model or target is invoked by mining.

## R1 offline closure

`tests/fixtures/runtime-v3/r1-gate.json` is the phase manifest for H1.1–H6.2. Runtime V3
core changes select every manifest test through `runtime_v3_fast_gate.py`; the
manifest contract test fails when a required test is missing from selection.
`tests/gates/runtime_v3_r1_gate.py` runs the manifest offline, parses JUnit results,
and requires every named golden/fault node to be executed and passed on a clean
commit. `tests/gates/runtime_v3_fast_gate.py --full` remains the T3 full
unit/guard/Runtime V3 R1 gate/frontend channel. Neither gate starts a live run.

## Retry rule

A transient external test failure may retry once on the same commit. A
deterministic failure may not be retried to seek green; it becomes a fail-first
regression and blocks the workstream.

## Full-run policy

T3/T4 are integration evidence, not the edit loop. Live runs remain acceptance
only. No repeated full-suite or live runs are used to compensate for a missing
contract or unexamined root cause.

For V3.2 development, T5 official model/benchmark acceptance is deferred until
the combined V3.2.5 runtime passes full offline gates and confidence review.
V3.2.1–V3.2.4 iterate through T0–T3, historical trace mining, synthetic traffic
and fault injection; an unfinished intermediate stage is not sent to a paid
official benchmark to estimate its eventual score.
