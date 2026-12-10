# Phase 8: Runtime V3 Cutover

Authority: root `最终改进方案.md`, Phase 8.

## Default execution

New Web/API and Direct Host product work now starts through `RuntimeV3RunManager`:

- operator intake creates the Engagement/Mission/Conversation root;
- the primary runtime task is linked through `metadata.runtime_v3_run_id`;
- the task execution owner is `runtime_v3`, so the legacy agent worker does not claim it;
- `/runtime-v3/runs` is the new execution API;
- V3 approvals are decided through the explicit approval route;
- Task Center and Cockpit select the linked task and poll its V3 projection while running.

The V3 manager uses the existing model-provider configuration, capability packs,
SQLite event store, scope policy, approval gate, artifact store, evidence ledger,
Judge and report chain. It does not maintain a second execution database.

## Compatibility boundary

The V2 compatibility facade remains a read-only projection of V3 events. Existing
runs remain visible. The Phase 6 guard that previously prohibited every POST in
`route_runtime_v3.py` is intentionally narrowed: only explicit V3 run/approval
mutations are allowed; `/compat` remains immutable.

## Remaining cutover blockers

Product mode now freezes the historical V2 execution entrypoints. Graph run,
Host-run preparation, legacy worker-task creation, claim-next, scheduler ticks,
dispatch loops and worker-pool ticks fail closed with HTTP 409. The embedded
Agent Worker defaults to disabled. Historical execution remains available only
through the explicit `NETSEC_ALLOW_LEGACY_EXECUTION=1` migration/replay mode,
which is never selected by the product CLI default.

Phase 8 is still not complete. Remaining blockers:

- the old debt/repair/proof DSL is absent from every active V3 model/API/frontend
  path and is retained only inside the explicitly frozen migration/replay engine;
- cross-domain real holdout certification;
- the final phase gate on the commit that removes the remaining DSL.

Until those are closed, the ledger phase state is `blocked`; Phase 7 remains the
last fully released phase.
