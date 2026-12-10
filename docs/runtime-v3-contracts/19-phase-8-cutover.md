# Phase 8: Runtime V3 Cutover

Authority: root `最终改进方案.md`, Phase 8.

## Default execution

New ordinary Web/API product work now starts through `RuntimeV3RunManager`:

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

Phase 8 is not complete yet. These entrypoints still need removal or routing to
V3 under a separate fail-first change:

- the direct `/agent-framework/graph:run` API;
- the direct `/host-runs:prepare` API;
- Direct Host intake, which intentionally remains on its explicit legacy path
  until V3 Host parity is proven;
- worker-pool and micro-task APIs that can still mint work with
  `execution_owner=agent_worker`;
- old model-facing debt/repair/proof DSL deletion;
- cross-domain real holdout certification.

Until those are closed, the ledger phase state is `blocked`; Phase 7 remains the
last fully released phase.
