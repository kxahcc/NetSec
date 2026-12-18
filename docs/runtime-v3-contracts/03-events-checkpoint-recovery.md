# Events, Checkpoint and Recovery

## RunEvent

Required fields:

```
event_id, run_id, sequence, event_type, schema_version
occurred_at, actor, correlation_id
action_id?, observation_id?, evidence_id?
payload, payload_sha256, prev_event_sha256
```

The run event stream is the durable source of truth. Action and tool operations
use idempotency keys. `(run_id, sequence)` is unique.

Child AgentInstances write their action, observation, evidence and mutation
events into the parent Run with `correlation_id`/`agent_instance_id` provenance.
Their lifecycle uses `agent_instance.started/completed/paused/cancelled` event
types and never changes the parent Run's terminal state; only the parent Run
owns the final report and terminal reducer.

Sequence identity is contiguous from 1. Full projection and cursor reads
validate the rolling hash from the expected predecessor (or the empty genesis
prefix), and a missing cursor or deleted event prefix fails closed. Event
append also rejects a non-contiguous stream before adding a row. Recovery may
not silently skip a missing sequence or verify a chain only from the first row
that happened to survive corruption. A cursor read verifies the complete
durable prefix to that cursor before returning later rows; an unverified
predecessor row is never treated as a trusted hash anchor.

ViewModel, evidence, claim, verdict, finding and report projection must consume
one database snapshot containing task, run row and ordered events. A UI or report
projection may never combine independently read state snapshots.

Event append and checkpoint cursor update share one transaction boundary.
Artifacts are referenced only after their content is durable and readable.

Single-writer append is fenced by the current lease `owner_id + revision`.
`revision` is a fencing epoch rather than a heartbeat counter: same-owner
renewal extends expiry without changing the token, while takeover advances the
epoch. Appends carrying either an old owner or an old revision are rejected.
Until takeover happens, the same owner may continue after a host sleep, pause
or clock jump, and the manager retries a transient renewal failure inside the
remaining lease window instead of turning one SQLite/provider hiccup into a
platform failure.

Sustained Operation coordination uses the same fencing rule in its own small
lease table. It only schedules bounded Runs; Run events remain the sole
execution, evidence and terminal truth. A coordinator records waiting timers,
durable approval/evaluator signals, budget ceilings, deterministic Run links
and cancellation intent without introducing a second workflow state machine.

## Checkpoint

Checkpoint contains:

- event cursor;
- model/context generation;
- observations/evidence/artifact pointers;
- pending action/tool invocation;
- evaluator feedback;
- mutation and cleanup state;
- terminal candidates;
- build/model/provider identity.

It does not contain a second aggregate truth copied from projections.

## Recovery

Recovery tests must cover crash before tool, after side effect before receipt,
after receipt before checkpoint, duplicate worker append, evaluator pending,
cancel race and report pending. Resume must never replay a destructive tool.
Resume reuses the stored verdict/finding identity and does not recompute it from
current code.

