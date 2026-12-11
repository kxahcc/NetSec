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

ViewModel, evidence, claim, verdict, finding and report projection must consume
one database snapshot containing task, run row and ordered events. A UI or report
projection may never combine independently read state snapshots.

Event append and checkpoint cursor update share one transaction boundary.
Artifacts are referenced only after their content is durable and readable.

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

