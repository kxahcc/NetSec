# Ownership and Lifecycle

## Single ownership

| Fact | Owner | Writer rule |
| --- | --- | --- |
| objective/environment | Task adapter | immutable after run creation |
| scope/policy/approval | platform | durable decision events |
| action proposal | model | accepted/rejected by platform |
| tool execution | Tool Runtime | trusted executor only |
| observation | Tool Runtime or platform | append-only |
| evidence/artifact | platform | immutable once bound |
| semantic verdict | Verifier/Judge | separate from model |
| benchmark verdict | EvaluatorPort | external authority |
| terminal state | platform | derived from canonical events |
| report | Report Runtime | from accepted evidence/verdicts |

No module writes another owner's fact directly.

For `target_context=live`, the frozen `TaskSpec.live_context_policy` is part of the
platform-owned Run contract. A child AgentInstance inherits the exact policy; it
cannot widen scope or weaken mutation/raw/authentication controls. Resume compares
the requested policy with the stored policy and rejects drift as a Run identity
conflict rather than re-querying a newer project RoE.

## Lifecycle

```
planned -> running -> paused | succeeded | partial | failed | cancelled
```

Rules:

- model `finish` is only a proposal;
- no verifier/evaluator means model finish cannot become succeeded;
- evaluator pending/rejected/unknown cannot become succeeded;
- pause/resume does not duplicate an action or tool side effect;
- operator cancellation of a persisted planned/paused run is a direct platform
  transition over the stored task and canonical events; it never rematerializes
  a current TaskSpec, invokes the model/tool runtime, or depends on the current
  provider configuration. Existing observations, evidence and steps are restored
  before the cancellation report/terminal event are written; cancelling an
  already-terminal run is a no-op and cannot overwrite its outcome;
- terminal/cancel classification follows the latest lifecycle event
  (`run.finished`, `run.cancelled`, `run.resumed`); an earlier terminal event
  superseded by `run.resumed` is historical and must not make a currently paused
  or running run look terminal to cancellation/recovery;
- terminal is irreversible except for an explicit operator budget extension on an eligible
  `budget_exhausted` or recoverable provider/platform failure, which reopens the same Run while
  retaining its prior terminal events and cumulative usage;
- a disposable platform target may be recreated only after a verified `target.disposed` proves
  the prior generation is gone; the new generation is audited separately and never pretends
  to be the destroyed target instance;
- report and task/lease completion are settled before terminal is published.

