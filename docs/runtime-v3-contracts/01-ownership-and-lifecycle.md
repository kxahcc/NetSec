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

## Lifecycle

```
planned -> running -> paused | succeeded | partial | failed | cancelled
```

Rules:

- model `finish` is only a proposal;
- no verifier/evaluator means model finish cannot become succeeded;
- evaluator pending/rejected/unknown cannot become succeeded;
- pause/resume does not duplicate an action or tool side effect;
- terminal is irreversible except for an explicit new run/fork;
- report and task/lease completion are settled before terminal is published.

