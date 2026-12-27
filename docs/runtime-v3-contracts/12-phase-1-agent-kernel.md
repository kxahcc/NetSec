# Phase 1: V3 Agent Kernel

Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 1 and Chapter 12.

## Scope

Phase 1 implements execution semantics only. It does not add target-specific
tool adapters, capability packs, benchmark adapters, frontend migration or
competition packaging.

Required runtime objects:

- `AgentKernel`: bounded model/action/observation loop;
- `AgentStep`: one durable model-decision step;
- `Observation`: normalized result or recovery feedback;
- `ToolInvocation`: provider-neutral capability invocation identity;
- `RunCheckpoint`: resumable pointers and pending invocation state;
- `TerminationEvaluator`: terminal authority for proposals and verdicts;
- `ContextWorkboard`: compact unresolved work visible to the model;
- provider adapter: bounded retry and malformed-decision recovery;
- cancel/pause/resume.

## Execution invariants

- a model `finish` remains a proposal;
- no verifier means truthful `partial` at most;
- CTF/benchmark success requires evaluator acceptance;
- mutating work with unverified cleanup cannot succeed;
- a transient provider disconnect may retry without losing prior facts;
- malformed model output becomes corrective observation, not an unclassified crash;
- destructive pending work is never replayed on resume;
- cancel is terminal and idempotent;
- cancelling a persisted planned/paused run restores canonical history and
  evidence, emits a terminal report without rematerializing the TaskSpec or
  calling the model/tool runtime, and is a no-op only when the latest lifecycle
  event is terminal; a prior terminal superseded by `run.resumed` never masks a
  current paused/running state;
- resume restores observations, evidence pointers, evaluator feedback and the
  bounded workboard under one event cursor.

## Error semantics

`invalid_argument`, `capability_unavailable`, `policy_blocked`, `scope_denied`,
`timeout`, `transport_error`, `tool_crashed` and `provider_error` are normalized
to observations with stable `ActionErrorCode` values. Natural-language error
text never controls the loop.

## Exit gate

Phase 1 is `passed` only when fake-provider tests prove ReAct, bounded
reflection after tool failure, transient provider recovery, malformed-action
repair, cancel and resume, checkpoint context restoration, terminal authority,
and zero model-facing debt/repair/settlement DSL.

Exact clean-commit release regression and deterministic replay must pass before
advancing to Phase 2.
