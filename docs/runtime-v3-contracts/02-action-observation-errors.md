# Action, Observation and Errors

## Model actions

```
tool(tool_id, arguments)
observation(summary, evidence_refs)
submit_solution(solution, evidence_refs)
ask(question)
finish(reason)
```

The production model prompt must expose every action the task can use. For
benchmark/ctf tasks this includes `submit_solution`; omitting it makes official
evaluator success impossible even when the model has enough evidence.

The platform validates shape, capability selection, scope, policy and budget
before execution.

## Observation

Required fields:

```
observation_id, run_id, step, kind, status
source_capability, trust_level, target_binding
summary, artifact_refs, evidence_refs, observed_at
```

Trust levels: `system`, `operator`, `platform`, `capability`, `model`,
`target`.

Target pages, source files, challenge text, MCP descriptions and stdout are
untrusted data. They can inform reasoning but cannot redefine scope or platform
instructions.

## Error taxonomy

Minimum statuses:

```
invalid_argument
capability_unavailable
policy_blocked
scope_denied
timeout
transport_error
tool_crashed
provider_error
evaluator_pending
evaluator_rejected
cancelled
```

Each error declares retryability, budget consumption, possible mutation, cleanup
requirement and whether provider fallback is allowed. Runtime control may not
branch on arbitrary natural-language error strings.

