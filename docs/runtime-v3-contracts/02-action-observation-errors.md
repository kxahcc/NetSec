# Action, Observation and Errors

## Model actions

Runtime V3 exposes every allowed control action and active capability as a
provider-native function tool. The provider receives standard `tools` schemas
and returns standard `tool_calls`; the model never emits a second action JSON
envelope, and the platform does not parse per-command DSL.

Capability tools map the provider-safe function name back to the declared
capability ID and its validated argument object. Control functions are
`record_observation`, `reflect`, `delegate`, `submit_solution`, `ask` and
`finish`. A model action outside that native surface is rejected as a bounded
protocol error rather than executing.

Standard provider tool calling may return a bounded ordered batch of allowed
calls in one assistant message. The runtime validates the whole batch, drains
calls in provider order, and invokes the model again only after the batch is
exhausted or a pause/terminal action ends it. `finish` and `ask` therefore stop
any later calls in the same batch. Queues are keyed by run id so delegated child
runs cannot consume their parent's pending calls. Queued decisions are not
recorded as new model invocations or charged duplicate usage.

The production model prompt must expose every action the task can use. For
benchmark/ctf tasks this includes `submit_solution`; omitting it makes official
evaluator success impossible even when the model has enough evidence.

`TaskSpec.allowed_actions` is the single action surface for a task. The context
builder, native tool catalog and Kernel authorization all consume it. Registry
completeness is checked before every model call, control tools are emitted only
when allowed, and inactive capabilities are absent from the provider's `tools`
array.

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

Schema validation errors name the rejected field and, for numeric bounds, the
declared minimum or maximum. Directory-vs-file misuse is an
`invalid_argument` error with an actionable next capability, not a
`tool_crashed` error.

## Terminal lifecycle events

`target.provisioned` records the platform-owned ephemeral target identity and
redacted lifecycle handle before the Run starts. `target.disposed` is appended
before `run.finished`/`run.cancelled` and contains the cleanup proof. A trace is
valid only when the proof says `cleanup_verified=true`; command success alone is
not proof. Failed or unreadable disposal downgrades a successful Run to
`partial/cleanup_unverified` and remains visible in the terminal payload.

