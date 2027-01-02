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

When proof-graph context is enabled, `reflect` may additionally accept a bounded
`proof_plan` object. It is a proposal for an AND/OR obligation tree; model
priority/focus can order work but cannot mark a node or the objective satisfied.
The provider-native schema advertises the exact controlled signal shape:
`accepted_finding`, `official_complete`, `cleanup_verified`, `evidence:<signal>`
or an omitted signal on AND/OR internal nodes. Free-form prose is not a valid
verification signal.
The Kernel persists the plan with the Reflect action, while the Harness derives
status only from canonical observations, evidence, verdict/finding, official
evaluator and cleanup facts. Non-Reflect tools reject this argument, and native
tool exposure omits it when proof-graph mode is disabled.

`TaskSpec.allowed_actions` is the single action surface for a task. The context
builder, native tool catalog and Kernel authorization all consume it. Registry
completeness is checked before every model call, control tools are emitted only
when allowed, and inactive capabilities are absent from the provider's `tools`
array.

The platform validates shape, capability selection, scope, policy and budget
before execution.

Model-facing descriptions use the declared argument names rather than aliases:
`artifact.read` requires `ref`, copied unchanged from an
`evidence_pointers[*].artifact_ref`; workspace filenames are never accepted in
that field. Workspace-oriented `path`/`cwd` arguments use workspace-relative
paths by default, and an absolute path is valid only when it still resolves
inside the frozen task workspace. Host, session and sibling artifact directories
are rejected before execution; the typed error repeats both the workspace-relative
rule and the '..' traversal prohibition so the model can repair the call instead
of guessing another host path.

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

## Operational resilience

Retries are a declared capability property, not an ad-hoc loop around the
Agent. A capability may set `metadata.retry_policy` with bounded
`max_attempts`, `backoff_ms`, `read_only_only` and `idempotent` declarations.
Automatic provider retry is allowed only for transient timeout/transport
failures, only inside the remaining operation deadline, and only when the
resolved effect is read-only or the capability explicitly declares the
operation idempotent. Validation, policy, scope, unavailable dependency and
unknown side-effect outcomes are never blindly retried. Every attempt remains
visible in `provider_attempts` and the final Observation remains truthfully
`error` or `unknown` when the bounded retry budget is exhausted.

HTTP observations for `408`, `425`, `429`, `502`, `503` and `504` carry
`retryable=true` because resource allocation and rate-limited hosted services
may fail transiently. This does not by itself authorize an automatic mutation
retry: read-only requests may use the bounded provider loop, while a write such
as target start/stop may be retried only after the caller reconciles state and
the provider contract declares that operation idempotent.

Dynamic or lease-bound targets are not stable identities across reset. A
platform-owned ephemeral target uses the existing monotonic generation handle;
a provider-assigned endpoint is valid only for the lease instance returned by
that provider. After stop, reset, replacement, or an ambiguous timeout, the
model must reconcile through an authoritative status/list operation and discard
the previous endpoint before reusing an address. Evidence and findings retain
the target value proven at the time of observation, while recovery must not
silently attach old evidence to a newly provisioned endpoint.

When a provider operation may have applied despite a missing response, the
runtime guidance must tell the model to reconcile state before retrying. If the
environment itself may have been damaged by the Agent's actions, recovery uses
the provider/platform reset, reprovision or cleanup path and verifies readiness
before further mutation. If no supported reset/readiness proof exists, the Run
stops with an explicit blocker instead of mutating an unverifiable environment.
These rules are generic to every dynamic target provider and contain no
benchmark-name or product-specific branching.

When a declarative external-target lifecycle is configured, the platform owns
its start, stop, status reconciliation, generation and cleanup proof. Only the
root Agent may receive the optional `target.lifecycle.reset` capability, and
only when the lifecycle contract declares a reset policy. The capability accepts
no URL, credential, scope or lifecycle arguments. The platform must prove the
current generation inactive before starting and verifying the next generation,
must retain an unverified failure rather than binding a new address, and returns
a `target_reset` Observation with only the verified generation/current endpoint
projection. Calls that mention a retired endpoint in a runtime-visible network
argument are rejected while recovery is pending; delegated target Observations
while ready are annotated with the platform generation. Missing reset
declarations, invalid control responses and reconciliation mismatches fail
closed instead of falling back to model-authored lifecycle calls.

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

