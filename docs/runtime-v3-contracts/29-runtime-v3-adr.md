# Runtime V3 Architecture Decision Record

Status: accepted  
Authority: `docs/design/runtime-v3-authoritative-design.md`

## Context

The V2 control path mixed model exploration with platform-owned workflow state.
It exposed debt, obligation, repair-shape and settlement concepts to the model,
rebuilt prompt history repeatedly, and required target-specific code changes
when capabilities or benchmarks changed. The result was both poor prompt-cache
reuse and fragile end-to-end execution.

## Decision

Runtime V3 is one autonomous security Agent platform with a shared execution
core:

```text
contracts
  + AgentKernel / Context / Memory / Recovery
  + ToolRuntime / scope / policy / approval / mutation lifecycle
  + EvidenceLedger / Judge / objective Verifier / EvaluatorPort
  + Report Runtime
  + ExecutionEnvironment / provider chains
  + Role, Skill, capability pack and task adapter data
```

The model owns exploration, mechanism selection, tool choice, arguments and
semantic claims. The platform owns scope, authorization, tool execution,
evidence identity, mutation/cleanup state, evaluator authority, terminal state
and report provenance. The model acts through provider-native function calls:
one call, or a bounded ordered batch of allowed calls, selected from the active
capability functions and allowed semantic control functions
(`record_observation`, `reflect`, `delegate`, `submit_solution`, `ask`, `finish`).
Batches drain in provider order before the next model invocation and do not
synthesize extra model-call or token accounting; `finish`/`ask` ends later calls
in the same batch and queues are run-scoped across delegation. There is no custom model
action JSON envelope or per-command parser. Internal obligation, debt, settlement,
session, evidence and mutation handles do not enter tool arguments or context.

The append-only event stream is the durable source of truth. Projections,
checkpoints, reports, approvals and recovery consume that stream; they do not
create a second execution authority. The immutable context prefix contains task,
Role/Skill and terminal semantics, followed by a deterministic professional
command catalog. Active capabilities and allowed control actions are rendered by
the provider as native function definitions and change only on pack activation
or execution availability changes. Assistant history is replayed as native
`tool_calls` plus paired tool observations, never as stored platform JSON or a
transcript wrapper. Per-turn state, compressed evidence pointers and pending work
stay in the bounded volatile tail so prompt-cache reuse remains high, including
the serialized tool definitions.

Traditional capability pack, provider, and adapter boundaries remain
declarative. A new domain or benchmark adds capability descriptors, providers,
Roles/Skills and adapter data. It does not add a Kernel branch, command parser,
Judge identity rule, settlement path or frontend workflow.

Tool execution is schema-driven. The platform validates declared arguments,
resolves the same target field the provider consumes, enforces scope and policy,
applies approval and capability timeout limits, captures bounded artifacts and
derives evidence. External side effects use an automatic per-target lifecycle:
read-only baseline observation, side-effecting action, same-target compensating
action, and a fresh read-only readback. The model receives natural-language
guidance for unresolved cleanup but never supplies cleanup identities. An
unresolved mutation blocks successful completion and is reported truthfully as
partial.

Execution is environment-neutral. Local VM, container, platform sandbox, SSH,
MCP and Python/QuickJS are selected through declared ExecutionEnvironment
profiles and provider chains. No Agent core path assumes the development Kali
filesystem or a fixed tool binary location.

## Rejected alternatives

- Per-domain Kernel workflows were rejected because they duplicate state
  machines and regress cross-domain reuse.
- Model-maintained cleanup or settlement identifiers were rejected because they
  make the platform DSL part of the reasoning task and create unclosable debt.
- Unbounded tool output and post-hoc truncation were rejected because provider
  memory and latency must be bounded before an observation exists.
- Prompt history rewrites were rejected because they destroy cache reuse and
  recovery consistency.

## Consequences

Every phase gate is executable and bound to a clean commit. A feature is not
complete because a DTO or helper exists: it needs a real execution-path
consumer, negative/fault tests, replay or handoff evidence, and no capability,
context, cache or terminal regression. Live runs are acceptance only and never
replace offline failure closure.
