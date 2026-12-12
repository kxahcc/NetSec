# Runtime V3 Architecture and Maintenance Map

Authority: root `最终改进方案.md`, Phases 1-8 and the executable contracts in
this directory.

## Purpose

This map defines where a change belongs. A target, benchmark or tool integration
must not require edits in more than its adapter/capability boundary. A lifecycle
change belongs in the control plane. A projection change belongs in the
ViewModel/API/UI boundary. Kernel changes are reserved for execution semantics
shared by every task.

## Dependency direction

```text
contracts
  <- runtime_v3 core
       <- control-plane composition
            <- HTTP/API transport
                 <- frontend projection
```

Dependencies may only point left. The core must never import the control plane,
API routes, frontend code or the legacy Host loop. API routes must not infer
terminal state or mutate event payloads directly.

## Module ownership

| Module | Owns | Must not own |
| --- | --- | --- |
| `packages/contracts/netsec_runtime_v3_contracts` | Stable schemas and enums | I/O, providers, policy decisions |
| `runtime_v3/kernel.py` | Model/action loop, checkpoint integration, terminal publication | Provider selection, HTTP auth, UI state |
| `runtime_v3/event_store.py` | Durable ordered events, snapshots, leases | Vulnerability inference or model prompts |
| `runtime_v3/tool_runtime.py` | Scope, policy, approval gate, effects, artifacts, evidence capture | Choosing tools or accepting claims |
| `runtime_v3/capability_packs.py` | Allowed/active pack catalog, search/activation and cleanup hooks | Benchmark policy or model preference |
| `runtime_v3/domain_packs.py` | Declarative domain capabilities and persistent session handlers | Kernel lifecycle or durable truth |
| `runtime_v3/approvals.py` | Action-bound approval identity, expiry and durable decision semantics | Target exploration |
| `runtime_v3/evidence.py` | Evidence/claim/verdict/finding canonical chain | Shell, HTTP or browser execution |
| `runtime_v3/context.py` | Stable prompt prefix and append-only model workboard | Durable truth or report authority |
| `runtime_v3/viewmodel.py` | Read-only projection from one event-store snapshot | Writes or terminal inference from UI text |
| `runtime_v3/reporting.py` | Report projection and provenance | Judge acceptance |
| `services/api/.../runtime_v3_model_runtime.py` | Planner provider call, JSON protocol repair and usage metering | Objective acceptance or lifecycle |
| `services/api/.../runtime_v3_verification.py` | Claim Judge and Outcome Verifier roles | Tool execution or terminal publication |
| `services/api/.../runtime_v3_bundle.py` | Declarative bundle data, task pack mapping, MCP naming and adapter scope/contract validation | Active run lifecycle or model reasoning |
| `services/api/.../runtime_v3_execution.py` | Product manager: provider/tool composition, lifecycle and recovery | Kernel invariants or benchmark literals |
| `services/api/.../runtime_v3_environment.py` | Environment profile loading and provider/pack catalog | Task-specific reasoning or active pack selection |
| `services/api/.../runtime_v3_tool_bridge.py` | Reviewed V2 ToolSpec to V3 capability-pack adaptation | Kernel policy, evidence acceptance or benchmark logic |
| `services/api/.../route_runtime_v3.py` | Auth, request/response transport, stable API shape | Lifecycle inference or direct state mutation |
| `apps/web/.../runtime-v3-*` | Stable ViewModel display and operator controls | Internal debt/settlement/repair DSL |

## State ownership

```text
model       -> action proposal
platform    -> scope, approval, policy and terminal decision
tool runtime-> observation, effect classification and cleanup facts
evidence    -> immutable evidence identity
judge       -> semantic verdict
verifier    -> objective completion against OutcomeContract
evaluator   -> external accepted/rejected/pending verdict
report      -> projection bound to one terminal source snapshot
viewmodel   -> read-only projection of the above
```

No consumer may create a second aggregate truth. Every projection that combines
task, run row and events must use `RuntimeV3SQLiteStore.projection_snapshot()`.

## Approval lifecycle

```text
requested(pending, action hash, target, risk, scope hash, original expiry)
  -> approved | rejected | expired
  -> durable APPROVAL_DECIDED
  -> restored before any post-restart decision
```

The expiry belongs to the original request and never moves on repeated checks.
An expired or unknown approval cannot be approved later. The UI may display and
decide a pending approval, but the platform remains the authority for expiry and
scope binding.

## Change placement

| Change | Required location |
| --- | --- |
| New benchmark/CTF submission schema | task adapter/config |
| New tool family or provider | capability pack/tool provider |
| Reviewed ToolSpec disposition | `runtime-v3-tool-migration.yaml`, never a kernel branch |
| New terminal rule shared by all tasks | core contract + kernel tests + replay |
| New product lifecycle/recovery behavior | control-plane manager |
| New proof/evidence display | ViewModel, API and UI |
| New release oracle | gate/closure ledger, never runtime exploration policy |

## Release evidence chain

```text
design contract
  -> requirement ledger with verification_scope
  -> affected tests/replay
  -> clean full regression + holdout
  -> exact package + same-package checks
  -> release admission
  -> separately authorized live acceptance
```

Kernel/adapter tests cannot close a product blocker. Phase 8 blocking
requirements must use `product` or `live` verification scope. A green test suite
without this traceability is not release evidence.

## Provider adaptation

Capability provider chains are resolved against both the execution environment
and the handlers that actually exist. An advertised provider without a handler
is skipped. Read-only capabilities may fall back to the next provider after a
timeout, transport failure or explicitly fallback-safe observation. Mutating
capabilities never fall back after a possible effect; they return an explicit
transport/effect error for readback and cleanup.

Environment profile `allowed_packs` is a catalog ceiling. The task adapter or
task-type default selects active packs; dynamic search can activate only packs
inside the ceiling. Preflight then removes locally unavailable capabilities and
projects the reason into the workboard. Persistent browser and shell resources
are registered as pack cleanup hooks and are closed on terminal, cancel and
manager-exit paths.

