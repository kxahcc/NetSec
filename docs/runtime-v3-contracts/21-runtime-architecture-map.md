# Runtime V3 Architecture Map

This map names the live Runtime V3 owners. Paths describe the repository after
the V2 cutover; retired V2 compatibility modules are not part of the product
tree.

## Dependency direction

```text
apps/web
  -> services/control_plane
  -> packages/contracts

services/control_plane
  -> services/execution
  -> services/knowledge
  -> services/skills
  -> services/web_intel
  -> agent.runtime public facade
  -> packages/contracts

services/cli
  -> agent.runtime public facade
  -> packages/contracts

agent/runtime facade
  -> agent/kernel
  -> agent/harness
  -> agent/runtime
  -> agent/providers
  -> agent/tools
  -> agent/verification
  -> packages/contracts
```

`agent/` never imports FastAPI, control-plane stores, service packages or web
routes. Service layers may consume Agent public APIs and contracts, never the
reverse.

## Runtime owners

| Path | Owns | Must not own |
| --- | --- | --- |
| `agent/kernel/kernel.py` | Model/tool/observation control loop and step execution | Target discovery policy, domain workflows, report authorship |
| `agent/kernel/action_contract.py` | Native function-calling action shape and capability argument contract | Model-private DSL or platform handles |
| `agent/kernel/termination.py` | Terminal candidate rules and truthful outcome classification | Browser/HTTP/tool execution |
| `agent/kernel/outcomes.py` | OutcomeContract interpretation | Target-specific success rules |
| `agent/kernel/live_context.py` | Live/sustained context policy validation | Project authorization storage |
| `agent/harness/context.py` | Stable prefix, workboard and append-only model context projection | Durable event truth |
| `agent/harness/context_compaction.py` | Bounded exceptional compaction preserving durable pointers | History deletion |
| `agent/harness/prompt_composer.py` | Preset, Role, target context and delivery prompting | Workflow step sequences |
| `agent/harness/memory.py` | Scope-bound recall/remember ports and persistence | Competition cross-Run leakage |
| `agent/harness/delegation.py` | Parent/child agent delegation contracts and budget narrowing | Independent child truth or unbounded recursion |
| `agent/harness/harness_registry.py` | Preset/Role resolution and AgentInstance binding | Static per-domain tool whitelists |
| `agent/runtime/event_store.py` | Append-only RunEvent history, checkpoints and projections | Report content or UI state |
| `agent/runtime/approvals.py` | Approval identity, expiry and durable decisions | Model self-approval |
| `agent/runtime/scope.py` | Complete target parsing and authorization envelope | URL-name heuristics that widen scope |
| `agent/runtime/sustained_operation.py` | Operation coordination and lease-bound durable continuation | A second agent runtime |
| `agent/providers/provider.py` | Model provider port and adaptation | Kernel termination rules |
| `agent/providers/providers.py` | Low-level local/container/SSH/browser/HTTP process and provider adapters | Control-plane environment selection or resource policy |
| `agent/runtime/tool_runtime.py` | Capability invocation, scope/effect/evidence junction and observation normalization | Model-generated payload-specific workflows |
| `agent/runtime/capabilities.py` | Capability registry, provider chains, environment preflight and model-visible capability projection | Domain task branching |
| `agent/tools/capability_packs.py` | Pack registry and progressive capability disclosure | Global resource enablement policy |
| `agent/verification/evidence.py` | Evidence ledger and canonical binding | Tool execution |
| `agent/verification/viewmodel.py` | Deterministic read-only Run ViewModel projection | Mutating execution truth |
| `agent/verification/reporting.py` | Evidence-bound report projection and provenance | Judge authority or new facts |
| `services/control_plane/.../runtime_v3_model_runtime.py` | OpenAI-compatible provider call, protocol repair and usage metering | Objective acceptance or lifecycle |
| `services/control_plane/.../runtime_v3_verification.py` | Model-backed Judge and Outcome Verifier composition | Tool execution or terminal publication |
| `services/control_plane/.../runtime_v3_bundle.py` | Runtime bundle data, MCP capability naming and adapter scope/contract helpers | Active Run lifecycle or model reasoning |
| `services/control_plane/.../runtime_v3_execution.py` | Run Manager: composition, durable start/recover/pause/resume/cancel and report closure | Kernel invariants, target literals or domain workflows |
| `services/control_plane/.../runtime_v3_defaults.py` | Product defaults for paths, context limits, memory and capability-pack defaults | Environment adapter selection or target policy |
| `services/execution/.../profiles.py` | Declarative environment profiles, default environment and conflict-free resolution | Kernel or model decisions |
| `services/execution/.../adapters.py` | Local/container/SSH process and browser adapter selection for a resolved environment | Unrequested Host fallback when isolation is required |
| `services/control_plane/.../runtime_v3_product_store.py` | Project, WorkSession, immutable config snapshots and rebuildable run index | Run status, evidence, verdict or terminal truth |
| `services/control_plane/.../runtime_v3_resource_inventory.py` | Global resource inventory, project defaults and policy validation | Global installation, model routing or Kernel decisions |
| `services/control_plane/.../runtime_v3_run_resource_resolution.py` | One Run's frozen resource selection inside project policy and environment limits | A second project or environment authority |
| `services/web_intel/netsec_web_intel_service/` | Domain/URL/host/ASN parsing and Recon/Web/OSINT result normalization | Control-plane stores, FastAPI, Agent loop or fixed workflow |
| `services/control_plane/.../runtime_v3_capability_results.py` | Aggregate domain normalizers into project asset/coverage/finding/delivery projections | Claim acceptance, Judge authority or target exploration |
| `services/control_plane/.../runtime_v3_project_read_model.py` | Rebuildable project assets, coverage, findings, reports, outcomes and dossier | A second execution truth |
| `services/control_plane/.../route_runtime_v3_product.py` | Project, WorkSession, resource-policy and project read-model API surface | Kernel execution or direct terminal writes |
| `services/control_plane/.../route_runtime_v3.py` | Runtime Run read/control transport, timeline, artifacts and approval endpoints | Lifecycle inference or report authority |
| `services/control_plane/.../mcp_tool_call.py` | Transport for approved external MCP tools/call operations | Connector approval policy or model tool selection |
| `services/knowledge/netsec_knowledge_service/` | Knowledge ingestion, retrieval, citations and graph/search projections | Agent prompt ownership |
| `services/skills/netsec_skill_service/` | External Skill indexing, search and resource loading | Runtime workflow logic |
| `apps/web/src/` | Operator console over stable product and RunViewModel APIs | Internal obligation/debt/settlement/repair DSL |

## Provider adaptation

Model calls enter through `agent/providers/provider.py` and
`agent/providers/model_runtime.py`. Runtime V3 exposes native provider tool
schemas; provider-specific response fields are normalized at the adapter edge,
never exposed as a platform-owned action DSL. Process, HTTP, browser and MCP
providers return normalized observations through Tool Runtime.

## Approval lifecycle

The model may propose a tool action. Tool Runtime resolves capability,
arguments, scope and effect class; the approval port records pending/approved/
rejected/expired decisions with durable identity. Approved side effects are
executed at most once under idempotency and lease rules. Mutation evidence is
closed only by baseline plus compensating rollback and same-path post-rollback
readback.

## Verification and terminal owners

- **Verifier**: objective completion against OutcomeContract.
- **Judge**: semantic support for a model claim using canonical evidence only.
- **Evaluator**: independent external accepted/rejected/pending/unknown verdict.
- **Kernel/termination**: truthful RunStatus and TerminationReason.
- **Report projection**: evidence-bound markdown and provenance from one
  terminal snapshot.

No model narrative, HTTP 200 response, missing provider, exhausted budget or
UI projection can manufacture success.

## State ownership

```text
model        -> semantic action proposal
platform     -> scope, approval, policy and terminal decision
tool runtime -> normalized observation, effect class and cleanup facts
evidence     -> immutable evidence identity
judge        -> semantic verdict
verifier     -> objective completion against OutcomeContract
evaluator    -> external accepted/rejected/pending verdict
report       -> projection bound to one terminal source snapshot
viewmodel    -> read-only projection of canonical state
```

Project assets, coverage, findings, reports and delivery outcomes are
rebuildable projections over canonical Runtime V3 Runs and events. They are not
an execution or verdict authority.

## Phase 8 blocking

Release acceptance is blocked unless the exact committed tree passes the
affected unit/guard/golden/fault gates, frontend build and Kali deployment smoke
checks, with no V2 compatibility facade, fixed workflow DSL, benchmark-specific
Kernel branch or Host-fallback environment shortcut. Live runs are acceptance
evidence only; they are never the integration debugger.
