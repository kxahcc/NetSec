# Runtime V3 Architecture and Maintenance Map

Authority: root `最终改进方案.md`, Phases 1-8 and the executable contracts in
this directory.

Phase 3 implementation must follow
[22-phase-3-implementation-blueprint.md](22-phase-3-implementation-blueprint.md)
for slice sequencing and acceptance evidence.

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
| `runtime_v3/arguments.py` | Capability input schema validation and single declared-target resolution | Tool choice, scope policy decisions or mutation lifecycle |
| `runtime_v3/execution_limits.py` | Platform-owned capability deadline propagated through provider calls | Retry policy, terminal state or model prompts |
| `runtime_v3/event_store.py` | Durable ordered events, snapshots, leases | Vulnerability inference or model prompts |
| `runtime_v3/tool_runtime.py` | Scope, policy, approval gate, effects, automatic per-target mutation lifecycle, artifacts and evidence capture | Choosing tools or accepting claims |
| `runtime_v3/session_scope.py` | Run-scoped interactive session identity: shared by parent/child within one Run and isolated across Runs | Authentication state, tool choice, policy or durable evidence |
| `runtime_v3/capability_packs.py` | Allowed/active pack catalog, search/activation and cleanup hooks | Benchmark policy or model preference |
| `runtime_v3/domain_packs.py` | Declarative domain capabilities and persistent session handlers | Kernel lifecycle or durable truth |
| `runtime_v3/domain_primitives.py` | Pure first-party crypto/binary/forensics/CTF inspection primitives | Workflow state, claim acceptance or target exploration policy |
| `runtime_v3/capability_pack_support.py` | Shared workspace input confinement and read-only pack descriptor helpers | Capability selection, scope policy or target exploration |
| `runtime_v3/api_graphql_pack.py` | GraphQL SDL/introspection schema parsing and factual operation/type projection | Network probing, exploit reasoning or workflow sequencing |
| `runtime_v3/source_graph_pack.py` | Bounded source symbol/import/Python-call graph parsing | Vulnerability conclusions, tool selection or fixed analysis stages |
| `runtime_v3/binary_format_pack.py` | PE/Mach-O structural metadata parsing | Exploit development, shell execution or acceptance decisions |
| `runtime_v3/sqlite_forensics_pack.py` | Isolated-copy SQLite schema/sample/quick-check inspection | Original-evidence mutation or forensic conclusions |
| `runtime_v3/crypto_rsa_pack.py` | Bounded RSA parameter/factor structural computation | Challenge-specific answer selection or target exploration |
| `runtime_v3/cloud_iac_pack.py` | Terraform JSON plan/state action and metadata projection without raw values | Cloud command execution or resource mutation |
| `runtime_v3/repair_project_pack.py` | Project manifest, dependency, declared-command and test-surface inspection | Executing build/test commands or choosing a repair workflow |
| `runtime_v3/ad_ldif_pack.py` | LDIF record parsing and sensitive directory-attribute redaction | Live LDAP probing or identity acceptance decisions |
| `runtime_v3/external_domain_tools.py` | Fixed-argv wrappers around installed read-only domain CLIs | Shell-command synthesis, policy decisions or target state |
| `runtime_v3/approvals.py` | Action-bound approval identity, expiry and durable decision semantics | Target exploration |
| `runtime_v3/evidence.py` | Evidence/claim/verdict/finding canonical chain | Shell, HTTP or browser execution |
| `runtime_v3/context.py` | Stable prompt prefix and append-only model workboard | Durable truth or report authority |
| `runtime_v3/memory.py` | Scope-bound cross-run recall/remember ports and SQLite persistence | Competition policy, model-visible platform handles |
| `runtime_v3/viewmodel.py` | Read-only projection from one event-store snapshot | Writes or terminal inference from UI text |
| `runtime_v3/reporting.py` | Report projection and provenance | Judge acceptance |
| `services/control_plane/.../runtime_v3_model_runtime.py` | Planner provider call, JSON protocol repair and usage metering | Objective acceptance or lifecycle |
| `services/control_plane/.../runtime_v3_verification.py` | Claim Judge and Outcome Verifier roles | Tool execution or terminal publication |
| `services/control_plane/.../runtime_v3_bundle.py` | Declarative bundle data, task pack mapping, MCP naming and adapter scope/contract validation | Active run lifecycle or model reasoning |
| `services/control_plane/.../runtime_v3_execution.py` | Product manager: provider/tool composition, lifecycle and recovery | Kernel invariants or benchmark literals |
| `services/control_plane/.../runtime_v3_product_store.py` | R2 product metadata: immutable project config snapshots, WorkSession versions, rebuildable run index | Run status, evidence, verdict or terminal truth |
| `services/control_plane/.../runtime_v3_resource_policy.py` | Global-to-project-to-run resource narrowing and project defaults | Global resource installation, model routing or Kernel decisions |
| `services/control_plane/.../runtime_v3_capability_results.py` | Structured capability-result normalization into provenance-bearing assets, coverage, signals and delivery facts | Claim acceptance, Judge authority or target exploration |
| `services/control_plane/.../runtime_v3_project_read_model.py` | Rebuildable project assets, coverage, findings, reports, delivery outcomes and dossier projection | A second execution truth, re-grading verdicts or static product data |
| `services/control_plane/.../route_runtime_v3_product.py` | Project, WorkSession, resource-policy and project read-model API surface | Kernel execution, report verdicts or direct terminal writes |
| `services/control_plane/.../runtime_v3_environment.py` | Single-source loader for V3 paths, context limits, memory policy, environment defaults and capability packs | Task-specific reasoning or active pack selection |
| `services/control_plane/.../runtime_v3_reconciliation.py` | One-way repair of the control-plane compatibility task from durable V3 truth | Writing execution state back into V3 |
| `services/control_plane/.../agent_model_builder.py` | LLM provider construction and bounded intake/hypothesis/verdict prompts | Task lifecycle, report acceptance, target exploration |
| `services/control_plane/.../agent_context_service.py` | Agent context assembly, knowledge/skill projection and operator-intake compatibility | Route composition, task mutation or acceptance |
| `services/control_plane/.../agent_knowledge_context.py` | Bounded skill-body and knowledge-query/search projections | Context lifecycle, target exploration or acceptance |
| `services/control_plane/.../agent_context_text.py` | Bounded context text and MCP-catalog index projection | Lifecycle, task mutation or tool execution |
| `services/control_plane/.../agent_prompt_projection.py` | Role guidance, transition evidence and bounded prompt brief | Durable context facts or execution authority |
| `services/control_plane/.../agent_proposal_services.py` | Proposal evaluation, tool catalog projection and evidence-learning persistence | Terminal state or Judge authority |
| `services/control_plane/.../stage1_web_services.py` | Stage1 correlation, web probe, coverage and session projections | Stage2 execution or graph orchestration |
| `services/control_plane/.../agent_framework_obligation_runtime.py` | Obligation experiment, verdict, proof and closure lifecycle | HTTP composition or UI projection |
| `services/control_plane/.../control_plane_runtime_services.py` | Runtime status, cockpit, readiness and worker-pool projections | Task mutation or run lifecycle ownership |
| `services/control_plane/.../report_writer_service.py` | Report writer enqueue/run/recovery, lifecycle events and benchmark submission orchestration | Judge acceptance or V3 execution truth |
| `services/control_plane/.../report_draft_maintenance.py` | Draft watermark, maintenance-event filtering and automatic draft gate | Writer execution or report-content authorship |
| `services/control_plane/.../report_coverage_analysis.py` | Capability, hypothesis and canonical/obligation coverage analysis | Report assembly, terminal state or acceptance |
| `services/control_plane/.../benchmark_verdict_service.py` | Benchmark oracle contract discovery, submission and verdict normalization | Benchmark-specific Host exploration or accepted success |
| `services/control_plane/.../coverage_evidence_service.py` | Coverage-gap, channel-terminal and target-bound evidence read models | Mutation, acceptance or terminal state |
| `services/control_plane/.../agent_runtime_projection.py` | Task lifecycle, worker and runtime-snapshot projection helpers | Scheduling truth, lease mutation or run authority |
| `services/control_plane/.../runtime_dispatch_projection.py` | Runtime dispatch and worker-pool event read models | Dispatch execution or policy decisions |
| `services/control_plane/.../mcp_event_projection.py` | MCP call/resource event names and payload projections | MCP transport, approval or scope enforcement |
| `services/control_plane/.../framework_production_status.py` | Graph production-service status and generation projections | Lifecycle mutation or benchmark policy |
| `services/control_plane/.../app_auth_composition.py` | Auth backend, router and multi-tenant guard assembly | Identity data ownership or route business logic |
| `services/control_plane/.../app_cold_start.py` | Best-effort post-listen projection warming | Readiness, durable state or request correctness |
| `services/control_plane/.../app_service_builders.py` | Core and knowledge service graph construction | Request state, task lifecycle or domain decisions |
| `services/control_plane/.../console_asset_routes.py` | Console static assets, artifact preview and entry routing | API truth or business projections |
| `services/control_plane/.../web_assessment_normalization.py` | Web-assessment service observation normalization | Stage1 execution or finding acceptance |
| `services/control_plane/.../web_runtime_integration.py` | Web/MCP adapter arguments, browser sessions and CVE enrichment | Runtime lifecycle or target selection |
| `services/control_plane/.../stage2_handoff_service.py` | Stage2 selection, handoff construction and checkpoint lifecycle | Knowledge projection or report authorship |
| `services/control_plane/.../host_action_contracts.py` | Host action lineage, identity and target-binding contracts | Task execution or lifecycle mutation |
| `services/control_plane/.../runtime_explicit_task_projection.py` | Explicit-task projection, claim serialization and Host facts | Execution authority or acceptance |
| `services/control_plane/.../flow_state_projection.py` | Read-only flow-state, phase and LLM-usage projection | Route mutation or Host execution |
| `services/control_plane/.../asset_graph_projection.py` | Canonical asset-graph and service-label projection | Discovery execution or approval |
| `services/control_plane/.../agent_runtime_sessions.py` | Task-to-session/context projection | Task mutation, leases or terminal state |
| `services/control_plane/.../mission_report_projection.py` | Mission/report read projection and live-report cache | Report acceptance or runtime truth |
| `services/control_plane/.../report_writer_projection.py` | Frozen-fact report markdown assembly and bounded prompts | Evidence acceptance, terminal state or store mutation |
| `services/control_plane/.../report_builder.py` | Report fact assembly, metrics composition and section orchestration | Evidence acceptance, tool execution or V3 lifecycle truth |
| `services/control_plane/.../route_runtime_v3.py` | Auth, request/response transport, stable API shape | Lifecycle inference or direct state mutation |
| `services/control_plane/.../route_engagements_misc.py` | Engagement route transport grouped by lifecycle/action/resource/analysis registrars | Domain decisions, target selection or settlement |
| `services/control_plane/.../route_knowledge.py` | Knowledge source/catalog/document transport registrars | Knowledge truth inference or ingestion policy ownership |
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

V3 run/event/checkpoint state is the execution truth. The control-plane
`AgentRuntimeTask` is a compatibility/read projection. A missed callback or
process crash is repaired by `runtime_v3_reconciliation.py`; control-plane task
metadata never overrides V3 run state. The frontend consumes the explicit
`AgentRuntimeTask.runtime_v3_run_id` field, with metadata fallback only for
historical records.

Model-visible context contains semantic evidence/memory summaries and
availability indicators only. Observation, evidence, artifact and memory
handles remain platform-internal and are automatically bound by the platform.

The four historical aggregates (`app.py`, `app_helpers.py`,
`agent_framework_bridge.py`, `agent_runtime.py`) remain import-compatible
facades, not ownership sinks. Mechanical line-count guards block new behavior
from being added there; new behavior belongs in the projection/service module
that owns it.

Strict aggregate ceilings are `app.py <= 2,700`, `app_helpers.py <= 3,100`,
`agent_framework_bridge.py <= 2,450`, and `agent_runtime.py <= 2,600` physical
lines. The same gate also caps nonblank lines, `create_app <= 850` lines and
owned service functions at 650 lines, so blank-line movement cannot satisfy the
ceiling. Owned service files are capped at 3,000 lines and must own one
lifecycle/projection family rather than become replacement monoliths.
Across the control-plane package, every non-test source file is capped at
3,200 lines and every top-level function at 650 lines, except `create_app`
at 850. Route composition functions must delegate to named registrar groups
instead of accumulating every endpoint in one closure.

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
| New challenge files/attachments | task package under the configured package root |
| New tool family or provider | capability pack/tool provider |
| New native tool family | declarative capability descriptor plus provider handler; never a V2 ToolSpec bridge |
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
default runtime catalog defines active packs; task type is only an
evaluation/report classification and cannot change the tool catalog. Dynamic search can activate only packs inside the ceiling. Preflight then removes locally unavailable capabilities and
projects the reason into the workboard. Persistent browser and shell resources
are registered as pack cleanup hooks and are closed on terminal, cancel and
manager-exit paths.

Agent profiles are role/Skill/context data. Their tool policy is advisory and
does not filter executable capabilities. The kernel, context and model prompt all
consume the same task-pack/environment catalog, so changing `task_type` cannot
silently remove shell, binary, web or crypto tools from an otherwise authorized
run.

The model transcript is an append-only action/observation stream. Prior actions
are projected as assistant messages and observations as user messages. Artifact
content remains outside the prompt and is read on demand through
`artifact.read` and an opaque resource reference.

Evaluator submission/oracle endpoints use a control-endpoint scope declared by
the trusted adapter. This scope is not merged into target-tool scope and is not
available to ordinary target capabilities.

Each product run uses a task-specific workspace beneath the configured workspace
root. A declared `task_package` is copied only from the configured package root;
absolute paths and traversal are rejected before model execution.

