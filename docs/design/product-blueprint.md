# NetSec Agent V3 Product Blueprint

Status: R0 multi-agent product baseline (2026-12-18); R0 Harness/decision
design frozen after cross-document audit; R1 implementation is not started.
Authority: root [`最终改进方案.md`](../../最终改进方案.md). This document is the
maintained product/UI supporting design for entities, page responsibilities,
operator workflows and collected result surfaces. Runtime execution, evidence,
authority and terminal semantics remain governed by
[`docs/runtime-v3-contracts/`](../runtime-v3-contracts/README.md).

R0 multi-agent/Harness execution details are defined in
[`agent-harness-blueprint.md`](agent-harness-blueprint.md); cross-domain
structured results and verification layers are defined in
[`capability-result-test-matrix.md`](capability-result-test-matrix.md).
Frontend interaction, task tracking, context/decision display, Agent Tree and
browser-acceptance requirements are defined in
[`frontend-experience-blueprint.md`](frontend-experience-blueprint.md).

This blueprint defines the overall product model. Each module below still needs
its own detailed design before implementation; page layout, endpoint payloads,
schema migrations and component contracts are intentionally deferred to those
module designs.

## 1. Purpose and boundary

### 1.1 Goals

The platform must have one coherent product model regardless of whether work is
started from free-form Agent Chat, a structured Professional Mode task, a
project page, or a benchmark/CTF adapter:

- projects persist authorization, RoE, quotas, enabled resources and cumulative
  results across many runs;
- Agent Chat is the low-friction, model-led entry that can create or join a
  project only after explicit authorization confirmation;
- Professional Mode is the controlled, structured entry that operates on an
  existing project and has its own task-tracking sessions;
- Project Management owns project lifecycle and project-level resource policy;
- Project Tasks is the project-scoped run management surface, not a global
  catch-all task list;
- Assets, Analytics and Reports are project-aware views over immutable
  run-level evidence and rebuildable project projections;
- MCP connectors, Skills and Knowledge are global system resources with an
  explicit project-level allowlist and a run-level selection subset;
- every displayed value must have a real runtime or product producer. A page
  must never invent findings, assets, coverage or success from prose or empty
  placeholders.

### 1.2 Non-goals

- No V2 Host/DeepTest workflow is restored behind a new label.
- No benchmark-specific branch, fixed tool sequence or model command DSL is
  added to the kernel, Judge, settlement or frontend business logic.
- “Benchmark” is not a project mode. Official evaluator/oracle submission is a
  task/run delivery and verification contract selected from registered
  adapters and capabilities.
- Project-level configuration must not expose global-only settings such as
  model-route defaults, storage paths or service health.
- A polished panel is not accepted without a real result producer and stable
  read projection.

### 1.3 Decision precedence

1. Root `最终改进方案.md` and executable Runtime V3 contracts.
2. This product blueprint for entity ownership, page purpose, navigation,
   operator safety and result presentation.
3. Module detailed designs.
4. Frontend implementation and visual styling.

If a lower layer conflicts with a higher layer, the higher layer wins.

## 2. Core product principles

1. **Project is authorization and persistence.** A project is the durable
   boundary for targets, RoE, quotas, enabled resources and cumulative security
   results.
2. **Session is context.** Agent conversations and professional task sessions
   preserve operator intent and history. They do not weaken or widen project
   authorization.
3. **Run is one execution attempt.** A Runtime V3 Run freezes its objective,
   task type, Agent profile, environment, capability selection, scope snapshot,
   adapter and verification summary. Run truth stays in the append-only V3
   event store.
4. **Confirmation owns expansion.** New projects, wider authorization, new
   external submission channels and newly enabled high-risk resources require
   explicit operator confirmation. A model cannot silently create an expanded
   scope.
5. **Global resource -> project enablement -> run selection.** The system
   installs/defines capabilities once. A project enables a permitted subset. A
   run selects only from that project-enabled subset.
6. **Evidence before presentation.** Assets, findings, coverage, delivery
   attempts and reports are projections with provenance. They are never free
   text guessed by the UI.
7. **Progressive disclosure.** The primary workflow shows only the choices the
   operator needs now; RoE details, quotas, adapters, task packages, advanced
   capability packs and submission contracts are expanded on demand.
8. **One primary action per page.** A page may have secondary links, but only
   one visually dominant action consistent with its responsibility.
9. **Truthful empty and failure states.** Missing capability output is shown as
   not collected/unavailable, never as zero findings or “no risk”.
10. **No second truth.** Project cumulative views are rebuildable projections
    of canonical run events/evidence plus project configuration. They cannot
    become a competing execution or verdict authority.

## 3. Product entities and ownership

### 3.1 Entity map

```text
Global resources
  MCP connectors / Skills / Knowledge sources / capability packs / models
                         |
                         v  installed and globally approved
Project (persistent authorization and result container)
  scope snapshot / RoE / quotas / project resource policy
     |-- Agent Chat WorkSession(kind=agent_chat)
     |       `-- Run(s)
     |-- Professional Task WorkSession(kind=professional_task)
     |       `-- frozen task delivery contract
     |             `-- Run(s)
     |-- Project Task management view (all Run sources)
     `-- Project cumulative projections
           assets / findings / coverage / reports / activity
```

### 3.2 Entity responsibilities

| Entity | User-facing meaning | Lifecycle | Authoritative owner | Current persistence mapping |
| --- | --- | --- | --- | --- |
| Global Resource | Installed MCP server, Skill, knowledge source, capability pack, environment profile or model role | Global config; installation/version changes | Control-plane config stores and registries | MCP config store, skill registry, knowledge stores, model config, pack manifests |
| Project | Persistent authorization and results container | Created/edited by operator or Agent Chat confirmation; never destroyed by a run | Control-plane project owner | `runtime_v3_projects` + immutable `runtime_v3_project_snapshots`; public identity is `project_id` |
| Project Resource Policy | Project-level subset/allowlist and non-secret binding of global resources | Edited in Project Management (or explicit approval from Agent Chat) | Control-plane project configuration | Frozen `ProjectResourcePolicy` in config snapshots and enforced during Run resource resolution |
| WorkSession | Operator work context: `agent_chat` or `professional_task` | Persistent; can own multiple Runs; independent from other session kinds | Control-plane product session layer | Versioned `runtime_v3_work_sessions` with rebuildable Run links; separated from Agent Chat and Professional Mode UI histories |
| Run | One immutable execution and evidence/terminal attempt under a project and WorkSession | Planned -> running/paused -> terminal | Runtime V3 event store | Existing Runtime V3 Run/event/SQLite store |
| AgentInstance | One actor inside a Run: root or delegated specialist with its own Preset, Role, objective, context, memory, tools and budget | Created at Run start or delegation; frozen binding; terminal with its task | Harness/runtime provenance over the same Run event stream | Implemented AgentInstance bindings, isolated working memory, delegation provenance and project Agent Tree projection |
| Delivery/Verification Contract | How this professional task defines a deliverable and who accepts it | Frozen for a Run; editing creates a new version/session activity | Declarative adapter/outcome/evaluator contract on the TaskSpec/Run | WorkSession delivery contract, frozen Run config, adapter/evaluator trace and project delivery projection |
| Evidence / Claim / Verdict / Finding | Run-level proof chain and Judge-accepted conclusions | Append-only within Run | Runtime V3 EvidenceLedger/Judge event stream | Existing Runtime V3 contracts and ViewModel |
| Project Asset Projection | Canonical project-level inventory and observed surface | Rebuilt/updated from normalized observations across Runs | Project read-model projection, derived from Run observations | Implemented rebuildable assets/coverage/findings/report/outcome projection with deterministic projection hash |
| Project Finding Projection | Cross-run accepted findings with per-run evidence lineage | Rebuilt from canonical Finding/Verdict/Evidence records; no re-grading | Project read-model projection over Runtime V3 findings | Implemented cumulative project findings plus selected-Run evidence drill-down |
| Report Archive | Project security dossier plus individual immutable Run reports | Project dossier regenerated; Run reports immutable per run/report revision | Report runtime for Run reports; project report projector for dossier | Implemented immutable Run `ReportView` and rebuildable project dossier |

### 3.3 Project mapping note

Runtime V3 product persistence uses `project_id` as the single project identity;
the `engagement_id` column and legacy `/engagements` API compatibility layer
have been retired. `ProjectScopeSnapshot` is the immutable authorization
snapshot. The product, API and UI all use “项目 / Project”; no duplicate Project
identity may be introduced.

Project edits create a new scope/configuration snapshot. Already-running and
completed Runs retain their original frozen snapshot and provenance; future
Runs use the new snapshot.

### 3.4 WorkSession kinds

The product has two visually and behaviorally separate session kinds:

- `agent_chat`: the free-form main conversation. It may start before a project
  is bound, but the first Run requires a project decision. The model may
  propose reusing an existing project or creating a new one; the operator
  confirms creation or scope expansion. Later turns can resume a Run or start
  another Run in the same project.
- `professional_task`: a dedicated tracking session for one explicitly
  configured delivery task. It requires an existing project at creation and
  cannot create a project. It owns the task's structured objective,
  delivery/verification contract, execution configuration and a separate
  tracking timeline. It must never be rendered as an Agent Chat conversation,
  and Agent Chat history must never be rendered inside it.

Runtime V3 remains unaware of these product semantics: the kernel must not
branch on `agent_chat` versus `professional_task`. A Run receives opaque
session provenance and immutable configuration; the product read layer uses
that provenance to present the correct workspace. A Professional Task Session
timeline and its status are projections over linked Run events and delivery
records; the session is not a second execution state machine.

### 3.4.1 AgentInstantiation and Preset × Role

One Run is not limited to one Agent profile. The Run owns a **root binding**
and may create multiple **AgentInstances** through model-driven delegation.
Each AgentInstance has its own immutable resolved `EffectiveAgentProfile`, built
from six inputs:

1. **Execution Preset**: how the agent works (common safety/evidence discipline,
   resident guidance, default tool behavior, context/memory policy and
   delegation policy). R0 preset families are `main` (root organizer),
   `general` (focused generic worker), `assessment` (broad assessment/
   collection/exploration; includes asset, supply-chain, cloud-asset and OSINT
   exploration), `ctf` (challenge/flag-oriented work) and `benchmark` (official
   evaluation/submission-oriented work). Preset names are catalog data, not
   kernel branches.
2. **Role**: what specialist problem the agent solves (Web/API, Recon &
   OSINT, Crypto, RE, Pwn, Forensics, Host/AD, Cloud, Repair, etc.).
3. **TargetContext**: `lab` (controlled lab/range), `live` (authorized live
   business/production/cloud environment) or `competition` (competition/evaluator
   context). `live` is an environment semantic, not a duration or a preset.
4. **ContinuityMode**: `single_run` or `sustained` (a Sustained Operation that
   coordinates persistent, resumable Runs). It is orthogonal to Preset and
   TargetContext.
5. **Project Policy**: which global resources the project permits.
6. **Run/Delivery Contract and Execution Environment**: task objective, scope,
   outcome, verification authority, base tools, providers and capability packs.

Platform safety, scope and verification invariants are immutable and cannot be
widened by a Preset or Role. Presets and Roles can request resources only inside
the project/run intersection. `main` is the default root preset for Agent Chat
and headless competition runs; Professional Mode may start directly with a
selected Preset, TargetContext, ContinuityMode and Role. Any agent whose
delegation policy permits it may
delegate further, subject to platform role/preset allowlists, depth, count and
budget limits.

The Run is still the single execution/evidence/terminal unit. AgentInstances
share the Run event stream and canonical evidence ledger, but keep isolated
contexts and working memory. The parent receives a structured result and
evidence pointers, not the child's raw tool-output transcript.

### 3.5 Delivery and verification contract

A professional task explicitly chooses a delivery outcome from the installed
task/adapter/outcome catalog, for example:

- evidence-backed findings and formal report;
- a flag or challenge answer;
- an official evaluator/oracle submission;
- a lab/exploration trace with auditable steps;
- a repair patch and regression evidence.

These choices are not independent “modes” implemented by frontend switches.
Each selectable option must correspond to a real registered adapter,
OutcomeContract, evaluator or capability producer. Projects do not have a
Benchmark mode or permanent proof-channel mode. Existing project
`benchmark_mode`/`proof_channels` fields remain compatibility data until a
module design defines their migration into task/adapter configuration.

### 3.6 Resource layering

There are exactly three resource layers:

1. **Global**: what the system has installed, probed and approved. Examples:
   MCP connectors, Skills, knowledge sources, capability packs, execution
   environment profiles and global model roles.
2. **Project**: which global resources this project permits or recommends. A
   project can enable/disable an installed MCP connector, select approved
   Skills, bind allowed knowledge collections, restrict capability packs and
   select permitted environment profiles. It cannot manufacture a global
   resource that the system does not have.
3. **Run**: the subset actually used by one execution, frozen with the task.
   The server rejects selections outside the project's enabled subset and
   records the selected resource provenance in the Run.

Resource enablement is not an implicit model action. An Agent Chat proposal to
enable a new connector, Skill or knowledge source requires explicit operator
confirmation before it can affect a Run.

## 4. End-to-end workflows

### 4.1 Agent Chat workflow

1. Operator sends a natural-language goal; a long pre-run form is not required.
2. The root starts with the `main` preset and model-interprets target, intent,
   likely task type, suitable Role/Preset and expected deliverable.
3. Platform checks existing projects whose authorized scope covers the target.
   If an existing project is suitable, it proposes that binding.
4. If no project covers the target, or the request would widen scope, the
   platform renders an authorization confirmation card containing the exact
   target/scope change, RoE summary and any risky resource enablement.
5. Only after confirmation does the platform create/join the project, create or
   bind the Agent Chat WorkSession and launch a Runtime V3 Run.
6. The conversation renders Run cards with objective, status, role, source,
   latest evidence/findings and report readiness. Clicking opens Project Tasks
   or Reports without leaving project context.
7. A follow-up may resume the current Run, create another Run in the same
   project/WorkSession, or hand off to Professional Mode with a prepared task
   draft. The model and operator must be able to distinguish these choices.

### 4.2 Professional Mode workflow

1. Operator selects an existing authorized project. Professional Mode never
   creates a project; when none exists, it links to Project Management.
2. Operator creates or opens a Professional Task Session for that project. The
   session list is separate from Agent Chat conversations.
3. Operator defines the objective and selects the starting Preset, Role,
   TargetContext (`lab/live/competition`), ContinuityMode
   (`single_run/sustained`), delivery/verification contract from registered
   options, execution environment and capability packs. Adapter, task package
   and submission channel appear only when the selected contract requires them.
4. Server validates all selections against the project's scope and enabled
   resources, freezes the Run contract and launches the same Runtime V3 kernel
   used by Agent Chat.
5. The Professional Task Session shows a dedicated execution timeline:
   frozen configuration, progress, evidence, delivery/submission attempts,
   official evaluator feedback, final verdict and report.
6. Follow-up in the same session may resume the Run or create a new attempt.
   Editing the frozen delivery definition creates a new task version/session
   activity rather than silently rewriting history.

### 4.3 Project Management workflow

1. Operator creates a project from the minimal required fields (name and
   authorized target/scope) with safe defaults.
2. Optional RoE details and quotas are progressively disclosed; a
   normal project does not require editing every quota field.
3. Operator may bind the project to subsets of globally installed MCP,
   Skills, knowledge sources, capability packs and allowed environments.
4. Project overview shows persistent authorization state, resource policy,
   cumulative assets/findings/reports and recent activity across Agent Chat
   and Professional Mode.
5. Editing authorization or quotas creates a new configuration snapshot and
   affects future Runs only.

### 4.4 Project Tasks workflow

1. Select a project and view all its Runs from both Agent Chat and Professional
   Mode with explicit source labels.
2. Filter by source, status, task type, verification type and time; select a
   Run to inspect frozen provenance, timeline, approvals, evidence, evaluator
   feedback, artifacts and report.
3. Control actions are pause, resume, cancel and approval decisions. Opening
   the source Agent conversation or Professional Task Session preserves the
   relationship without merging their histories.
4. This page is a project-scoped control/audit surface, not a global pile of
   unrelated runs and not the primary project creation form.

### 4.5 Competition and headless end-to-end workflow

Professional competitions are another composition of the same Run/AgentInstance
architecture, not another execution pipeline:

1. A competition/headless runner validates a task manifest containing the
   problem prompt, attachments, target/scope, official evaluator/submission
   contract, wall/time/budget limits, network policy and result extraction rule.
2. Attachments are staged into an isolated session workspace. The Run starts
   with an explicit root binding (`main` is the default organizer; a configured
   competition/CTF/benchmark preset may be selected when the adapter allows it)
   and the competition adapter's Official Evaluator contract.
3. The root reads the problem/attachments, classifies the problem, plans, and
   delegates to specialist Role/Preset instances as needed. Multiple roles can
   run sequentially or in parallel within platform budget and resource policy.
4. Specialists return structured findings/artifacts and evidence pointers; the
   root synthesizes the answer or exploit/solution and submits only through the
   adapter-controlled submission capability.
5. Official accepted/pending/rejected/unknown feedback is returned as a normal
   observation. The root may revise and resubmit until accepted or until a
   truthful budget/time/terminal outcome. No model or UI text can override the
   official evaluator.
6. The headless result bundle contains the extracted answer/flag/solution,
   official verdict, Run/report/artifact references, trace summary and truthful
   terminal reason. The same Session can be shown in Professional Mode/Project
   Tasks when an interactive product is attached to the session.

Competition isolation, killable wall-time limits, attachment safety, retention
and recovery semantics remain governed by the Runtime V3 competition contracts;
the Harness only adds Preset/Role/AgentInstance composition, progressive
disclosure and context/memory isolation.

### 4.6 Live-environment and sustained-operation workflow

Authorized live-environment operations use `TargetContext=live` (typically with
`assessment` or another valid Preset) under the same Project/WorkSession/Run
architecture. `ContinuityMode=single_run` is a bounded assessment; `sustained`
creates a Sustained Operation:

1. The Project persists scope, RoE, resource policy, budgets and cumulative
   assets/findings/reports. In `sustained` mode a WorkSession represents a
   Sustained Operation with objective/coverage policy, time windows,
   scheduling/trigger rules and a total operation budget.
2. Each Run remains a bounded, checkpointed, resumable, terminal execution.
   Sustained Operation continuity is achieved by resuming an interrupted Run or starting a
   linked follow-up Run in the same project/session, rather than one unbounded
   context. Restart recovery uses event cursors, leases, idempotency, readback and
   cleanup verification.
3. Provider/network/evaluator/approval waits are persistent waiting states with
   backoff and reason, not false terminal failures. Scope changes and high-risk
   resource enablement still require explicit operator approval.
4. The operator sees continuous coverage, health, last/next activity, resource
   usage and any blocked reason in Project Management/Project Tasks. The system
   may auto-continue within the Sustained Operation policy/budget; otherwise it pauses
   truthfully with a resumable checkpoint.

## 5. Navigation and shell

### 5.1 Primary information architecture

The primary navigation is grouped by responsibility, not by backend API:

```text
执行入口
  Agent 对话
  专业模式
项目
  项目管理
  项目任务
  资产与攻击面
  运行分析
  报告与证据
平台资源
  MCP 与连接器
  技能
  知识库
系统
  系统设置
```

`任务中心` is retired as the product page name; the target page is
`项目任务`. `项目管理` and `项目任务` are paired: the former creates and
governs projects, the latter manages runs inside the selected project.

Target route names are a module-level decision. A practical baseline is
`/agent`, `/professional`, `/projects`, `/project-tasks`, `/assets`,
`/analytics`, `/reports`, `/connectors`, `/skills`, `/knowledge` and
`/settings`; legacy `/scope` and `/tasks` may redirect during migration.

### 5.2 Fixed navigation plus contextual lists

Do not put every project, Agent conversation and professional task session in
one flat sidebar. Use:

- fixed global navigation grouped as above;
- a persistent current-project selector/context bar on project-scoped pages;
- a page-contextual list column:
  - Agent Chat shows Agent conversations grouped by project;
  - Professional Mode shows dedicated professional task sessions for the
    selected project;
  - Project Management shows projects and a create action;
  - Project Tasks shows the current project and its Run list;
  - Assets/Analytics/Reports show project context and run filters.

This keeps session kinds from colliding while allowing every page to share the
same project identity and provenance.

### 5.3 Shared page skeleton

Every page uses the same overall hierarchy without forcing the same fields:

1. **Page header:** title, one-line purpose, current project/scope when
   applicable, authoritative status and at most one primary action.
2. **Context column:** entity list appropriate to the page (projects, Agent
   conversations, professional task sessions or project Runs). It never mixes
   all three kinds into an unlabeled stream.
3. **Working area:** the current object's overview and primary workflow.
4. **Detail/secondary area:** timeline, evidence, report or configuration
   detail opened from the working area without losing the list/context.
5. **Advanced disclosure:** RoE details, quotas, capability packs, adapters,
   package and submission configuration stay collapsed until needed.
6. **Truthful feedback:** action results, failures, pending states and next
   permitted actions are visible in the same context that produced them.

The shared shell may vary visually by module, but it must preserve these
relationships, project context and state semantics.

## 6. Page blueprints (overall)

Each page below states its purpose, scope, operation logic and presentation
responsibility. Detailed component layout, exact controls and API payloads are
reserved for module designs.

### 6.1 Agent 对话

- **Purpose:** free, low-friction intelligent security work; the operator
  describes the goal and the model chooses task type, role, tools and delivery.
- **Scope:** Agent Chat WorkSession; current project binding is visible but the
  conversation may create/join a project after confirmation.
- **Primary action:** send/confirm an intent. There is no mandatory launch form
  at the top of the page.
- **Operation logic:** natural-language input -> project reuse/create
  proposal -> explicit scope confirmation when needed -> Run card -> follow-up
  (resume existing Run, start another Run in the same project, or hand off to a
  prepared Professional Task).
- **Display logic:** current-project/scope strip; conversation thread with
  operator messages, authorization cards and Run cards; compact evidence and
  report links; recent Runs belong to the conversation or project context;
  Agent Tree/context/decision-summary panels are accessible without mixing them
  into the conversation prose.
- **Empty/failure:** new conversation shows a purpose statement and a few
  capability-neutral examples; missing model/connection is a truthful warning
  with settings link; scope denial shows the exact rejected target.

### 6.2 专业模式

- **Purpose:** structured, explicit delivery and verification work under an
  already-authorized project.
- **Scope:** one existing project at a time; one Professional Task Session at a
  time in the main view, with its own task-session list.
- **Primary action:** launch or continue a professional task. The page cannot
  create a project.
- **Operation logic:** select existing project -> select/new professional task
  session -> choose starting Preset, TargetContext, ContinuityMode and Role -> set objective and explicit
  delivery/verification contract -> choose task type/environment/capability
  packs and required adapter/package/submission fields -> server validation ->
  Run linked to this Professional Task Session. The starting agent may delegate
  to additional Role/Preset instances within its policy and budget.
- **Display logic:** project authorization strip; dedicated Professional Task
  Session list; task summary and frozen configuration; agent/delegation tree;
  live Run timeline; evidence; submission/evaluator attempts and feedback;
  official final result and report. Agent Chat conversations never appear in
  this list.
- **Empty/failure:** no project -> create/select via Project Management; no
  registered delivery adapter -> explain that the system lacks that
  capability instead of offering a fake mode; evaluator rejected/pending ->
  show official status and permitted next step, never success.

### 6.3 项目管理

- **Purpose:** create and govern persistent projects.
- **Scope:** global project list plus one selected project's authorization,
  RoE, quotas, resource policy and cumulative overview.
- **Primary action:** create project on the list view; save project settings in
  edit view.
- **Operation logic:** minimal create form -> optional authorization details
  and resource policy -> project saved and selected. All project edits create
  new snapshots; no run starts implicitly.
- **Display logic:** compact project list and search; project overview with
  authorized roots, risk/RoE summary, quotas, enabled MCP/Skills/Knowledge,
  recent Runs and cumulative counts; advanced authorization/quotas are
  collapsed with safe defaults; no project-level Benchmark mode or proof
  channel switch.
- **Empty/failure:** no projects -> one clear create action; no enabled
  resources -> show global catalog links; invalid scope -> exact validation
  error; permission failure -> no destructive action appears as available.

### 6.4 项目任务

- **Purpose:** detailed management and audit of all Runs in one project.
- **Scope:** selected project only; Runs can originate from Agent Chat or
  Professional Mode.
- **Primary action:** inspect/control a Run (pause/resume/cancel/approve); this
  page does not own project creation or a competing run-creation form.
- **Operation logic:** select project -> filter/select Run -> inspect frozen
  provenance and timeline -> act or jump to source session/report.
- **Display logic:** project header, source/status/type/verification filters,
  Run list with objective and provenance, detail with root/child agent tree,
  summary, timeline, approvals, evidence, evaluator feedback, artifacts and
  report readiness.
- **Empty/failure:** no Runs -> explain where Runs can be started (Agent Chat
  or Professional Mode); stale projection -> refresh/reconnect state; unknown
  source -> label unavailable rather than guessing.

### 6.5 资产与攻击面

- **Purpose:** show what is persistently known about the selected project's
  authorized surface and observed assets.
- **Scope:** project cumulative view by default; filterable by Run/source.
- **Primary action:** none destructive; the page is primarily inspection and
  evidence drill-down (with optional “open in Project Tasks/Reports” links).
- **Operation logic:** select project -> see coverage/assets -> filter -> open
  asset or finding proof chain -> jump to source Run/evidence.
- **Display logic:** default grouped list/table is primary; optional topology
  view only when structured asset/relation data exists. Show coverage states
  separately: authorized but unobserved, unreachable, observed, verified,
  excluded. Show first/last seen, source Runs and linked evidence/findings.
- **Data rule:** a raw evidence target string is not automatically a canonical
  asset. Unstructured references must be labeled as references, not fabricated
  into an asset graph.

### 6.6 运行分析

- **Purpose:** explain execution quality, cost, cache and failure behavior.
- **Scope:** project context + selected Run; optional project trend view.
- **Primary action:** select a Run and inspect metrics/anomalies; navigate to
  its report.
- **Display logic:** real measures only: turns, tool calls, token/cache/cost,
  elapsed time, retries, contract failures, duplicate actions, evidence yield,
  model/provider and terminal reason. Anomaly cards highlight costly low-yield
  runs, cache drops or repeated failures when the runtime supplies evidence.
- **Failure:** missing metric producer -> “not collected”, never a zero that
  implies perfect efficiency.

### 6.7 报告与证据

- **Purpose:** provide auditable conclusions and reports at project and Run
  levels.
- **Scope:** two explicit views: Project Dossier (cumulative confirmed findings
  and evidence across Runs) and Run Report (immutable report for one Run).
- **Operation logic:** select project -> project dossier or select Run report ->
  inspect finding/proof chain -> export/download.
- **Display logic:** confirmed findings only in confirmed sections; unresolved
  candidates separately if a real runtime candidate projection exists; every
  finding links to Run, Evidence, Artifact and Verdict; project dossier shows
  provenance and coverage notes.
- **Authority:** Project Dossier never re-grades a finding; it aggregates
  canonical accepted results. Run reports are immutable per report revision.

### 6.8 MCP 与连接器

- **Purpose:** global inventory and configuration of installed MCP servers and
  their tool schemas.
- **Scope:** system-global; project enablement is configured in Project
  Management and references these entries.
- **Operation logic:** add/edit connector -> probe/readback -> review tool
  schema and risk metadata -> enable/disable -> inspect health and project
  usage.
- **Display logic:** credential-safe connection summary, protocol/capability
  catalog, schema/version, health, risk/effect class and usage count; no raw
  secrets in lists.

### 6.9 技能

- **Purpose:** global catalog and lifecycle of reusable capabilities/Skills.
- **Scope:** system-global; projects enable subsets and Runs select from the
  enabled subset.
- **Display logic:** skill purpose, domains, version, maturity, supported
  capability/producer types and usage; version lifecycle/rollback is shown only
  when the backend provides it.

### 6.10 知识库

- **Purpose:** global knowledge sources, indexing/retrieval status and
  provenance.
- **Scope:** system-global; Project Management binds allowed sources and Runs
  cite retrieved chunks/source ids.
- **Display logic:** source status, index health, retrieval counts, version and
  error states; project binding and Run citations are visible without making
  knowledge a global execution truth.

### 6.11 系统设置

- **Purpose:** global system configuration and health.
- **Scope:** models, execution environments, storage, tool runtime, network,
  credentials and service health. No project-level authorization or task
  delivery fields belong here.
- **Operation logic:** edit -> validate -> persist -> readback; only settings
  with a real consumer and readback test are exposed.
- **Display logic:** group by system area, show current effective value and
  health; no dead toggles, legacy V2 pipeline panels or placeholder readiness
  cards.

## 7. Valuable display candidates and data prerequisites

The following content candidates are approved for module-level evaluation. A
module may implement one only when the prerequisite producer exists and a
truthful empty/unavailable state is defined.

| Display candidate | User value | Required structured producer | Primary surface |
| --- | --- | --- | --- |
| Project authorization card | Immediate understanding of what is allowed and what changed | Scope snapshot, RoE summary, quota/version metadata, change provenance | Project Management / all project-scoped headers |
| Attack-surface coverage matrix | Distinguish unobserved from unreachable, observed, verified and excluded | Authorized scope x normalized observation/asset states with run/evidence provenance | Assets & Attack Surface |
| Asset table + optional topology graph | Navigate host/service/endpoint/resource relationships | Canonical asset identity, relations, first/last seen, source Runs and evidence | Assets & Attack Surface |
| Finding proof chain | Audit claim -> evidence -> artifact -> verdict | ClaimView, EvidenceView, ArtifactView, VerdictView, FindingView and mutation/cleanup proof where applicable | Reports & Evidence / Project Tasks |
| Professional delivery trace | See exactly what was submitted and what official authority replied | Adapter/submission attempt, opaque submission id, payload hash/redacted summary, evaluator status/score/feedback and event sequence | Professional Mode / Project Tasks |
| Agent conversation Run cards | Keep natural conversation without losing execution visibility | WorkSession link, RunSummary, source, latest state, evidence/report links | Agent Chat |
| Agent/delegation tree | Show which Preset/Role instances worked, why they were delegated, what they returned and how evidence connects | AgentInstance ids/parentage, Preset/Role/EffectiveProfile hash, objective, status, structured result, evidence/artifact refs | Agent Chat / Professional Mode / Project Tasks |
| Run efficiency and anomaly cards | Diagnose slow/expensive/cache-poor/repeatedly failing Runs | RunSummary metrics + capability-call/timeline metrics and explicit anomaly reasons | Run Analytics |
| Project resource enablement matrix | Understand which global resources the project allows | Global resource catalog + ProjectResourcePolicy + run selection provenance | Project Management / global resource pages |
| Report completeness/provenance panel | Show whether report is final, pending or failed and which events/evidence it covers | ReportView status/hashes/source events/evidence lineage | Reports & Evidence |

No decorative chart is required when a table or labelled card communicates the
same fact more truthfully. A graph is optional over the same canonical data and
must never be the only way to access assets or findings.

## 8. Capability result collection contract

### 8.1 Result pipeline

Every real result display follows this chain:

```text
capability action
  -> bounded raw artifact (hash, media type, redaction)
  -> normalized structured observation
  -> target-bound evidence
  -> model semantic claim (optional)
  -> Judge/Object Verifier/Evaluator verdict
  -> canonical finding / delivery result
  -> rebuildable project projection
  -> page presentation
```

The model owns semantic exploration and claims. Capability handlers normalize
their own tool output into declared result fields. The platform owns identity,
scope, evidence binding, verdict authority and projections. The frontend owns
presentation only.

### 8.2 Required fields for every structured capability result

A capability that claims to produce a product-visible result must declare and
emit enough provenance to answer:

- which capability/version/provider produced it;
- which project, WorkSession and Run it belongs to;
- which normalized target/asset/endpoint/resource it concerns;
- action id, observation id, status and trust classification;
- structured fields claimed by the result schema;
- immutable artifact reference(s) and bounded excerpt where applicable;
- observation time, duration and tool/environment context;
- for mutations: baseline, applied effect, compensating action, readback and
  cleanup state;
- for external delivery: adapter, attempt ordering, opaque submission id,
  payload hash/redacted summary and evaluator feedback;
- redaction marker and secret handling; secrets never enter product read
  models as plain text.

### 8.3 Cross-domain minimum result capture

| Domain/capability group | Minimum structured outputs for product displays |
| --- | --- |
| Recon / DNS / network / TLS | Normalized domains, IP/CIDR/ASN, certificates, ports/services, technology and scope/coverage state |
| Web / browser / HTTP | Normalized endpoints, methods, parameters/forms, credentials/session references (not raw secrets), headers/cookies metadata, script/client behavior, request/response artifact refs |
| API | Endpoint/schema/operation identities, auth/role/object/state transition observations and contract diffs |
| Source whitebox | File/symbol/path/line provenance, call/data-flow candidate, dependency/config finding candidate and source artifact ref |
| Vulnerability discovery / exploitation | Hypothesis/candidate, reproduction action, evidence artifact, baseline/after/cleanup for state changes, impact/severity rationale and Judge verdict link |
| Host / AD / Cloud | Host/resource identity, service/config state, identity/permission/trust edge, misconfiguration candidate and evidence provenance |
| Crypto / Reverse / Pwn / Forensics / Misc | Bounded extracted structural facts, transformation/script provenance, artifact/output hash, confidence and autonomous verification result; flags remain unconfirmed until verifier/evaluator acceptance |
| Repair | Target files/version, unified diff/patch artifact, test/regression results before and after and cleanup state |
| CTF / Benchmark adapters | Delivery/verification contract, authorized submission channel, submission attempts, official evaluator response and official accept/reject/pending status |

### 8.4 Project projection rules

- Project asset and finding aggregations are rebuildable read projections, not
  new execution truth.
- Cross-run finding aggregation may group attempts/aliases, but Judge verdict
  and evidence identity stay per Run and remain traceable.
- No asset is inferred from an arbitrary prose target string when the
  capability did not emit a normalized asset result; such text remains an
  unstructured reference.
- A missing observation is not “not vulnerable”. Coverage displays must state
  what was actually observed and what remains unknown.
- Project report completeness depends on real report/evidence provenance, not a
  UI counter.

### 8.5 Capability-to-display mapping gate

Before a module adds a panel, it must add a mapping row:

```text
UI element -> product read field -> API projection -> runtime/capability producer -> test/fixture
```

A missing producer blocks the UI item. A missing read field requires an API
projection change, not frontend fabrication. A missing capability output
requires a capability module design and holdout test.

## 9. Operator experience standards

### 9.1 Operation logic

- Every page has one primary question and one primary action.
- Required fields are minimal; advanced RoE, quotas, adapters, task packages,
  capability packs and submission details use progressive disclosure.
- Creating, binding, expanding or changing authorization has explicit
  confirmation and exact scope text.
- Destructive or externally visible actions are never hidden behind a benign
  label. Cancel/pause/resume and external submission remain distinct.
- After any action the operator can see the resulting state, affected project
  and next permitted action.
- Switching project resets composer context and prevents stale asset ids,
  scope targets, adapters or roles from leaking between projects.

### 9.2 Display logic

- Project context is persistent across project-scoped pages.
- Execution truth is separated from product configuration; no page invents a
  status or verdict.
- Internal identifiers, contract vocabulary and raw event names are secondary
  metadata; operator-facing labels are localized and consistent.
- Counts carry units and scope; zero is used only for a real observed zero.
- Assets/findings are grouped by canonical identity with source Run/evidence
  links; report and evidence drill-down are one or two clicks away.
- Secret values, raw submission payloads and sensitive flags are redacted or
  masked according to the capability/evaluator contract.
- Desktop and narrow viewports (including 390x844) must have no document-level
  horizontal overflow and must preserve primary actions.
- Every visible state has localization in both supported locales.

### 9.3 State matrix for every module

Each module design must define at least:

| State | Required behavior |
| --- | --- |
| No project | Explain the prerequisite and provide the correct project link/action |
| Empty | State why there is no data and the next allowed action |
| Loading | Preserve layout, identify what is loading, avoid false zero values |
| Running/pending | Show authoritative status, current activity and allowed controls |
| Partial | State what completed, what remains unresolved and why |
| Failed | Show normalized cause, safe retry/recovery and whether state is durable |
| Permission/scope denied | State the rejected target/action without widening scope |
| Read-only | Explain why controls are disabled or absent |
| Offline/provider failure | Preserve last known state and separate it from current truth |

## 10. Architecture and non-regression boundaries

1. A new domain, target, benchmark or CTF task may add declarative manifests,
   capability providers, Skills, roles, adapters, fixtures and read-model fields.
   It must not add a Kernel branch, command parser, Judge identity rule,
   settlement path or page-specific workflow.
2. Product sessions and pages must use Runtime V3 projections and control-plane
   product entities. They must not recreate V2 obligation/debt/settlement or
   legacy Mission/Graph execution semantics.
3. Project cumulative displays are deterministic projections. They may be
   cached/materialized for performance, but must be rebuildable from canonical
   runs/events/evidence and project configuration.
4. Project edits never mutate a past Run's frozen scope/resource snapshot.
5. Model-facing input must not expose internal UI/session/page identifiers as
   an instruction language. Session/project provenance is platform metadata.
6. A feature is not complete because a route or DTO exists. It needs a real
   producer, a consumer, state/error handling, negative tests and browser
   acceptance.
7. Adding a new benchmark must only add declarative adapter/capability/data;
   it must not require editing Agent Chat, Professional Mode, Project
   Management, Project Tasks, Assets, Analytics, Reports or global resource
   pages.

## 11. Module breakdown and implementation sequence

Overall blueprint is complete only at the product-structure level. The
following modules each require a detailed design before code:

| Module | Detailed design scope | Dependencies |
| --- | --- | --- |
| BP-M1 Product identity and persistence | Project-to-Engagement mapping, WorkSession kinds/persistence, Run root binding and AgentInstance tree provenance, Preset/Role references, retention and migration boundaries | Runtime V3 contracts, control-plane stores, Harness blueprint |
| BP-M2 Project resource policy and read model | ProjectResourcePolicy schema, global-to-project-to-run validation, project aggregate projections, API contracts and rebuild strategy | BP-M1, global resource stores |
| BP-M3 Navigation and shell | Grouped navigation, current-project context, contextual list behavior, route/redirect plan, responsive shell | BP-M1/M2 |
| BP-M4 Agent Chat | Natural-language flow, project binding/create confirmation, WorkSession behavior, Run cards, handoff to Professional Mode | BP-M1/M3 |
| BP-M5 Professional Mode | Existing-project guard, professional task session list/timeline, delivery/verification catalog UI, submission/evaluator trace | BP-M1/M2/M3, adapters |
| BP-M6 Project Management | Project list/create/edit flows, minimal required fields, RoE/quota progressive disclosure, resource enablement, cumulative overview | BP-M1/M2 |
| BP-M7 Project Tasks | Project-scoped Run list/detail/control, source filtering, approvals/evaluator/evidence/report links | BP-M1/M4/M5 |
| BP-M8 Assets and coverage | Canonical asset normalization contract, coverage/observed-state rules, asset/relation read model, proof-chain drill-down | BP-M2, capability producers |
| BP-M9 Run Analytics | Efficiency/anomaly metrics contract, per-run and project trend views, thresholds/truth labels | Runtime metrics, BP-M7 |
| BP-M10 Reports and evidence | Run report view, project dossier, finding proof chain, provenance/export rules | Runtime report/evidence, BP-M2/M8 |
| BP-M11 Global MCP/Skills/Knowledge | Global catalogs, health/version/usage, project binding surface, secret safety | Existing config stores, BP-M2 |
| BP-M12 Settings cleanup | Only real global settings with consumer/readback; remove legacy panels and dead controls | Existing settings/API |

Recommended order:

1. **BP-M1 and BP-M2** first: fix the entity/read-model/resource contract before
   redesigning pages.
2. **BP-M3 through BP-M7** next: shell, Agent Chat, Professional Mode, Project
   Management and Project Tasks.
3. **BP-M8 through BP-M10** next: asset collection, analytics and project/run
   reports with real capability producers.
4. **BP-M11 and BP-M12** next: global resource surfaces and settings cleanup.
5. Finally run cross-page browser/API acceptance for project persistence,
   session separation, resource isolation, state matrix and responsive layout.

No live acceptance run is required or permitted as a substitute for a module's
offline design/tests. Live Runs remain final acceptance only after offline
gates pass.

## 12. Overall acceptance and module-design dependencies

### 12.1 Overall blueprint acceptance

This overall blueprint is accepted when:

- project, WorkSession and Run responsibilities do not overlap or contradict;
- Professional Mode and Agent Chat share Runtime V3 without sharing session
  history or creating duplicate execution paths;
- Project Management and Project Tasks have unambiguous paired purposes;
- Benchmark/CTF/verification is modeled as a task delivery contract, not a
  project mode;
- global resources, project enablement and run selection have a strict
  inheritance/validation order;
- every proposed display has a named producer and truthful absent-data rule;
- project cumulative views and reports preserve Run-level evidence authority;
- the module sequence is complete enough to prevent UI-before-data rework.

The audit result for this baseline is recorded in
[`docs/audit/product-blueprint-audit-2026-12-18.md`](../audit/product-blueprint-audit-2026-12-18.md).
The R0 multi-agent/preset/role revision and R0 Harness decisions are closed and
frozen in [`r0-design-decisions.md`](r0-design-decisions.md). Implementation
begins only after the module-level detailed designs and R1 gates are satisfied.

### 12.2 Decisions deliberately deferred to module designs

The following are not allowed to be guessed during UI implementation:

1. WorkSession persistence is implemented by Runtime V3 product tables and
   links to Runs through the rebuildable `runtime_v3_work_session_runs` index.
2. Public APIs expose `project_id` only; `engagement_id` persistence and legacy
   route compatibility have been removed rather than preserved as an alias.
3. ProjectResourcePolicy exact schema, conflict precedence and how a project
   overrides non-secret defaults without weakening global security.
4. Project aggregate materialization: on-demand projection vs rebuildable
   cache, refresh cadence and invalidation.
5. Delivery contract representation for report, flag, official evaluator,
   trace and repair outputs, including which modes are legal for each adapter.
6. Migration of legacy `benchmark_mode` and `proof_channels` values without
   losing historical scope/provenance.
7. Canonical asset identity, dedup keys, coverage states and relation types.
8. Route names, legacy redirects and localization/key naming.
9. Module-level schemas for implementing the closed R0 Harness composition
   decisions (preset catalog, child preset selection, parallel agents, resident
   base tools, memory sharing, model routing and headless competition
   auto-submission); the business decisions themselves are frozen in
   `r0-design-decisions.md` and are not reopened by module design.

These decisions are dependencies of the module designs; they do not reopen the
overall entity boundaries above.
