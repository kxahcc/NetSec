# Product Blueprint Design Audit

Date: 2026-12-18  
Subject: overall product blueprint for projects, work sessions, runs, pages and
result collection  
Authority: [总体设计与验收规范](../design/runtime-v3-authoritative-design.md) and
[`docs/design/product-blueprint.md`](../design/product-blueprint.md)

## 1. Audit result

The overall product blueprint passes the structural design audit as the
baseline for module-level design.

The audit confirms:

- project, WorkSession and Run have distinct, non-overlapping ownership;
- Agent Chat and Professional Mode share Runtime V3 execution without sharing
  conversation history or creating duplicate execution paths;
- Professional Mode requires an existing project, while Agent Chat can
  create/join a project only through explicit authorization confirmation;
- Project Management and Project Tasks form an unambiguous pair: project
  lifecycle versus project-scoped run management;
- Benchmark/CTF/official evaluator behavior is modeled as a task/run delivery
  and verification contract, not a project mode;
- global resources, project enablement and run selection have a strict
  three-layer inheritance and validation order;
- every proposed display has a required structured producer and a truthful
  absent-data rule;
- project cumulative assets, findings and reports are projections over Runtime
  V3 truth, not a second execution or verdict authority;
- the implementation sequence starts with shared data/resource foundations so
  pages do not have to be rebuilt again after their APIs are invented later.

This audit does **not** mark the redesigned pages or result collectors as
implemented. It accepts the overall design baseline and identifies the
implementation gaps and module-level design work that must follow.

No live run was started or needed for this audit.

## 2. Overall design audit checklist

| Criterion | Result | Audit conclusion |
| --- | --- | --- |
| Project is persistent authorization and result container | Pass | Project owns scope/RoE/quotas/resource policy and cumulative projections; edits affect future Runs while past snapshots remain immutable |
| Agent Chat is low-friction and model-led | Pass | Natural-language intent first; model proposes task/role/tools; platform only asks for explicit scope/resource confirmation |
| Professional Mode is explicit and project-bound | Pass | It cannot create a project; it directly configures task type, role, delivery/verification contract and environment under an existing project |
| Agent and professional tracking histories stay separate | Pass | WorkSession has separate `agent_chat` and `professional_task` kinds with distinct UI, timeline and entry rules |
| Project Management and Project Tasks are paired | Pass | One manages project lifecycle/authorization/resources; the other manages all Runs in that selected project |
| Benchmark/official evaluator is not a project mode | Pass | Delivery/verification is a task/Run contract selected from real adapters/catalog entries; project contains authorization, not a benchmark switch |
| Resource layers are explicit | Pass | Global install/config -> project enablement -> Run selection; the server rejects selections outside the enabled scope |
| Display has a real producer | Pass | Blueprint defines capability result contract, project projection rules and capability-to-display mapping gate |
| V3 remains execution truth | Pass | Run/event/evidence/verdict authority stays in Runtime V3; product pages consume projections only |
| No V2 workflow or benchmark-specific frontend branch | Pass | Non-regression boundary and module dependency direction are explicit |
| Module design can proceed without guessing foundations | Pass with dependencies | Overall boundaries are fixed; listed choices in Section 5 must be resolved inside BP-M1/M2 before implementation |

## 3. Current implementation gap matrix

This audit compares the blueprint with the current product tree, not the target
end state.

| Area | Blueprint target | Current evidence | Status | Detailed design owner |
| --- | --- | --- | --- | --- |
| Project identity and persistence | Persistent project/authorization container with immutable snapshots | `Engagement` + `ScopeSnapshot` already persist scope, RoE and quotas; `engagement_id` is the current persisted identity | Foundation aligned; public naming/migration still open | BP-M1 |
| Project resources | Unified project allowlist over installed MCP/Skills/Knowledge/packs/environments | Skills selection is an engagement/mission/conversation selection event; MCP connector store is global; knowledge selection is mission-level; no unified ProjectResourcePolicy | Missing unified model | BP-M2 / BP-M11 |
| WorkSession separation | Distinct Agent Chat and Professional Task sessions with clean provenance links | Existing V2 Mission/Conversation is used for product/session concepts; `start_engagement_run` defaults to the shared `runtime_conversation_id(engagement_id, "supervisor")` and `stage1_mission_id(engagement_id)` | Missing; Professional and Agent paths can share default identity | BP-M1 |
| Agent Chat | Free natural-language entry that proposes project reuse/creation and starts Runs via confirmation | `AgentCockpitPage` / `runtime-v3-cockpit-workspace` still center on the Runtime V3 composer/run view; no explicit project-binding or scope-confirmation flow | Partial | BP-M4 |
| Professional Mode | Existing-project-only structured task workspace with dedicated Professional Task Session and delivery/verification trace | `ScopePage` + `ProfessionalTaskPanel` mix project creation/list/quotas with a catalog-driven run composer; role selection and catalog validation exist; dedicated professional session and delivery trace do not | Partial and page responsibility mixed | BP-M5 / BP-M6 |
| Project Management | Dedicated page to create/edit project authorization, RoE, quotas and project resources | No dedicated project page. `ScopePage` contains project creation, Benchmark/proof-channel fields, objectives, lab profile, RoE, quotas and project list together | Missing dedicated page | BP-M6 |
| Project Tasks | Project-scoped detailed management of all Runs from both sources | `TaskCenterPage` is still named Task Center and shows a project filter over a broader run list; `RuntimeV3RunsPanel` provides run list/detail but not project governance framing | Partial; label/scope mismatch | BP-M7 |
| Assets and coverage | Project cumulative canonical assets, relations, coverage states and provenance | `AssetsPage` selects one Run and derives endpoint rows from that Run's observations/evidence; no canonical V3 project asset aggregation or coverage state model | Missing | BP-M8 |
| Run Analytics | Per-run efficiency/failure explanation plus project trend | `RuntimeV3AnalyticsPage` has run KPIs, evidence/observation/artifact mixes and finding preview; `RunSummary` carries token/cache/cost/contract/duplicate metrics | Partial; anomaly/project semantics still to detail | BP-M9 |
| Reports and Evidence | Immutable Run report plus cumulative Project Dossier with proof chain | `ReportsPage` embeds Run-list/detail; Runtime V3 has per-Run `ReportView`, evidence, claims, verdicts and findings; no project dossier projection | Partial | BP-M10 |
| Delivery and evaluator trace | First-class professional delivery/verification contract, submission/evaluator attempt trace and official result | Runtime V3 has `EvaluatorContract`, `EvaluatorFeedbackView`, adapter registry and outcome contracts; project create/Scope page still exposes `benchmark_mode` and `proof_channels`; no professional task trace UI | Partial; legacy project fields need migration design | BP-M5 / BP-M6 |
| Global resource pages | MCP, Skills and Knowledge are global catalogs with health/usage and project binding | Skills and Knowledge workspaces exist; MCP configuration is global through `/mcp-connectors`; no dedicated product IA or project enablement matrix | Partial | BP-M11 |
| System Settings | Global-only settings with real consumer/readback | Settings cleanup already removed many legacy panels; remaining project/task/global ownership must be checked module by module | Partial | BP-M12 |

## 4. Evidence reviewed

### Runtime and persistence foundations

- `packages/contracts/netsec_runtime_v3_contracts/models.py`
- `agent/verification/viewmodel.py`
- `services/control_plane/netsec_control_plane/runtime_v3_api_models.py`
- `services/control_plane/netsec_control_plane/runtime_v3_app_integration.py`
- `services/control_plane/netsec_control_plane/runtime_v3_execution.py`
- `services/control_plane/netsec_control_plane/mission_identity.py`
- `services/control_plane/netsec_control_plane/engagements.py`
- `services/control_plane/netsec_control_plane/route_skills.py`
- `services/control_plane/netsec_control_plane/route_mcp_connectors.py`
- `services/control_plane/netsec_control_plane/route_missions.py`
- `docs/design/runtime-v3-architecture.md`
- `docs/design/benchmark-adapter-boundary.md`
- `docs/runtime-v3-contracts/07-frontend-run-viewmodel.md`

### Current product pages

- `apps/web/src/product/workspaces.ts`
- `apps/web/src/product/workspace-router.tsx`
- `apps/web/src/features/cockpit/AgentCockpitPage.tsx`
- `apps/web/src/components/runtime-v3-cockpit-workspace.tsx`
- `apps/web/src/features/scope/ScopePage.tsx`
- `apps/web/src/features/scope/ProfessionalTaskPanel.tsx`
- `apps/web/src/components/runtime-v3-run-composer.tsx`
- `apps/web/src/features/tasks/TaskCenterPage.tsx`
- `apps/web/src/features/assets/AssetsPage.tsx`
- `apps/web/src/features/analytics/RuntimeV3AnalyticsPage.tsx`
- `apps/web/src/features/reports/ReportsPage.tsx`

### Positive findings

- Runtime V3 already provides a strong run-level foundation:
  `RunSummary`, timeline/actions, observations, evidence, claims, verdicts,
  findings, artifacts, approvals, evaluator feedback and reports.
- Catalog-driven model roles, capability packs, adapters and execution
  environments already exist and are validated server-side.
- The root-domain project model already persists scope/RoE/quota snapshots and
  can survive future Runs; this is compatible with the blueprint's Project
  entity.
- The benchmark/evaluator authority boundary is already documented as
  declarative adapter data; the product blueprint moves that responsibility
  from project-level fields to task/Run configuration.

## 5. Design risks and decisions required in module designs

These are open decisions that must be resolved in the named module designs
before implementation. They do not invalidate the overall blueprint.

1. **WorkSession persistence and runtime provenance (BP-M1)**
   - Define typed storage for `agent_chat` and `professional_task` sessions and
     their project/Run links.
   - Do not reuse the shared `supervisor` conversation or legacy Mission as a
     silent professional-task identity.
   - Decide how existing conversation/mission references migrate or stay
     read-only history.

2. **Project public identity and migration (BP-M1/M6)**
   - Decide whether public read/write APIs keep `engagement_id` or expose
     `project_id` with compatibility mapping.
   - Preserve immutable project snapshots and historical provenance across any
     rename/migration.

3. **ProjectResourcePolicy schema and enforcement (BP-M2)**
   - Define enabled resources, scopes, non-secret overrides and conflict
     precedence for MCP, Skills, Knowledge, capability packs and environments.
   - Decide error/approval behavior when Agent Chat or Professional Mode asks
     for a resource the project has not enabled.

4. **Project aggregate projection mechanics (BP-M2/M8/M10)**
   - Decide on-demand projection vs rebuildable materialized cache, refresh
     triggers, pagination and retention.
   - Define how project-level assets/findings/reports preserve Run/evidence
     provenance without becoming a second truth.

5. **Asset normalization and coverage semantics (BP-M8)**
   - Define canonical asset/relation identities and dedup rules.
   - Define coverage states and distinguish unknown/unobservable from
     observed-negative.
   - Prohibit deriving a canonical asset graph solely from arbitrary
     `evidence.target` strings.

6. **Delivery/verification contract representation (BP-M5)**
   - Map report, flag, external evaluator/oracle, trace and repair outputs to
     actual declarative adapter/outcome/evaluator contracts.
   - Hide or disable options that have no registered producer.
   - Define how submission attempts, payload hashes/redaction and official
     feedback are projected into Professional Task Sessions.

7. **Legacy `benchmark_mode` and `proof_channels` migration (BP-M5/M6)**
   - Preserve historical project/run data while moving the primary control to
     task/run adapter configuration.
   - Decide how existing values map to an adapter/verification contract or stay
     read-only project metadata.

8. **Route and navigation migration (BP-M3)**
   - Set final route names and redirects for Agent Chat, Professional Mode,
     Project Management, Project Tasks, global resources and Settings.
   - Ensure project context and contextual session lists do not collide.

## 6. Module-level design gate

No module in BP-M1 through BP-M12 may begin implementation until its detailed
design contains:

- page design cards with purpose, scope, entry conditions, primary action,
  secondary actions, empty/loading/error/permission states and navigation;
- exact API/read-model mapping for every displayed field and action;
- capability producer mapping (`UI field -> read field -> API -> producer ->
  fixture/test`) for every result surface;
- project/session/run/resource identity and permission rules;
- schema/migration/rollback plan if persistence changes;
- secret/redaction and external-submission safety rules;
- non-regression statement against Runtime V3 kernel, Judge, settlement and
  frontend workflow boundaries;
- focused unit/contract/browser/mobile acceptance plan.

The first detailed-design batch must be **BP-M1 (identity/persistence)** and
**BP-M2 (resource policy and project read model)**. UI page implementation
starts only after those contracts are reviewed and accepted.

## 7. Audit conclusion

The overall blueprint is internally consistent and is accepted as the current
product/UI design baseline. The current implementation is not yet aligned with
it; the largest gaps are WorkSession separation, dedicated Project
Management/Project Tasks pages, project resource policy and project cumulative
result projections.

The next execution step is module-level detailed design, not page coding:
complete BP-M1 and BP-M2 first, audit them against runtime contracts and
storage, then proceed to shell and page modules.
