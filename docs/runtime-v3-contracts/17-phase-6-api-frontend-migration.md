# Phase 6: API and Frontend Cutover

Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 6.

## Canonical Runtime V3 API

Runtime V3 execution truth is exposed only through the V3 event store and
ViewModel routes:

- `GET /runtime-v3/runs` and `GET /runtime-v3/runs/{run_id}`; optional
  `project_id` scoping is applied after tenant authorization;
- `GET /runtime-v3/runs/{run_id}/timeline` with cursor paging;
- evidence, artifacts, artifact download, report and event-stream routes;
- explicit pause, resume, cancel and approval-decision controls.

Product state is exposed by the project/WorkSession routes:

- `/runtime-v3/projects` and `/runtime-v3/projects/{project_id}` for persistent
  authorization, RoE, quotas, immutable config snapshots and resource policy;
- `/runtime-v3/projects/{project_id}/work-sessions` and
  `/runtime-v3/work-sessions/{work_session_id}` for versioned `agent_chat` and
  `professional_task` workspaces;
- `POST /runtime-v3/work-sessions/{work_session_id}/runs` is the only product
  Run launch path and returns project, WorkSession, config-snapshot, Run and
  operation identities;
- `/runtime-v3/projects/{project_id}/tasks` and `/read-model` expose
  backend-filtered project tasks and rebuildable cumulative projections.
- `DELETE /runtime-v3/projects/{project_id}` retires the project from active
  lists and selectors while preserving immutable snapshots, Runs, evidence and
  reports; `DELETE /runtime-v3/work-sessions/{work_session_id}` archives the
  session for the same audit-preserving reason. Either request fails with 409
  while a linked Run is planned, running or paused.

Project and WorkSession lists support client-side search and sorting in the
console. Every project selector uses the same searchable/sortable control and
surfaces deletion without changing selection as a side effect. Deleting the
current project lets the shell select the next remaining project.

The catalog endpoint is `GET /runtime-v3/projects/{project_id}/catalog`. It is
derived from the installed capability registry, domain Agent registry,
configured environment profiles and registered task adapters. It returns task
types, Preset/Role/Skill summaries, capability packs, environment metadata and
adapter summaries without evaluator secrets or platform control state.

Run creation accepts a server-owned `environment_profile`; explicit environment
and profile together fail closed. Optional `agent_role` and
`agent_profile_id` are validated against the declarative domain Agent catalog.
Unknown roles, mismatched role/profile pairs and roles incompatible with the
task type return a contract error without creating a Run. Blank values keep
automatic matching, and frozen task metadata preserves the resolved binding for
resume and audit.

## Controlled task-package upload

The authenticated product API exposes:

`POST /runtime-v3/projects/{project_id}/packages:upload`

Installation is bounded to 50 MiB compressed, 512 MiB extracted and 4,096
entries. Extraction rejects path escape, drive/UNC paths, duplicate or
case-colliding paths, symlinks, hardlinks, special files, encrypted ZIP members,
malformed archives and overwrite attempts. Installation stages atomically and
never executes or semantically interprets package content. The response contains
only package identity, archive digest/size and extracted file statistics.

The frontend may upload an archive and reference the returned package name as
Run provenance. A package is not a workflow, prompt override or platform
instruction stream.

## V2 compatibility retirement

The former V2 compatibility projection has been deleted. Legacy `/engagements`,
`/missions`, worker, Host-run and model-action DSL routes are physically absent
from the product application. There is no alternate write authority or
presentation contract that could drift from `RuntimeV3RunViewModel`.

## Frontend boundary

The operator console consumes stable product APIs and a single
`RuntimeV3RunPanel` fed by `RuntimeV3RunViewModel`. The panel exposes summary,
timeline, evidence, artifacts, artifact download, evaluator feedback and final
report. Summary provenance includes the resolved Role/profile, capability
packs, environment, adapter, scope and task-package identity; it does not import
obligation, debt, settlement or hypothesis contracts.

Primary navigation is project- and session-scoped:

- `Agent 对话` is the free main-Agent entry. It creates or resumes `agent_chat`
  WorkSessions, shows `AgentAuthorizationCard` before committing a Run to a
  project, and hands off to Professional Mode without losing the draft.
- `专业模式` requires an existing project and uses catalog-driven
  `ProfessionalTaskForm` plus dedicated `professional_task` sessions. It may
  specify Preset, Role, target context, continuity mode, delivery/verification
  contract, environment profile, capability packs, adapter and task package.
- `项目管理` is authorization-only and never starts a Run.
- `项目任务` is scoped to the selected Project and consumes backend-filtered,
  paginated Run briefs with the canonical `RuntimeV3RunPanel`.
- `资产与攻击面`, `运行分析` and `报告与证据` aggregate canonical Runtime V3
  projections; there is no separate Host/Deep-Test/worker/legacy analytics
  workflow surface.

Settings contains only V3-backed controls: Provider/model defaults, V3 Role
model routes, MCP connectors, Knowledge/RAG configuration, real capability
inventory (built-in, native adapter, external MCP), credential services and
control-plane connection health. DeepSeek defaults remain `deepseek-flash`.

New execution is V3-only. Historical compatibility records, if present in an
upgraded database, are read-only migration data and are never used to define or
write the V3 model surface. Active tasks are linked by
`metadata.runtime_v3_run_id`; the execution identity is the canonical Run ID in
the Runtime V3 event store.

## Exit gate

Phase 6 is `passed` only when the V3 API/frontend contracts, project and
WorkSession lifecycle tests, package-upload security tests, provenance and
download contracts, no-compatibility guards, frontend typecheck/build and the
clean-commit regression checks pass.
