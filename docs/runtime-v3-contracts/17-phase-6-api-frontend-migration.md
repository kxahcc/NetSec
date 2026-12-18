# Phase 6: API and Frontend Migration

Authority: root `最终改进方案.md`, Phase 6.

## Read-only V3 API

The control plane exposes:

- run collection and `RunViewModel`;
  `GET /runtime-v3/runs?engagement_id=...` applies an engagement scope filter
  after tenant authorization; results from other engagements are omitted;
- cursor-based timeline;
- evidence;
- artifacts;
- report.
- engagement-scoped declarative catalog:
  `GET /runtime-v3/engagements/{engagement_id}/catalog`.

The catalog is derived from the installed Runtime V3 registry, the domain Agent
registry, configured environment profiles and registered task adapters. It
returns task types, Role/Skill summaries, installed capability packs, safe
environment-profile metadata and adapter summaries. It never exposes evaluator
headers/bodies, model secrets or platform control state.

Run creation accepts `environment_profile` as a server-owned choice. Explicit
`environment` and `environment_profile` together fail closed.

Engagement run creation also accepts optional `agent_profile_id` and
`agent_role`. Both are validated server-side against the declarative domain
Agent catalog; unknown roles, mismatched role/profile pairs and roles that do
not support the requested task type return a contract error without creating a
run. Blank values keep automatic matching by task type. `capability_packs` are
forwarded from the engagement request into `RuntimeV3RunManager`, and stored
tasks preserve the resolved role/profile so recovery and resume do not lose the
explicit professional selection.

## Controlled task-package upload

When the selected run contract enables task packages, the product API exposes:

`POST /runtime-v3/engagements/{engagement_id}/packages:upload`.

The endpoint is engagement-owner/admin authorized, accepts multipart
`package_name` plus a `.zip`, `.tar`, `.tar.gz` or `.tgz` archive, and installs
it under the configured Runtime V3 package root. Installation is bounded to 50
MiB compressed, 512 MiB extracted and 4,096 entries; extraction rejects path
escape, drive/UNC paths, duplicate or case-colliding paths, symlinks,
hardlinks, special files, encrypted ZIP members, malformed archives and
overwrite attempts. Installation stages atomically and never executes or
semantically interprets package content. The response contains package name,
filename, SHA-256, archive bytes, file count and extracted bytes only.

The generic Composer may upload a selected archive, then uses the returned
package name as Run provenance. The package itself is not a workflow, prompt
override or platform instruction stream.

The former V2 compatibility projection has been deleted. It was unused by the
active frontend and preserved a second presentation contract that could drift
from `RuntimeV3RunViewModel`.

## Frontend boundary

Task Center and Cockpit consume one `RuntimeV3RunPanel` fed by
`RuntimeV3RunViewModel`. The panel exposes summary, timeline, evidence,
artifacts, artifact download and report. Summary provenance includes selected
Role/profile, capability packs, environment id/kind, adapter, network/resource
scopes and task package id. It does not import obligation, debt, settlement or
hypothesis contracts.

Task Center and Cockpit also use a shared generic `RuntimeV3RunComposer` driven
by the catalog API. It submits semantic task configuration only: objective,
task type, environment profile, optional capability packs, adapter, resource
scope prefixes, approved asset ids, task package and max steps. It does not
hardcode per-domain forms or tool sequences; server-side business logic
validates scope, environment allowlists and evaluator authority.

Professional Mode embeds this same composer in its bare variant with
catalog-driven domain-Agent selection. The page's authorized-project form is
authorization-only: creating a project persists its scope and RoE and selects
it, but never invokes run creation. Role options are filtered from
`catalog.roles` by the selected task type; selecting a role displays its
catalog description, and leaving it empty means automatic matching. This keeps
the professional entry and Agent Chat on one Runtime V3 execution contract.

Run Detail links each evidence row with an artifact binding to the existing
run-scoped artifact download endpoint. A final report can be downloaded as
Markdown from the canonical `ReportView`; the browser does not synthesize
missing report content.

The Reports workspace embeds the same engagement-scoped Runtime V3 Runs panel
without a second composer, so V3 canonical reports are reachable from the
global Reports entry. The remaining legacy report tabs are historical read-only
data and are not the canonical execution/report authority. The Run Panel also
exposes bounded action, observation and claim detail tabs for operational audit.

There is no longer a dedicated Host or Deep-Test workflow workspace. Host is an
ordinary catalog task type inside the same Runtime V3 run model; `/host`
redirects to Task Center and `/deeptest` redirects to Run Analytics. The Assets
workspace derives authorized targets, observed endpoints, evidence mix and
confirmed findings from the selected `RuntimeV3RunViewModel`; Run Analytics
aggregates `RuntimeV3RunSummary` and selected-run detail only. Both remove the
V2 Stage 1/2 asset flow, channel/canary/traffic dashboard, legacy obligation,
coverage debt, worker and Host-recovery presentation payloads. Settings keeps
only V3-backed operational controls and removes the retired validator, worker,
disconnected governance and Host-learning panels. Historical records remain
read-only data and are not deleted by this presentation boundary.

New execution is V3-only. Historical runs may remain as read-only migration
data, but no active frontend or API may use them to define the V3 model surface.
Active product tasks are linked by `metadata.runtime_v3_run_id`.

`GET /runtime-v3/runs` now includes `summary.engagement_id`, derived from the
run task metadata. Scope cards and Task Center group runs by that canonical id
and show run status instead of V2 mission status. The Control Plane settings
panel does not render the legacy two-stage readiness payload; it keeps runtime
health, model, database, RAG and tool checks only.

## Exit gate

Phase 6 is `passed` only when V3 API tests, frontend typecheck/build,
package-upload security contracts, provenance/download contracts,
no-compatibility guards and the clean-commit release regression pass.
