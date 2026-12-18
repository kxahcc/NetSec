# Frontend Run ViewModel

The frontend consumes stable projections only:

```
RunSummary
RunTimelineEvent
CapabilityCallView
ObservationView
EvidenceView
ClaimView
VerdictView
FindingView
ArtifactView
ApprovalView
EvaluatorFeedbackView
ReportView
```

The UI must not import obligation/debt/settlement/repair types or infer success
from model text.

## Compatibility matrix

| Legacy API field | V3 projection | Compatibility rule |
| --- | --- | --- |
| task/run status | `RunSummary.status` | server enum only; no client inference |
| task title/objective | `RunSummary.objective` | redacted immutable task snapshot |
| action history | `RunViewModel.timeline` and `actions` | append-only event cursor |
| tool invocation | `CapabilityCallView` | provider-neutral; provider is display metadata |
| observation list | `RunViewModel.observations` | trust and status are explicit |
| findings/evidence | `RunViewModel.evidence`, `claims`, `verdicts`, `findings` | one replayed canonical chain; display dedup never removes evidence, verdict or alias identity |
| artifact link | `RunViewModel.artifacts` | controlled download URI and hash |
| approval state | `RunViewModel.approvals` | bound to action hash and scope hash |
| benchmark verdict | `RunViewModel.evaluator_feedback` | official verdict only |
| report | `RunViewModel.report` | pending/final is explicit |
| reconnect cursor | `RunSummary.revision` | equal to the latest durable sequence |

Runtime V3 is the sole active execution and read projection. There is no V2
compatibility execution or read facade; historical records never become a
second write authority and cannot manufacture successful V3 terminal state.

Controls:

- pause/resume/cancel are idempotent;
- approvals bind action hash, scope snapshot and expiry;
- SSE/WebSocket reconnect uses event cursor;
- secret values never enter UI projections;
- report pending/final is explicit;
- resume marks the historical report pending until a new settlement snapshot is
  completed;
- terminal/report source hashes, report content hash and event lineage must agree;
- legacy execution/read routes are physically absent rather than hidden behind
  a compatibility switch.

## Product workspace composition

Runtime V3 must be embedded into the mature product workspace hierarchy, not
replace Cockpit, Task Center, Reports or Host with bare text panels:

- every workspace keeps its product overview, scope selector, structured cards
  and action area;
- `RuntimeV3RunsPanel` owns the shared create/list/detail composition;
- `RuntimeV3RunPanel` separates run status, frozen provenance, findings,
  timeline, evidence, execution, approvals, evaluator feedback, artifacts and
  final report into readable sections;
- all visible Runtime V3 copy is addressed through `runtimeV3.*` localization
  keys present in both `zh-CN` and `en-US`;
- the final report renders canonical `ReportView.markdown`; the browser never
  manufactures missing findings or report prose.

## Conversation-first product hierarchy

The Cockpit must remain an operating workspace, not a form dump. Its stable
composition is:

- a full-width product overview with V3 run status and observation count;
- a conversation-first main column showing the selected run objective, bounded
  latest observations, confirmed findings, final-report readiness and the
  compact run composer;
- a context rail containing the current mission/target, active-run metrics,
  recent runs and direct links to Task Center and Reports;
- a collapsed full run manager for switching every engagement-scoped run and
  inspecting the complete evidence/report projection.

The composer keeps natural-language intent, task type and execution environment
visible. Capability packs, resource scope, approved assets, adapter, maximum
steps and task package stay in an explicit advanced section. Selecting another
run, changing locale or resizing the viewport must not require a different page
or domain-specific form.

Task Center must show projects with an empty default filter; an engagement id
is a selected scope, not a free-text filter value. Reports metrics must derive
from the same engagement-scoped Runtime V3 run list used by the run panel, not
from stale legacy report props. Run provenance is collapsible and pack labels
use localized presentation names while preserving the canonical pack identifier
as secondary metadata.

## Unified product information architecture

Runtime V3 is one execution model for Web, Host, Crypto, RE, Pwn, Forensics,
Cloud and every other security domain. The primary navigation therefore has no
separate Host Pentest or Deep-Test workflow page:

- every primary workspace has the same project selector and stable header;
- `Assets & Attack Surface` is derived only from the selected Runtime V3 run:
  authorized targets, normalized observed endpoints, observation/evidence
  counts, evidence mix and confirmed findings linked through evidence ids;
- `Run Analytics` replaces the legacy channel/canary/traffic dashboard. It
  aggregates engagement-scoped `RuntimeV3RunSummary` values and loads one
  `RuntimeV3RunViewModel` only for the selected run to show evidence,
  observation, artifact and finding breakdowns;
- `/host` redirects to `/tasks` and `/deeptest` redirects to `/analytics`;
  these redirects preserve bookmarks without retaining retired execution or
  presentation surfaces;
- Settings contains only V3-backed operational controls: model routes, risk
  mode, report language, MCP connectors, data/RAG, tool inventory, credential
  services and control-plane health. V2 sub-agent validators, worker limits,
  disconnected hooks/notifications, Host-learning probes and legacy
  archive/project-memory panels are removed from the product surface;
- DeepSeek frontend presets are flash-only (`deepseek-flash`); no Pro model is
  advertised or selected by normal product defaults.

Project state is never inferred from retired V2 mission rows or Stage 1/2
handoff fields. Task Center, Targets & Authorization and Reports use the
engagement's latest Runtime V3 run for status, and project switching uses the
shared `ProjectScopeSwitcher` rather than a mission switcher. `RunSummary`
carries `engagement_id` so the frontend can group runs without per-project
N+1 requests; the existing viewmodel and reports contract remain the only
source of truth.

The Control Plane settings domain shows only V3/runtime health checks. The
legacy `/engagements/{id}/readiness` two-stage Stage 2 handoff card is removed
from the product surface so the server can report historical readiness without
the console presenting it as a current workflow requirement. On narrow
viewports, workspace overviews and project pickers use constrained grid tracks
and shrinkable selectors; every primary workspace must have zero document
horizontal overflow at 390×844.

