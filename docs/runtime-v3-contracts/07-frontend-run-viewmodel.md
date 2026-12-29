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

Product report projections additionally expose typed `documents[]` with
`zh-CN` and `en-US` domain-profiled professional Markdown, semantic filenames
and content hashes (audit-only fields). The immutable `ReportView.markdown`
remains an audit snapshot in the typed projection and is never rendered in the
primary UI; the browser must not treat it as the report reading surface.

`GET /runtime-v3/runs/{run_id}` accepts an optional
`language=zh-CN|en-US` query parameter for system-projected labels and
normalized evidence summaries. When omitted, projection falls back to the
task's response language. The Web console passes the current interface locale
so generated chrome does not mix languages with the original task text.
`GET /runtime-v3/projects/{project_id}/reports/{run_id}` accepts the same
optional language parameter so evidence, proof-chain and artifact surfaces in
the report view use the same system-projected language as the surrounding UI.

The UI must not import obligation/debt/settlement/repair types or infer success
from model text.

Product-level entity ownership, cross-page navigation, WorkSession separation
and project/global resource layering follow
[`../design/product-blueprint.md`](../design/product-blueprint.md). This file
remains the authority for the canonical Run ViewModel and field mapping. Page
names and scope descriptions later in this document that still mention a
global Task Center or the current Scope page describe migration status until
the corresponding product module is implemented.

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
| verified submitted result | `RunSummary.accepted_result*` and product delivery outcome | derived only from a succeeded evaluator-accepted terminal record; includes counter and digest |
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
- an accepted CTF flag or submitted answer is shown as an explicitly labelled
  verified result with source sequence and SHA-256; rejected, partial, pending
  or unverified candidate values never use the verified-result surface;
- evidence, observation, action and proof-chain cards render bounded readable
  excerpts; Python byte reprs, long encoded blobs and raw command output stay in
  a secondary technical panel or downloadable artifact;
- the ViewModel never renders raw stdout/stderr summaries for execution-output
  kinds (`shell_result`, `external_cli_result`, `python_result`, `quickjs_result`
  and process results) in primary cards or drawers; it projects a localized
  outcome (`succeeded/failed`, exit code when known) plus either an artifact
  pointer or an explicit raw-output-omitted note. Artifact cards state that raw
  content is available through controlled download. Python bytes wrappers,
  platform entity IDs, UUIDs, long hex digests, absolute workspace paths and
  redaction sentinels never become primary card, drawer or report text. Hidden
  fragments are omitted from user-facing prose; placeholder forms such as `***`,
  `（敏感内容已隐去）` or `(sensitive content removed)` are forbidden in visible
  copy. Official accepted values remain available through the independent
  Verified Result surface;
- execution-output observation and evidence views carry a separate sanitized
  `action_summary` for a single-line command, while the output itself stays in
  the artifact. Evidence cards and drawers show this action label as compact
  inline code so otherwise identical shell executions remain distinguishable
  without exposing stdout/stderr;
- model-authored Finding summaries, Claim summaries and Verdict reasons are
  rendered through the shared Markdown + KaTeX reader rather than the plain-text
  excerpt flattener. Newlines and Markdown structure must be preserved, and
  legacy long single-paragraph summaries may be split into readable paragraphs
  without changing their content. ASCII exponent/subscript tokens in legacy
  unformatted summaries may be promoted to KaTeX outside code blocks and
  existing math spans so multiplication signs are not consumed as Markdown
  emphasis. A Claim already exposed as the top-level Finding narrative is not
  repeated as a second identical text card; its count remains available as a tag;
- analysis surfaces use one drawer-level scroll container rather than nested
  scrollbars. Long Markdown summaries use an explicit expand/collapse control
  with comfortable body typography (line height around 1.75, constrained line
  length, rendered inline code and KaTeX) and never flatten Markdown to a
  single-line plain-text excerpt;
- artifact cards expose an in-product preview before download. Markdown
  artifacts render through the Markdown + KaTeX reader; JSON is formatted;
  UTF-8 text/code renders in a bounded scrollable code surface; images and PDFs
  render inline within explicit size ceilings; binary or oversized artifacts
  state why preview is unavailable and keep the raw download action. Preview
  must never inject raw HTML;
- artifact downloads use a semantic lowercase kebab-case slug plus a short
  content digest and media-type extension when known; the route preserves the
  legacy opaque fallback only for custom readers that do not supply a filename;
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
- the final-report surface renders only the user-facing bilingual deliverable
  document; it carries a visible in-reader `中文 / English` switch and renders
  GFM Markdown, tables, fenced code, links and KaTeX math (`$...$`, `$$...$$`).
  The frozen `ReportView.markdown` is never rendered in the primary Web/CLI
  report view; full provenance remains in the JSON/technical export.
- main report and card views contain no platform entity IDs, evidence/observation
  ID lists, source/content/projection hashes, workspace absolute paths, raw
  stdout/bytes or internal enum values. Those identifiers move to the JSON
  technical export and typed API projection and are not rendered in the primary UI.
- the confirmed-finding card and drawer put the official accepted flag/result,
  a readable analysis summary and human evidence summaries first. Internal claim,
  verdict, evidence and artifact identifiers are not primary content.
- the console locale is submitted as `response_language` (`auto`, `zh-CN` or
  `en-US`) when a Run starts, frozen into `TaskSpec` / `ModelVisibleContext`,
  and inherited by delegated child Agents. Model-authored prose follows that
  language while command lines, code, tool/capability IDs, hashes, protocol
  fields, URLs and verbatim target/tool output remain unchanged. Deterministic
  report headings and fallback copy use the same language; stored historical
  reports are never rewritten.
- UI chrome and source data are separate display categories. Reports are authored
  in both `zh-CN` and `en-US` by the Agent and validated by the platform; the UI
  never fabricates a translation or promotes raw technical fields into the
  deliverable body.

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
  aggregates project-scoped `RuntimeV3RunSummary` values and loads one
  `RuntimeV3RunViewModel` only for the selected run to show evidence,
  observation, artifact and finding breakdowns;
- `/host` and `/host`-era bookmarks redirect to `/project-tasks`, while
  `/deeptest` redirects to `/analytics`;
  these redirects preserve bookmarks without retaining retired execution or
  presentation surfaces;
- Settings contains only V3-backed operational controls: model routes, report
  language, MCP connectors, data/RAG, tool inventory, credential
  services and control-plane health. V2 sub-agent validators, worker limits,
  disconnected hooks/notifications, Host-learning probes and legacy
  archive/project-memory panels are removed from the product surface;
- DeepSeek frontend presets are flash-only (`deepseek-flash`); no Pro model is
  advertised or selected by normal product defaults.

Project state is never inferred from retired V2 mission rows or Stage 1/2
handoff fields. Project Tasks, Professional Mode and Reports use the project's
latest Runtime V3 run for status, and project switching uses the shared
`ProductProjectContextBar`. `RunSummary` carries `project_id` so the frontend
can group runs without per-project N+1 requests; the existing ViewModel and
reports contract remain the only source of truth.

The Control Plane settings domain shows only V3/runtime health checks. Legacy
V2 readiness routes and two-stage handoff cards have been physically deleted.
On narrow
viewports, workspace overviews and project pickers use constrained grid tracks
and shrinkable selectors; every primary workspace must have zero document
horizontal overflow at 390×844.

## Runtime V3 model-role configuration

The Settings model-role surface is catalog-driven from the Runtime V3 runtime
role catalog, not from the retired eight-role V2 pipeline list. The catalog
contains three core model roles (`main_agent`, `evidence_judge`,
`objective_verifier`) and the 19 canonical domain Agent roles declared in
`configs/runtime-v3/domain-agents.yaml`. Retired combined domain-role names and
old profiles are rejected rather than mapped or silently migrated. The API exposes role definitions and
resolved role profiles at `GET /model-provider/v3-roles`; role overrides use
the existing PUT role-profile route with validation against the V3 catalog.

Runtime V3 freezes role-specific model bindings at run creation: the primary
domain Agent uses its own role profile (falling back to `main_agent`), Judge
uses `evidence_judge`, Objective Verifier uses `objective_verifier`, and a
delegated child Agent resolves the model of its delegated domain role. Retired
V2 role names such as `host_pentest` and retired V3-era combined role names are
rejected by the V3 model configuration surface rather than silently migrated.

RunSummary also projects the frozen `preset_id`, `target_context`,
`continuity_mode`, root/sub-agent instance identifiers and
`effective_profile_hash` so later product views can explain which Agent binding
produced a Run without exposing model-private planning text.

`RunSummary.effective_approval_policy` projects the frozen execution
environment's approval policy (`auto` or `manual`). It is distinct from the
project `risk_mode`: the project risk policy describes the authorization posture
for target work, while the environment approval policy determines whether a
specific Run waits for per-action operator approval. A competition or isolated
environment may therefore keep a project-level `manual_review` policy while the
Run itself executes autonomously under `auto` pre-authorization. Primary UI
labels must state this boundary explicitly (`项目风险策略` for the project value
and `运行审批` for the effective Run policy); the UI must not present the
project policy as the current Run's approval state.

System Settings contains only real service configuration. Per-engagement
`risk_mode` authorization is removed from Settings and remains in the
professional authorization/task entry. No local-only settings toggle may
masquerade as a system configuration.

## Professional Mode and role-directed runs

The sidebar page formerly called Targets & Authorization is the Professional
Mode. It has one authorization responsibility and one execution
responsibility:

- the authorization section creates, edits and selects projects, targets, RoE
  and quotas; creating or selecting a project never starts a run. Project
  creation goes through the shared workflow action, which inserts the returned
  project summary into the engagement catalog before changing the current id,
  so the lifecycle reconciler cannot roll the selection back during refresh;
- the task section embeds the same `RuntimeV3RunComposer` used by Agent Chat,
  but enables catalog-driven role selection and uses the page-specific submit
  label. Task types, domain Agents, environments, capability packs, adapters
  and task packages come from `RuntimeV3CatalogResponse`, never a static role
  table or benchmark-specific form.

The composer submits optional `agent_profile_id` and `agent_role` alongside the
ordinary run request. Omitting both preserves automatic task-type matching;
supplying either validates the selected domain Agent against the registry and
the task type. An incompatible or unknown selection is a contract error and
must not create a run. The selection and capability packs survive storage and
recovery so resumed runs retain their role provenance. The main conversation
remains the free-form entry where the model chooses task type, role, tools and
deliverable without forcing the operator through this form.

