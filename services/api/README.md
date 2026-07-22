# NetSec V2 Control Plane API

Planned stack: FastAPI + Pydantic v2 + SQLAlchemy/Alembic + PostgreSQL/pgvector.

Current implementation:

| Component | Status |
| --- | --- |
| `netsec_control_plane.engagements` | Creates immutable `ScopePolicySnapshot` from Engagement input |
| `netsec_control_plane.store` | Store protocol plus in-memory alpha repository with Engagement, candidate asset ingestion, asset approval/rejection, target selection, Web assessment coverage, approval decisions, and append-only events |
| `netsec_control_plane.sql_store` | SQLAlchemy-backed durable store for SQLite alpha recovery and PostgreSQL production wiring |
| `netsec_control_plane.model_config` | Web-editable model provider metadata and local ignored secret-file injection for Host Agent subprocesses |
| `netsec_control_plane.host_scheduler` | Explicit Host run starter/resume preparer that launches prepared V1 runs without a shell, records logs/status, and blocks legacy `present` or high-risk bypass flags |
| `netsec_control_plane.app` | FastAPI app exposing Engagement, flow state, Agent Context Pack, passive discovery, latest Web assessment, Web surface probe, asset approval/rejection, asset graph, target selection, Evidence refs, Skill recommendation, Skill draft generation/approval, Knowledge Gateway search/source listing/catalog management/reindex, model configuration, Web-assessment-gated Host run preparation/start/recovery/prepare-resume, unified report preview/Markdown download, events, and health routes |
| `netsec_control_plane.handoff` | Builds versioned `PentestHandoff` objects from approved `AssetAssessmentPackage` targets after Stage 1 coverage has been checked |
| `netsec_control_plane.server` | Enforces loopback-by-default binding unless authentication is enabled |
| Operator Console | React/Vite console mounted at `/app/` when `apps/web/dist/index.html` exists, otherwise legacy static console at `/console/operator-console.html` for manual Engagement, asset approval, target selection, event review, flow guidance, asset graph, handoff preview, and Host run recovery |
| Database persistence | SQL store implemented; PostgreSQL compose/migrations pending |

Responsibilities:

| Area | Responsibility |
| --- | --- |
| Engagement | Create tasks from root domains, CIDRs, ASNs, risk mode, time window, credentials refs, and quotas |
| Flow state | Summarize current phase, gate status, blockers, metrics and recommended next operator actions without changing execution permissions |
| Agent context | Build read-only Web/Host Agent context packs with target assets, Web assessment, Host run, Knowledge hits, Skill recommendations, safety policy, evidence requirements, and LLM brief |
| Scope | Produce immutable `ScopePolicySnapshot` and enforce candidate-to-approved transitions |
| Assets | Store normalized assets, expose Asset Graph nodes/edges, support multi-asset approval/rejection, relations, ownership confidence, sources, and approval state |
| Web surface | Run approved-only non-destructive probe profiles, enforce HTTP/port quotas, persist real command output artifacts with hashes, store and query latest Web assessment with assessed asset IDs, relations and candidate findings, classify Web/API/admin/login/exposure surface, aggregate Web service observations from HTTP and optional naabu/Nmap probes, and enrich Stage 2 handoffs |
| Events | Append-only `AgentEvent` stream for UI, audit, restore, and reports |
| Runs | Manage Web Asset Agent runs and isolated Host Pentest Agent runs, including checkpoint/recovery inspection and prepared checkpoint resume |
| Model config | Store non-secret provider metadata, accept local key updates, and inject secrets into Host Agent runtime environment |
| Evidence | Store and query target-bound `EvidenceReference` objects, currently from Stage 1 Web assessments and later from Host Agent sync |
| Reports | Build read-only unified Engagement reports with safety boundary, Web surface, Host runs, evidence refs, remediation/next actions, audit trail, stable source hash, markdown hash, and downloadable Markdown |
| Knowledge | Read-only gateway alpha with citations, TTL, trust level, source listing, contextual search, runtime catalog management and index snapshot rebuilds; pgvector-backed embeddings follow later |
| Skills | Manage draft/approved/deprecated/rejected Skill lifecycle, runtime Skill Distiller drafts and publication gating |
| Approvals | Queue and record human decisions for assets, quotas, targets, branches, and high-risk actions |

The API owns product state. Agent services own execution and report through versioned contracts.

Default Stage 2 behavior is intentionally gated: `handoffs:preview` and `host-runs:prepare` require selected assets to be approved and covered by the latest Web surface assessment. Pure V1/IP control-group runs should stay on the V1 legacy path or a future explicit override, not the default V2 ASM/Web entry flow.
