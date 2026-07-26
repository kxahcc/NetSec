# NetSec V2 Control Plane API

Planned stack: FastAPI + Pydantic v2 + SQLAlchemy/Alembic + PostgreSQL/pgvector.

Current implementation:

| Component | Status |
| --- | --- |
| `netsec_control_plane.engagements` | Creates immutable `ScopePolicySnapshot` from Engagement input |
| `netsec_control_plane.store` | Store protocol plus in-memory alpha repository with Engagement, candidate asset ingestion, asset approval/rejection, target selection, Web assessment coverage, approval decisions, and append-only events |
| `netsec_control_plane.sql_store` | SQLAlchemy-backed durable store for SQLite alpha recovery and PostgreSQL production wiring |
| `netsec_control_plane.model_config` | Web-editable model provider metadata and local ignored secret-file injection for Agent Worker and Host runtime processes |
| `netsec_control_plane.host_scheduler` | Explicit Host run starter/resume preparer for unified V2 Host runs; records logs/status and keeps high-risk execution under Risk Mode, Tool Runtime, Evidence Judge, and Human Gate semantics |
| `netsec_control_plane.app` | FastAPI app exposing Engagement, flow state, Agent Context Pack, passive discovery, latest Web assessment, Web surface probe, asset approval/rejection, asset graph, target selection, Evidence refs, Skill recommendation, Skill draft generation/approval, Knowledge Gateway search/source listing/catalog management/reindex, model configuration, Web-assessment-gated Host run preparation/start/recovery/prepare-resume, unified report preview/Markdown download, events, and health routes |
| `netsec_control_plane.handoff` | Builds versioned `PentestHandoff` objects from approved `AssetAssessmentPackage` targets after Stage 1 coverage has been checked |
| `netsec_control_plane.server` | Enforces loopback-by-default binding unless authentication is enabled |
| Operator Console | React/Vite console mounted at `/app/` when `apps/web/dist/index.html` exists, otherwise static fallback console at `/console/operator-console.html` for manual Engagement, asset approval, target selection, event review, flow guidance, asset graph, handoff preview, and Host run recovery |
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
| Model config | Store non-secret provider metadata, accept local key updates, and inject secrets into Agent Worker and Host runtime environments |
| Evidence | Store and query target-bound `EvidenceReference` objects, currently from Stage 1 Web assessments and later from Host Agent sync |
| Reports | Build read-only unified Engagement reports with safety boundary, Web surface, Host runs, evidence refs, remediation/next actions, audit trail, stable source hash, markdown hash, and downloadable Markdown |
| Knowledge | Gateway with citations, TTL, trust level, direct-HTTP online context fetch, source listing, contextual search, runtime catalog management and index snapshot rebuilds; PostgreSQL/pgvector is the recommended production retrieval backend |
| Skills | Manage draft/approved/deprecated/rejected Skill lifecycle, runtime Skill Distiller drafts and publication gating |
| Approvals | Queue and record human decisions for assets, quotas, targets, branches, and high-risk actions |

The API owns product state. Agent services own execution and report through versioned contracts.

Default Stage 2 behavior is target-type aware: `handoffs:preview` and `host-runs:prepare` require Web/domain/URL targets to be approved and covered by the latest Web surface assessment, while explicit user-supplied IP, IP:port, or concrete service targets may start directly at the Host Agent stage after scope locking. Risk Mode controls whether high-risk actions run, gate, or block; it does not hide tool capability from the Agent.
