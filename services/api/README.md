# NetSec V2 Control Plane API

Planned stack: FastAPI + Pydantic v2 + SQLAlchemy/Alembic + PostgreSQL/pgvector.

Current implementation:

| Component | Status |
| --- | --- |
| `netsec_control_plane.engagements` | Creates immutable `ScopePolicySnapshot` from Engagement input |
| `netsec_control_plane.store` | Store protocol plus in-memory alpha repository with Engagement, candidate asset ingestion, asset approval/rejection, target selection, approval decisions, and append-only events |
| `netsec_control_plane.sql_store` | SQLAlchemy-backed durable store for SQLite alpha recovery and PostgreSQL production wiring |
| `netsec_control_plane.model_config` | Web-editable model provider metadata and local ignored secret-file injection for Host Agent subprocesses |
| `netsec_control_plane.host_scheduler` | Explicit Host run starter that launches prepared V1 runs without a shell, records logs/status, and blocks legacy `present` or high-risk bypass flags |
| `netsec_control_plane.app` | FastAPI app exposing Engagement, passive discovery, asset approval/rejection, target selection, Skill recommendation, model configuration, Host run preparation/start, events, and health routes |
| `netsec_control_plane.handoff` | Builds versioned `PentestHandoff` objects from approved `AssetAssessmentPackage` targets |
| `netsec_control_plane.server` | Enforces loopback-by-default binding unless authentication is enabled |
| Operator Console | Static console mounted at `/console/operator-console.html` for manual Engagement, asset approval, target selection, event review, and handoff preview |
| Database persistence | SQL store implemented; PostgreSQL compose/migrations pending |

Responsibilities:

| Area | Responsibility |
| --- | --- |
| Engagement | Create tasks from root domains, CIDRs, ASNs, risk mode, time window, credentials refs, and quotas |
| Scope | Produce immutable `ScopePolicySnapshot` and enforce candidate-to-approved transitions |
| Assets | Store normalized assets, relations, ownership confidence, sources, and approval state |
| Events | Append-only `AgentEvent` stream for UI, audit, restore, and reports |
| Runs | Manage Web Asset Agent runs and isolated Host Pentest Agent runs |
| Model config | Store non-secret provider metadata, accept local key updates, and inject secrets into Host Agent runtime environment |
| Evidence | Store and query target-bound `EvidenceReference` objects |
| Knowledge | Manage pgvector-backed documents, versions, status, TTL, citations, and rebuilds |
| Skills | Manage draft/approved/deprecated/rejected Skill lifecycle |
| Approvals | Queue and record human decisions for assets, quotas, targets, branches, and high-risk actions |

The API owns product state. Agent services own execution and report through versioned contracts.
