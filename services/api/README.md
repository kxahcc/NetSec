# NetSec V2 Control Plane API

Planned stack: FastAPI + Pydantic v2 + SQLAlchemy/Alembic + PostgreSQL/pgvector.

Current implementation:

| Component | Status |
| --- | --- |
| `netsec_control_plane.engagements` | Creates immutable `ScopePolicySnapshot` from Engagement input |
| FastAPI app | Planned; local environment currently needs FastAPI/Uvicorn dependency installation |
| Database persistence | Planned |

Responsibilities:

| Area | Responsibility |
| --- | --- |
| Engagement | Create tasks from root domains, CIDRs, ASNs, risk mode, time window, credentials refs, and quotas |
| Scope | Produce immutable `ScopePolicySnapshot` and enforce candidate-to-approved transitions |
| Assets | Store normalized assets, relations, ownership confidence, sources, and approval state |
| Events | Append-only `AgentEvent` stream for UI, audit, restore, and reports |
| Runs | Manage Web Asset Agent runs and isolated Host Pentest Agent runs |
| Evidence | Store and query target-bound `EvidenceReference` objects |
| Knowledge | Manage pgvector-backed documents, versions, status, TTL, citations, and rebuilds |
| Skills | Manage draft/approved/deprecated/rejected Skill lifecycle |
| Approvals | Queue and record human decisions for assets, quotas, targets, branches, and high-risk actions |

The API owns product state. Agent services own execution and report through versioned contracts.
