# Knowledge Gateway

This service provides the V2 shared knowledge layer for reviewed built-in sources and external references.

Current alpha behavior:

| Component | Status |
| --- | --- |
| `netsec_knowledge_service.models` | Knowledge source, chunk, citation, trust level, TTL and query models |
| `netsec_knowledge_service.registry` | File-backed knowledge registry with review/status filtering, citations and lexical scoring |
| Control plane integration | Read-only sources and search routes planned/available through the control plane |

Runtime vector storage should later move to PostgreSQL/pgvector without changing the API contract.
