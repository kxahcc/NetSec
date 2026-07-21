# Knowledge Gateway

This service provides the V2 shared knowledge layer for reviewed built-in sources, external references, and runtime
operator-managed knowledge sources.

Current alpha behavior:

| Component | Status |
| --- | --- |
| `netsec_knowledge_service.models` | Knowledge source, chunk, citation, trust level, TTL and query models |
| `netsec_knowledge_service.registry` | File-backed knowledge registry with runtime overlay roots, review/status filtering, citations and lexical scoring |
| `netsec_knowledge_service.catalog` | Runtime knowledge catalog store for upsert, status changes and index snapshot rebuilds |
| Control plane integration | Read-only sources/search plus runtime catalog management routes available through the control plane |

Runtime vector storage should later move to PostgreSQL/pgvector without changing the API contract.
