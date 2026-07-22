# Knowledge Gateway

This service provides the V2 shared knowledge layer for reviewed built-in sources, external references, and runtime
operator-managed knowledge sources.

Current alpha behavior:

| Component | Status |
| --- | --- |
| `netsec_knowledge_service.models` | Knowledge source, chunk, citation, trust level, TTL and query models |
| `netsec_knowledge_service.registry` | File-backed knowledge registry with runtime overlay roots, review/status filtering, citations and pluggable retrieval backends |
| `netsec_knowledge_service.retrieval` | Local hybrid retrieval: deterministic lexical/metadata ranking plus optional scikit-learn TF-IDF semantic rerank, behind the same contract as future pgvector |
| `netsec_knowledge_service.catalog` | Runtime knowledge catalog store for upsert, status changes and index snapshot rebuilds |
| `netsec_knowledge_service.sql_store` | SQL-backed mirror for catalog reindexing, index run history and future pgvector migration |
| `netsec_knowledge_service.sql_schema` | SQLAlchemy schema contract for production sources, chunks, embeddings, index runs and pgvector extension wiring |
| Control plane integration | Read-only sources/search plus runtime catalog management routes available through the control plane |

Runtime vector storage should later move to PostgreSQL/pgvector without changing the `KnowledgeQuery -> KnowledgeSearchHit`
contract. The local hybrid backend is the transition layer for offline Kali installs and tests.

The current alpha keeps Markdown sources as the authoring source of truth, mirrors the active catalog into SQL on each
reindex, and records every reindex as a structured `index_runs` row. That gives the control plane a durable audit trail
now and a direct bridge to a future embedding provider / pgvector backend later.
