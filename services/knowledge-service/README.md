# Knowledge Gateway

This service provides the V2 shared knowledge layer for reviewed built-in sources, external references, and runtime
operator-managed knowledge sources.

Current alpha behavior:

| Component | Status |
| --- | --- |
| `netsec_knowledge_service.models` | Knowledge source, chunk, citation, trust level, TTL and query models |
| `netsec_knowledge_service.registry` | File-backed knowledge registry with runtime overlay roots, review/status filtering, citations and pluggable retrieval backends |
| `netsec_knowledge_service.retrieval` | Local hybrid retrieval and SQL vector-aware rerank: deterministic lexical/metadata ranking, optional scikit-learn TF-IDF semantic rerank, and stored embedding similarity behind the same contract as future pgvector |
| `netsec_knowledge_service.embeddings` | Embedding provider layer with disabled/hash/Ollama/OpenAI-compatible modes, batching, vector validation and cosine helper |
| `netsec_knowledge_service.catalog` | Runtime knowledge catalog store for upsert, status changes and index snapshot rebuilds |
| `netsec_knowledge_service.sql_store` | SQL-backed mirror for catalog reindexing, index run history, chunk embedding storage and vector-aware search fallback before pgvector migration |
| `netsec_knowledge_service.sql_schema` | SQLAlchemy schema contract for production sources, chunks, embeddings, index runs and pgvector extension wiring |
| Control plane integration | Read-only sources/search plus runtime catalog management routes available through the control plane |

Runtime vector storage should later move to PostgreSQL/pgvector without changing the `KnowledgeQuery -> KnowledgeSearchHit`
contract. The local hybrid backend and SQL JSON-vector path are the transition layer for offline Kali installs and tests.

The current alpha keeps Markdown sources as the authoring source of truth, mirrors the active catalog into SQL on each
reindex, records every reindex as a structured `index_runs` row, and can use stored chunk embeddings during
`/knowledge:search` when the control plane has a configured embedding provider. That gives the control plane a durable
audit trail now and a direct bridge to a future pgvector backend later.

Embedding indexing is disabled by default. For Kali/local semantic indexing, start the control plane with a database URL
and an embedding provider, for example:

```bash
ollama pull bge-m3
python -m netsec_control_plane \
  --database-url sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3 \
  --knowledge-embedding-provider ollama \
  --knowledge-embedding-model bge-m3
```

The `hash` provider is only intended for offline tests and degraded local validation; it exercises the same storage path
without making model calls.
