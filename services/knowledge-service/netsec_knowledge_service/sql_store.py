from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy import create_engine, delete, insert, select, text
from sqlalchemy.engine import Engine

from .embeddings import KnowledgeEmbeddingProvider, batched_embeddings
from .models import (
    KnowledgeChunk,
    KnowledgeIndexRunRecord,
    KnowledgeQuery,
    KnowledgeReindexResponse,
    KnowledgeSearchResponse,
    KnowledgeSource,
    KnowledgeStatus,
    KnowledgeTrustLevel,
)
from .registry import KnowledgeRegistry, _utc_now
from .retrieval import (
    EmbeddingKnowledgeRetrievalBackend,
    HybridKnowledgeRetrievalBackend,
    KnowledgeRetrievalBackend,
    KnowledgeSearchDocument,
)
from .sql_schema import (
    initialize_knowledge_schema,
    knowledge_chunks,
    knowledge_embeddings,
    knowledge_index_runs,
    knowledge_sources,
    knowledge_schema_status,
)


class KnowledgeSqlCatalogStore:
    """SQL-backed mirror for the runtime knowledge catalog.

    The file registry remains the authoring source of truth. This store mirrors the current registry into SQL so the
    control plane can persist index snapshots now and move to pgvector-backed retrieval later without changing the
    catalog contract.
    """

    def __init__(self, database_url_or_engine: Engine | str, *, initialize_schema: bool = True) -> None:
        if isinstance(database_url_or_engine, str):
            self.engine = create_engine(database_url_or_engine, future=True)
        else:
            self.engine = database_url_or_engine
        if initialize_schema:
            initialize_knowledge_schema(self.engine)

    def schema_status(self) -> dict[str, Any]:
        status = knowledge_schema_status(self.engine)
        runs = self.list_index_runs()
        latest = runs[0] if runs else None
        status.update(
            {
                "index_run_count": len(runs),
                "latest_index_run": latest.model_dump(mode="json") if latest else None,
            }
        )
        return status

    def sync_registry(
        self,
        registry: KnowledgeRegistry,
        *,
        generated_at: datetime | None = None,
        backend: str = "file_registry",
        embedding_backend: KnowledgeEmbeddingProvider | None = None,
        embedding_provider_name: str | None = None,
        embedding_model: str | None = None,
        embeddings: dict[tuple[str, str, str], list[float]] | None = None,
        embedding_batch_size: int = 32,
        index_snapshot_path: str | Path | None = None,
        extra_metadata: dict[str, Any] | None = None,
    ) -> KnowledgeReindexResponse:
        generated_at = generated_at or _utc_now()
        documents = registry.iter_documents()
        source_count = len(documents)
        chunk_count = sum(len(chunks) for _, chunks in documents)
        embedding_count = 0
        status_counts = Counter()
        source_type_counts = Counter()
        trust_level_counts = Counter()
        ttl_counts = Counter()
        source_ids: list[str] = []
        embedding_status = "disabled"
        if embedding_backend is not None:
            embeddings = _build_embedding_map(
                documents,
                embedding_backend,
                batch_size=embedding_batch_size,
            )
            embedding_provider_name = embedding_backend.provider_name
            embedding_model = embedding_backend.model
            embedding_status = "built"
        elif embeddings:
            embedding_status = "precomputed"

        schema = self.schema_status()
        pgvector_storage = bool(schema.get("vector_column_available"))
        with self.engine.begin() as conn:
            conn.execute(delete(knowledge_embeddings))
            conn.execute(delete(knowledge_chunks))
            conn.execute(delete(knowledge_sources))
            for source, chunks in documents:
                source_ids.append(source.source_id)
                status_counts[source.status.value] += 1
                source_type_counts[source.source_type.value] += 1
                trust_level_counts[source.trust_level.value] += 1
                ttl_counts[source.ttl_state(as_of=generated_at)] += 1
                conn.execute(
                    insert(knowledge_sources).values(
                        source_id=source.source_id,
                        version=source.version,
                        status=source.status.value,
                        source_type=source.source_type.value,
                        trust_level=source.trust_level.value,
                        uri=source.uri,
                        retrieved_at=source.retrieved_at,
                        ttl_seconds=source.ttl_seconds,
                        content_sha256=source.content_sha256,
                        source_json=source.model_dump(mode="json"),
                        created_at=source.created_at,
                        updated_at=source.updated_at,
                    )
                )
                for chunk in chunks:
                    conn.execute(
                        insert(knowledge_chunks).values(
                            source_id=chunk.source_id,
                            version=source.version,
                            chunk_id=chunk.chunk_id,
                            ordinal=chunk.ordinal,
                            title=chunk.title,
                            text=chunk.text,
                            text_sha256=chunk.text_sha256,
                            chunk_json=chunk.model_dump(mode="json"),
                            created_at=generated_at,
                        )
                    )
                    embedding = None
                    if embeddings is not None:
                        embedding = embeddings.get((source.source_id, source.version, chunk.chunk_id))
                    if embedding is not None:
                        conn.execute(
                            insert(knowledge_embeddings).values(
                                source_id=source.source_id,
                                version=source.version,
                                chunk_id=chunk.chunk_id,
                                provider=embedding_provider_name or "unknown",
                                model=embedding_model or "unknown",
                                dimension=len(embedding),
                                content_sha256=source.content_sha256,
                                text_sha256=chunk.text_sha256,
                                embedding_json=list(embedding),
                                created_at=generated_at,
                            )
                        )
                        if pgvector_storage:
                            conn.execute(
                                text(
                                    "UPDATE netsec_knowledge_embeddings SET embedding_vector = CAST(:vector AS vector) "
                                    "WHERE source_id = :source_id AND version = :version AND chunk_id = :chunk_id "
                                    "AND provider = :provider AND model = :model"
                                ),
                                {
                                    "vector": _pgvector_literal(embedding),
                                    "source_id": source.source_id,
                                    "version": source.version,
                                    "chunk_id": chunk.chunk_id,
                                    "provider": embedding_provider_name or "unknown",
                                    "model": embedding_model or "unknown",
                                },
                            )
                        embedding_count += 1

            index_id = f"knowledge-index-{generated_at.strftime('%Y%m%d%H%M%S')}-{uuid4().hex[:12]}"
            conn.execute(
                insert(knowledge_index_runs).values(
                    index_id=index_id,
                    backend=backend,
                    embedding_provider=embedding_provider_name,
                    embedding_model=embedding_model,
                    source_count=source_count,
                    chunk_count=chunk_count,
                    embedding_count=embedding_count,
                    metadata_json={
                        "schema_version": "v2.knowledge_index/1",
                        "backend": backend,
                        "generated_at": generated_at.isoformat(),
                        "index_snapshot_path": str(index_snapshot_path) if index_snapshot_path else "",
                        "roots": [str(root) for root in registry.roots],
                        "source_ids": source_ids,
                        "source_type_counts": dict(source_type_counts),
                        "status_counts": dict(status_counts),
                        "trust_level_counts": dict(trust_level_counts),
                        "ttl_counts": dict(ttl_counts),
                        "embedding_status": embedding_status,
                        "embedding_provider": embedding_provider_name,
                        "embedding_model": embedding_model,
                        "embedding_dimension": _embedding_dimension(embeddings),
                        "vector_storage": "pgvector" if pgvector_storage else "json",
                        **(extra_metadata or {}),
                    },
                    created_at=generated_at,
                )
            )

        return KnowledgeReindexResponse(
            reindexed_at=generated_at,
            index_snapshot_path=str(index_snapshot_path) if index_snapshot_path else "",
            source_count=source_count,
            chunk_count=chunk_count,
        )

    def iter_documents(
        self,
        *,
        statuses: tuple[KnowledgeStatus, ...] = (KnowledgeStatus.ACTIVE,),
        include_expired: bool = False,
    ) -> tuple[tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]], ...]:
        now = _utc_now()
        documents: list[tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]]] = []
        with self.engine.begin() as conn:
            source_rows = conn.execute(
                select(knowledge_sources).order_by(
                    knowledge_sources.c.source_type,
                    knowledge_sources.c.source_id,
                    knowledge_sources.c.version,
                )
            ).mappings()
            for row in source_rows:
                source = KnowledgeSource.model_validate(row["source_json"])
                if source.status not in statuses:
                    continue
                if not include_expired and source.ttl_state(as_of=now) == "expired":
                    continue
                chunk_rows = conn.execute(
                    select(knowledge_chunks)
                    .where(
                        knowledge_chunks.c.source_id == source.source_id,
                        knowledge_chunks.c.version == source.version,
                    )
                    .order_by(knowledge_chunks.c.ordinal)
                ).mappings()
                chunks = tuple(KnowledgeChunk.model_validate(chunk_row["chunk_json"]) for chunk_row in chunk_rows)
                documents.append((source, chunks))
        return tuple(documents)

    def search(
        self,
        query: KnowledgeQuery,
        *,
        embedding_provider: KnowledgeEmbeddingProvider | None = None,
        retrieval_backend: KnowledgeRetrievalBackend | None = None,
    ) -> KnowledgeSearchResponse:
        query_embedding = _query_embedding_or_none(query, embedding_provider)
        candidate_keys: set[tuple[str, str, str]] | None = None
        schema = self.schema_status()
        if (
            query_embedding is not None
            and embedding_provider is not None
            and schema.get("retrieval_backend") == "pgvector_ann"
        ):
            candidate_keys = self._pgvector_candidate_keys(
                query_embedding,
                provider=embedding_provider.provider_name,
                model=embedding_provider.model,
                limit=max(query.max_results * 8, 40),
            )
        documents = self._search_documents(
            query,
            embedding_provider=embedding_provider,
            candidate_keys=candidate_keys,
        )
        if not any(document.embedding for document in documents):
            query_embedding = None
        backend = retrieval_backend
        if backend is None:
            backend = (
                EmbeddingKnowledgeRetrievalBackend(query_embedding=query_embedding)
                if query_embedding is not None
                else HybridKnowledgeRetrievalBackend()
            )
        return KnowledgeSearchResponse(query=query, hits=backend.search(query, documents))

    def list_index_runs(self) -> tuple[KnowledgeIndexRunRecord, ...]:
        with self.engine.begin() as conn:
            rows = conn.execute(
                select(knowledge_index_runs).order_by(
                    knowledge_index_runs.c.created_at.desc(),
                    knowledge_index_runs.c.index_id.desc(),
                )
            ).mappings()
            return tuple(
                KnowledgeIndexRunRecord(
                    index_id=row["index_id"],
                    backend=row["backend"],
                    embedding_provider=row["embedding_provider"],
                    embedding_model=row["embedding_model"],
                    source_count=row["source_count"],
                    chunk_count=row["chunk_count"],
                    embedding_count=row["embedding_count"],
                    metadata=dict(row["metadata_json"] or {}),
                    created_at=_coerce_datetime(row["created_at"]),
                )
                for row in rows
            )

    def has_indexed_documents(self) -> bool:
        with self.engine.begin() as conn:
            return (
                conn.execute(
                    select(knowledge_chunks.c.chunk_id)
                    .select_from(
                        knowledge_chunks.join(
                            knowledge_sources,
                            (knowledge_chunks.c.source_id == knowledge_sources.c.source_id)
                            & (knowledge_chunks.c.version == knowledge_sources.c.version),
                        )
                    )
                    .limit(1)
                ).first()
                is not None
            )

    def _search_documents(
        self,
        query: KnowledgeQuery,
        *,
        embedding_provider: KnowledgeEmbeddingProvider | None,
        candidate_keys: set[tuple[str, str, str]] | None = None,
    ) -> tuple[KnowledgeSearchDocument, ...]:
        now = _utc_now()
        documents: list[KnowledgeSearchDocument] = []
        with self.engine.begin() as conn:
            source_rows = conn.execute(
                select(knowledge_sources).order_by(
                    knowledge_sources.c.source_type,
                    knowledge_sources.c.source_id,
                    knowledge_sources.c.version,
                )
            ).mappings()
            for row in source_rows:
                source = KnowledgeSource.model_validate(row["source_json"])
                if source.status is not KnowledgeStatus.ACTIVE:
                    continue
                if query.source_types and source.source_type not in query.source_types:
                    continue
                if not query.include_untrusted and source.trust_level is KnowledgeTrustLevel.NETWORK_UNTRUSTED:
                    continue
                ttl_state = source.ttl_state(as_of=now)
                if ttl_state == "expired" and not query.include_expired:
                    continue

                embedding_by_chunk = _embedding_rows_by_chunk(
                    conn.execute(_embedding_select_for(source, embedding_provider=embedding_provider)).mappings()
                )
                chunk_rows = conn.execute(
                    select(knowledge_chunks)
                    .where(
                        knowledge_chunks.c.source_id == source.source_id,
                        knowledge_chunks.c.version == source.version,
                    )
                    .order_by(knowledge_chunks.c.ordinal)
                ).mappings()
                for chunk_row in chunk_rows:
                    chunk = KnowledgeChunk.model_validate(chunk_row["chunk_json"])
                    if candidate_keys is not None and (source.source_id, source.version, chunk.chunk_id) not in candidate_keys:
                        continue
                    documents.append(
                        KnowledgeSearchDocument(
                            source=source,
                            chunk=chunk,
                            ttl_state=ttl_state,
                            embedding=embedding_by_chunk.get(chunk.chunk_id),
                        )
                    )
        return tuple(documents)

    def _pgvector_candidate_keys(
        self,
        query_embedding: tuple[float, ...],
        *,
        provider: str,
        model: str,
        limit: int,
    ) -> set[tuple[str, str, str]]:
        with self.engine.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT source_id, version, chunk_id "
                    "FROM netsec_knowledge_embeddings "
                    "WHERE provider = :provider AND model = :model AND embedding_vector IS NOT NULL "
                    "ORDER BY embedding_vector <=> CAST(:query_vector AS vector) LIMIT :limit"
                ),
                {
                    "provider": provider,
                    "model": model,
                    "query_vector": _pgvector_literal(query_embedding),
                    "limit": int(limit),
                },
            ).mappings()
            return {
                (str(row["source_id"]), str(row["version"]), str(row["chunk_id"]))
                for row in rows
            }


def _coerce_datetime(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    raise TypeError(f"expected datetime-compatible value, got {type(value)!r}")


def _build_embedding_map(
    documents: tuple[tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]], ...],
    provider: KnowledgeEmbeddingProvider,
    *,
    batch_size: int,
) -> dict[tuple[str, str, str], list[float]]:
    keys: list[tuple[str, str, str]] = []
    texts: list[str] = []
    for source, chunks in documents:
        for chunk in chunks:
            keys.append((source.source_id, source.version, chunk.chunk_id))
            texts.append(_embedding_text(source, chunk))
    if not texts:
        return {}
    vectors = batched_embeddings(provider, texts, batch_size=batch_size)
    return {key: list(vector) for key, vector in zip(keys, vectors, strict=True)}


def _embedding_text(source: KnowledgeSource, chunk: KnowledgeChunk) -> str:
    return "\n".join(
        part
        for part in (
            source.title,
            source.summary,
            " ".join(source.tags),
            " ".join(source.applies_to.technologies),
            " ".join(source.applies_to.services),
            " ".join(source.applies_to.vulnerability_families),
            " ".join(source.applies_to.asset_types),
            " ".join(source.applies_to.stages),
            chunk.title,
            chunk.text,
        )
        if part
    )


def _embedding_dimension(embeddings: dict[tuple[str, str, str], list[float]] | None) -> int:
    if not embeddings:
        return 0
    for vector in embeddings.values():
        return len(vector)
    return 0


def _embedding_select_for(source: KnowledgeSource, *, embedding_provider: KnowledgeEmbeddingProvider | None):
    statement = (
        select(knowledge_embeddings)
        .where(
            knowledge_embeddings.c.source_id == source.source_id,
            knowledge_embeddings.c.version == source.version,
        )
        .order_by(
            knowledge_embeddings.c.chunk_id,
            knowledge_embeddings.c.created_at.desc(),
            knowledge_embeddings.c.provider,
            knowledge_embeddings.c.model,
        )
    )
    if embedding_provider is not None:
        statement = statement.where(
            knowledge_embeddings.c.provider == embedding_provider.provider_name,
            knowledge_embeddings.c.model == embedding_provider.model,
        )
    return statement


def _embedding_rows_by_chunk(rows: Any) -> dict[str, tuple[float, ...]]:
    embeddings: dict[str, tuple[float, ...]] = {}
    for row in rows:
        chunk_id = str(row["chunk_id"])
        if chunk_id in embeddings:
            continue
        vector = _coerce_embedding(row["embedding_json"])
        if vector is not None:
            embeddings[chunk_id] = vector
    return embeddings


def _coerce_embedding(value: Any) -> tuple[float, ...] | None:
    if not isinstance(value, (list, tuple)) or not value:
        return None
    try:
        return tuple(float(item) for item in value)
    except (TypeError, ValueError):
        return None


def _pgvector_literal(values: Any) -> str:
    return "[" + ",".join(format(float(value), ".12g") for value in values) + "]"


def _query_embedding_or_none(
    query: KnowledgeQuery,
    embedding_provider: KnowledgeEmbeddingProvider | None,
) -> tuple[float, ...] | None:
    if embedding_provider is None:
        return None
    query_text = _query_embedding_text(query)
    if not query_text.strip():
        return None
    try:
        vectors = embedding_provider.embed_texts((query_text,))
    except Exception:
        return None
    return vectors[0] if vectors else None


def _query_embedding_text(query: KnowledgeQuery) -> str:
    return " ".join(
        part
        for part in (
            query.query,
            " ".join(query.technologies),
            " ".join(query.services),
            " ".join(query.vulnerability_families),
            " ".join(query.asset_types),
            " ".join(query.stages),
            " ".join(query.tags),
        )
        if part
    )[:4000]
