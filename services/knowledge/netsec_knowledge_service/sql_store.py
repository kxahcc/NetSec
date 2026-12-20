from __future__ import annotations

import hashlib
import threading
import time
from collections import Counter
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy import and_, create_engine, delete, insert, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Engine

from .embeddings import EmbeddingBatchError, KnowledgeEmbeddingProvider, batched_embeddings, iter_batched_embeddings
from .graph import (
    GraphCandidateRecord,
    GraphEntityRecord,
    GraphMentionRecord,
    GraphRelationRecord,
    expand_graph_records,
    graph_records_from_confirmed_candidates,
    graph_records_for_source,
)
from .models import (
    KnowledgeChunk,
    KnowledgeChunkReadResponse,
    KnowledgeCitationVerificationRequest,
    KnowledgeCitationVerificationResponse,
    KnowledgeDocumentMetadataResponse,
    KnowledgeIndexRunRecord,
    KnowledgeGraphEdge,
    KnowledgeGraphCandidateRecord,
    KnowledgeGraphCandidateStatus,
    KnowledgeGraphExpandRequest,
    KnowledgeGraphExpandResponse,
    KnowledgeGraphNode,
    KnowledgeGraphViewResponse,
    KnowledgeQuery,
    KnowledgeReindexResponse,
    KnowledgeRetrievalEvaluationRecord,
    KnowledgeSectionReadResponse,
    KnowledgeSearchResponse,
    KnowledgeSource,
    KnowledgeStatus,
    KnowledgeTrustLevel,
    source_owner_allowed,
)
from .registry import KnowledgeRegistry, _utc_now
from .retrieval import (
    EmbeddingKnowledgeRetrievalBackend,
    HybridKnowledgeRetrievalBackend,
    KnowledgeRetrievalBackend,
    KnowledgeSearchDocument,
    LexicalKnowledgeRetrievalBackend,
    citation_for_chunk,
    retrieve_with_diagnostics,
)
from .reranking import KnowledgeReranker
from .sql_schema import (
    initialize_knowledge_schema,
    knowledge_chunks,
    knowledge_document_versions,
    knowledge_documents,
    knowledge_embeddings,
    knowledge_graph_entities,
    knowledge_graph_candidates,
    knowledge_graph_mentions,
    knowledge_graph_relations,
    knowledge_index_runs,
    knowledge_retrieval_evaluations,
    knowledge_sources,
    knowledge_schema_status,
)

_SQL_FALLBACK_CHUNK_LIMIT = 512


class KnowledgeSqlCatalogStore:
    """Authoritative searchable generation for sources, chunks and vectors.

    Built-in Markdown and published document projections are compiled into one
    immutable index generation. Uploaded raw objects and version lifecycle live
    in the document tables; OpenSearch and Neo4j remain rebuildable replicas.
    """

    def __init__(
        self,
        database_url_or_engine: Engine | str,
        *,
        initialize_schema: bool = True,
        ann_algorithm: str = "hnsw",
        hnsw_ef_search: int = 100,
        ivfflat_probes: int = 10,
    ) -> None:
        if isinstance(database_url_or_engine, str):
            self.engine = create_engine(database_url_or_engine, future=True)
        else:
            self.engine = database_url_or_engine
        self.ann_algorithm = str(ann_algorithm or "hnsw")
        self.hnsw_ef_search = max(1, int(hnsw_ef_search))
        self.ivfflat_probes = max(1, int(ivfflat_probes))
        if initialize_schema:
            initialize_knowledge_schema(self.engine)

    def schema_status(self) -> dict[str, Any]:
        # Deliberately uncached: callers read it right after ingesting or
        # recording an index run and must see the new counts.  Repeated reads
        # inside one status snapshot are bounded by the caller's own stage
        # cache (route_system._make_stage_cache), not by hiding staleness here.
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
        graph_records = list(
            graph_records_for_source(
                source,
                chunk_ids=(chunk.chunk_id for chunk in chunks),
                created_at=generated_at,
            )
            for source, chunks in documents
        )
        active_source_versions = {(source.source_id, source.version) for source, _chunks in documents}
        confirmed_candidates = tuple(
            candidate
            for candidate in self.list_graph_candidates(statuses=(KnowledgeGraphCandidateStatus.CONFIRMED,))
            if (candidate.source_id, candidate.version) in active_source_versions
        )
        if confirmed_candidates:
            graph_records.append(graph_records_from_confirmed_candidates(confirmed_candidates))
        graph_entities = {
            entity.entity_id: entity
            for records in graph_records
            for entity in records.entities
        }
        graph_mentions = tuple(
            {
                (mention.source_id, mention.version, mention.chunk_id, mention.entity_id): mention
                for records in graph_records
                for mention in records.mentions
            }.values()
        )
        graph_relations = {
            relation.relation_id: relation
            for records in graph_records
            for relation in records.relations
        }
        current_source_ids = {source.source_id for source, _chunks in documents}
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
            conn.execute(delete(knowledge_graph_relations))
            conn.execute(delete(knowledge_graph_mentions))
            conn.execute(delete(knowledge_graph_entities))
            if current_source_ids:
                conn.execute(
                    delete(knowledge_embeddings).where(
                        knowledge_embeddings.c.source_id.not_in(current_source_ids)
                    )
                )
            else:
                conn.execute(delete(knowledge_embeddings))
            conn.execute(delete(knowledge_chunks))
            conn.execute(delete(knowledge_sources))
            if graph_entities:
                conn.execute(
                    insert(knowledge_graph_entities),
                    [
                        {
                            "entity_id": entity.entity_id,
                            "entity_type": entity.entity_type,
                            "name": entity.name,
                            "aliases_json": list(entity.aliases),
                            "metadata_json": entity.metadata,
                            "created_at": generated_at,
                            "updated_at": generated_at,
                        }
                        for entity in graph_entities.values()
                    ],
                )
            if graph_mentions:
                conn.execute(
                    insert(knowledge_graph_mentions),
                    [
                        {
                            "source_id": mention.source_id,
                            "version": mention.version,
                            "chunk_id": mention.chunk_id,
                            "entity_id": mention.entity_id,
                            "provenance": mention.provenance,
                            "created_at": generated_at,
                        }
                        for mention in graph_mentions
                    ],
                )
            if graph_relations:
                conn.execute(
                    insert(knowledge_graph_relations),
                    [
                        {
                            "relation_id": relation.relation_id,
                            "source_id": relation.source_id,
                            "version": relation.version,
                            "chunk_id": relation.chunk_id,
                            "subject_entity_id": relation.subject_entity_id,
                            "predicate": relation.predicate,
                            "object_entity_id": relation.object_entity_id,
                            "confidence": relation.confidence,
                            "provenance_json": relation.provenance,
                            "created_at": generated_at,
                        }
                        for relation in graph_relations.values()
                    ],
                )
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
                        provider_name = embedding_provider_name or "unknown"
                        model_name = embedding_model or "unknown"
                        conn.execute(
                            delete(knowledge_embeddings).where(
                                knowledge_embeddings.c.source_id == source.source_id,
                                knowledge_embeddings.c.version == source.version,
                                knowledge_embeddings.c.chunk_id == chunk.chunk_id,
                                knowledge_embeddings.c.provider == provider_name,
                                knowledge_embeddings.c.model == model_name,
                            )
                        )
                        conn.execute(
                            insert(knowledge_embeddings).values(
                                source_id=source.source_id,
                                version=source.version,
                                chunk_id=chunk.chunk_id,
                                provider=provider_name,
                                model=model_name,
                                dimension=len(embedding),
                                content_sha256=source.content_sha256,
                                text_sha256=chunk.text_sha256,
                                embedding_input_sha256=_embedding_input_sha256(source, chunk),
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
                                    "provider": provider_name,
                                    "model": model_name,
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
                        "schema_version": "netsec.runtime_v3_knowledge_index/1",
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
                        "graph_entity_count": len(graph_entities),
                        "graph_mention_count": len(graph_mentions),
                        "graph_relation_count": len(graph_relations),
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
            index_id=index_id,
        )

    def update_index_run_metadata(self, index_id: str, updates: dict[str, Any]) -> None:
        """Attach derived-replica state to the authoritative SQL index run.

        External search and graph stores are deliberately outside the SQL
        transaction.  Recording their outcomes against this immutable index
        run lets the control plane identify a stale replica and retry it from
        the same canonical chunks.
        """

        with self.engine.begin() as conn:
            row = conn.execute(
                select(knowledge_index_runs.c.metadata_json).where(knowledge_index_runs.c.index_id == index_id)
            ).mappings().one_or_none()
            if row is None:
                raise KeyError(f"unknown knowledge index run {index_id}")
            metadata = dict(row["metadata_json"] or {})
            metadata.update(updates)
            conn.execute(
                knowledge_index_runs.update()
                .where(knowledge_index_runs.c.index_id == index_id)
                .values(metadata_json=metadata)
            )

    def sync_embeddings(
        self,
        documents: tuple[tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]], ...],
        *,
        provider: KnowledgeEmbeddingProvider,
        batch_size: int,
        index_id: str,
    ) -> dict[str, Any]:
        """Resume a vector projection and commit every successful provider batch."""

        descriptors = [
            (source, chunk, _embedding_input_sha256(source, chunk), _embedding_text(source, chunk))
            for source, chunks in documents
            for chunk in chunks
        ]
        provider_name = provider.provider_name
        model_name = provider.model
        pgvector_storage = bool(self.schema_status().get("vector_column_available"))
        populated_vector_keys = (
            self._pgvector_populated_keys(provider=provider_name, model=model_name)
            if pgvector_storage
            else set()
        )
        with self.engine.connect() as conn:
            rows = list(
                conn.execute(
                    select(
                        knowledge_embeddings.c.source_id,
                        knowledge_embeddings.c.version,
                        knowledge_embeddings.c.chunk_id,
                        knowledge_embeddings.c.provider,
                        knowledge_embeddings.c.model,
                        knowledge_embeddings.c.dimension,
                        knowledge_embeddings.c.content_sha256,
                        knowledge_embeddings.c.text_sha256,
                        knowledge_embeddings.c.embedding_input_sha256,
                    ).where(
                        knowledge_embeddings.c.provider == provider_name,
                        knowledge_embeddings.c.model == model_name,
                    )
                ).mappings()
            )
        exact_rows = {
            (str(row["source_id"]), str(row["version"]), str(row["chunk_id"])): row
            for row in rows
        }
        reusable_by_input: dict[tuple[str, str], Any] = {}
        for row in rows:
            fingerprint = str(row["embedding_input_sha256"] or "")
            if fingerprint:
                reusable_by_input.setdefault((str(row["source_id"]), fingerprint), row)

        pending: list[tuple[KnowledgeSource, KnowledgeChunk, str, str]] = []
        copied: list[tuple[KnowledgeSource, KnowledgeChunk, str, Sequence[float]]] = []
        exact_reused_count = 0
        dimension = 0
        for source, chunk, fingerprint, embedding_text in descriptors:
            exact = exact_rows.get((source.source_id, source.version, chunk.chunk_id))
            if exact is not None and _embedding_row_matches(exact, source, chunk, fingerprint):
                exact_key = (source.source_id, source.version, chunk.chunk_id)
                if not pgvector_storage or exact_key in populated_vector_keys:
                    exact_reused_count += 1
                    dimension = dimension or int(exact["dimension"] or 0)
                    continue
                vector = self._embedding_vector_for_row(exact)
                if vector:
                    copied.append((source, chunk, fingerprint, vector))
                    dimension = dimension or len(vector)
                    continue
            reusable = reusable_by_input.get((source.source_id, fingerprint))
            if reusable is not None:
                vector = self._embedding_vector_for_row(reusable)
                if vector:
                    copied.append((source, chunk, fingerprint, vector))
                    dimension = dimension or len(vector)
                    continue
            pending.append((source, chunk, fingerprint, embedding_text))

        embedded_count = 0
        copied_persisted_count = 0
        report_interval = max(128, batch_size * 8)
        last_reported_count = 0
        try:
            if copied:
                self._persist_embedding_records(
                    copied,
                    provider=provider_name,
                    model=model_name,
                    pgvector_storage=pgvector_storage,
                )
                copied_persisted_count = len(copied)
            texts = [item[3] for item in pending]
            for batch in iter_batched_embeddings(provider, texts, batch_size=batch_size):
                batch_descriptors = pending[batch.offset : batch.offset + len(batch.vectors)]
                records = [
                    (source, chunk, fingerprint, vector)
                    for (source, chunk, fingerprint, _text), vector in zip(
                        batch_descriptors,
                        batch.vectors,
                        strict=True,
                    )
                ]
                self._persist_embedding_records(
                    records,
                    provider=provider_name,
                    model=model_name,
                    pgvector_storage=pgvector_storage,
                )
                embedded_count += len(records)
                if batch.vectors:
                    dimension = dimension or len(batch.vectors[0])
                if embedded_count - last_reported_count >= report_interval:
                    self._update_index_run_embedding_state(
                        index_id,
                        {
                            "status": "building",
                            "chunk_count": exact_reused_count + copied_persisted_count + embedded_count,
                            "expected_chunk_count": len(descriptors),
                            "reused_chunk_count": exact_reused_count + copied_persisted_count,
                            "embedded_chunk_count": embedded_count,
                            "provider": provider_name,
                            "model": model_name,
                            "dimension": dimension,
                            "resumable": True,
                        },
                    )
                    last_reported_count = embedded_count
        except Exception as exc:
            completed = exact_reused_count + copied_persisted_count + embedded_count
            state: dict[str, Any] = {
                "status": "failed",
                "chunk_count": completed,
                "expected_chunk_count": len(descriptors),
                "reused_chunk_count": exact_reused_count + copied_persisted_count,
                "embedded_chunk_count": embedded_count,
                "provider": provider_name,
                "model": model_name,
                "dimension": dimension,
                "resumable": True,
                "error_type": type(exc).__name__,
                "message": str(exc)[:500],
            }
            if isinstance(exc, EmbeddingBatchError):
                state.update(
                    {
                        "failed_batch_offset": exc.offset,
                        "failed_batch_size": exc.batch_size,
                    }
                )
            self._update_index_run_embedding_state(index_id, state)
            return state

        completed = exact_reused_count + copied_persisted_count + embedded_count
        state = {
            "status": "synced" if completed == len(descriptors) else "failed",
            "chunk_count": completed,
            "expected_chunk_count": len(descriptors),
            "reused_chunk_count": exact_reused_count + copied_persisted_count,
            "embedded_chunk_count": embedded_count,
            "provider": provider_name,
            "model": model_name,
            "dimension": dimension,
            "resumable": completed != len(descriptors),
        }
        self._update_index_run_embedding_state(index_id, state)
        return state

    def _embedding_vector_for_row(self, row: Any) -> list[float]:
        with self.engine.connect() as conn:
            vector = conn.execute(
                select(knowledge_embeddings.c.embedding_json).where(
                    knowledge_embeddings.c.source_id == row["source_id"],
                    knowledge_embeddings.c.version == row["version"],
                    knowledge_embeddings.c.chunk_id == row["chunk_id"],
                    knowledge_embeddings.c.provider == row["provider"],
                    knowledge_embeddings.c.model == row["model"],
                )
            ).scalar_one_or_none()
        return [float(item) for item in vector] if isinstance(vector, list) else []

    def _pgvector_populated_keys(self, *, provider: str, model: str) -> set[tuple[str, str, str]]:
        with self.engine.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT source_id, version, chunk_id FROM netsec_knowledge_embeddings "
                    "WHERE provider = :provider AND model = :model AND embedding_vector IS NOT NULL"
                ),
                {"provider": provider, "model": model},
            ).mappings()
            return {
                (str(row["source_id"]), str(row["version"]), str(row["chunk_id"]))
                for row in rows
            }

    def _persist_embedding_records(
        self,
        records: Sequence[tuple[KnowledgeSource, KnowledgeChunk, str, Sequence[float]]],
        *,
        provider: str,
        model: str,
        pgvector_storage: bool,
    ) -> None:
        generated_at = _utc_now()
        payloads = [
            {
                "source_id": source.source_id,
                "version": source.version,
                "chunk_id": chunk.chunk_id,
                "provider": provider,
                "model": model,
                "dimension": len(vector),
                "content_sha256": source.content_sha256,
                "text_sha256": chunk.text_sha256,
                "embedding_input_sha256": fingerprint,
                "embedding_json": [float(item) for item in vector],
                "created_at": generated_at,
            }
            for source, chunk, fingerprint, vector in records
        ]
        if not payloads:
            return
        with self.engine.begin() as conn:
            dialect = self.engine.dialect.name.lower()
            if dialect == "postgresql":
                statement = postgresql_insert(knowledge_embeddings).values(payloads)
                statement = statement.on_conflict_do_update(
                    index_elements=["source_id", "version", "chunk_id", "provider", "model"],
                    set_={
                        column: getattr(statement.excluded, column)
                        for column in (
                            "dimension",
                            "content_sha256",
                            "text_sha256",
                            "embedding_input_sha256",
                            "embedding_json",
                            "created_at",
                        )
                    },
                )
                conn.execute(statement)
            elif dialect == "sqlite":
                statement = sqlite_insert(knowledge_embeddings).values(payloads)
                statement = statement.on_conflict_do_update(
                    index_elements=["source_id", "version", "chunk_id", "provider", "model"],
                    set_={
                        column: getattr(statement.excluded, column)
                        for column in (
                            "dimension",
                            "content_sha256",
                            "text_sha256",
                            "embedding_input_sha256",
                            "embedding_json",
                            "created_at",
                        )
                    },
                )
                conn.execute(statement)
            else:
                for payload in payloads:
                    conn.execute(
                        delete(knowledge_embeddings).where(
                            knowledge_embeddings.c.source_id == payload["source_id"],
                            knowledge_embeddings.c.version == payload["version"],
                            knowledge_embeddings.c.chunk_id == payload["chunk_id"],
                            knowledge_embeddings.c.provider == provider,
                            knowledge_embeddings.c.model == model,
                        )
                    )
                    conn.execute(insert(knowledge_embeddings).values(**payload))
            if pgvector_storage:
                conn.execute(
                    text(
                        "UPDATE netsec_knowledge_embeddings SET embedding_vector = CAST(:vector AS vector) "
                        "WHERE source_id = :source_id AND version = :version AND chunk_id = :chunk_id "
                        "AND provider = :provider AND model = :model"
                    ),
                    [
                        {
                            "vector": _pgvector_literal(vector),
                            "source_id": source.source_id,
                            "version": source.version,
                            "chunk_id": chunk.chunk_id,
                            "provider": provider,
                            "model": model,
                        }
                        for source, chunk, _fingerprint, vector in records
                    ],
                )

    def _update_index_run_embedding_state(self, index_id: str, state: dict[str, Any]) -> None:
        with self.engine.begin() as conn:
            row = conn.execute(
                select(knowledge_index_runs.c.metadata_json).where(knowledge_index_runs.c.index_id == index_id)
            ).mappings().one_or_none()
            if row is None:
                raise KeyError(f"unknown knowledge index run {index_id}")
            metadata = dict(row["metadata_json"] or {})
            metadata.update(
                {
                    "embedding_status": "built" if state["status"] == "synced" else state["status"],
                    "embedding_dimension": int(state.get("dimension") or 0),
                    "vector_index": state,
                }
            )
            conn.execute(
                update(knowledge_index_runs)
                .where(knowledge_index_runs.c.index_id == index_id)
                .values(
                    embedding_count=int(state.get("chunk_count") or 0),
                    metadata_json=metadata,
                )
            )

    def save_retrieval_evaluation(
        self,
        record: KnowledgeRetrievalEvaluationRecord,
    ) -> KnowledgeRetrievalEvaluationRecord:
        with self.engine.begin() as conn:
            conn.execute(
                insert(knowledge_retrieval_evaluations).values(
                    evaluation_id=record.evaluation_id,
                    dataset_id=record.dataset_id,
                    query_count=record.query_count,
                    result_json=record.model_dump(mode="json"),
                    created_at=record.created_at,
                )
            )
        return record

    def list_retrieval_evaluations(self, *, limit: int = 50) -> tuple[KnowledgeRetrievalEvaluationRecord, ...]:
        with self.engine.begin() as conn:
            rows = conn.execute(
                select(knowledge_retrieval_evaluations)
                .order_by(knowledge_retrieval_evaluations.c.created_at.desc())
                .limit(max(1, min(500, int(limit))))
            ).mappings()
            return tuple(
                KnowledgeRetrievalEvaluationRecord.model_validate(row["result_json"])
                for row in rows
            )

    def replace_graph_candidates(
        self,
        source_id: str,
        version: str,
        candidates: tuple[GraphCandidateRecord, ...],
        *,
        replace_all_versions: bool = False,
    ) -> None:
        """Replace a source's extraction candidates transactionally.

        By default only the given version's candidates are replaced.  Document
        reprocessing bumps the extraction version on every run, so callers that
        publish a fresh extraction should pass ``replace_all_versions=True`` to
        avoid leaving stale candidates from older document versions visible.
        """

        now = _utc_now()
        with self.engine.begin() as conn:
            delete_statement = delete(knowledge_graph_candidates).where(
                knowledge_graph_candidates.c.source_id == source_id,
            )
            if not replace_all_versions:
                delete_statement = delete_statement.where(
                    knowledge_graph_candidates.c.version == version,
                )
            conn.execute(delete_statement)
            if candidates:
                conn.execute(
                    insert(knowledge_graph_candidates),
                    [
                        {
                            "candidate_id": item.candidate_id,
                            "source_id": item.source_id,
                            "version": item.version,
                            "chunk_id": item.chunk_id,
                            "candidate_kind": item.candidate_kind,
                            "status": item.status.value,
                            "confidence": item.confidence,
                            "model": item.model,
                            "prompt_version": item.prompt_version,
                            "ontology_version": item.ontology_version,
                            "payload_json": item.payload,
                            "validation_errors_json": list(item.validation_errors),
                            "created_at": now,
                            "updated_at": now,
                        }
                        for item in candidates
                    ],
                )

    def reusable_embeddings(
        self,
        documents: tuple[tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]], ...],
        *,
        provider: str,
        model: str,
    ) -> dict[tuple[str, str, str], list[float]]:
        """Reuse vectors for unchanged chunk hashes across document generations."""

        with self.engine.begin() as conn:
            rows = list(
                conn.execute(
                    select(knowledge_embeddings).where(
                        knowledge_embeddings.c.provider == provider,
                        knowledge_embeddings.c.model == model,
                    )
                ).mappings()
            )
        by_text_hash: dict[tuple[str, str], list[float]] = {}
        for row in rows:
            vector = row["embedding_json"]
            if isinstance(vector, list) and vector:
                by_text_hash.setdefault(
                    (str(row["source_id"]), str(row["text_sha256"])),
                    [float(item) for item in vector],
                )
        return {
            (source.source_id, source.version, chunk.chunk_id): list(
                by_text_hash[(source.source_id, chunk.text_sha256)]
            )
            for source, chunks in documents
            for chunk in chunks
            if (source.source_id, chunk.text_sha256) in by_text_hash
        }

    def list_graph_candidates(
        self,
        *,
        source_id: str | None = None,
        version: str | None = None,
        statuses: tuple[KnowledgeGraphCandidateStatus, ...] = tuple(KnowledgeGraphCandidateStatus),
    ) -> tuple[GraphCandidateRecord, ...]:
        query = select(knowledge_graph_candidates)
        if source_id:
            query = query.where(knowledge_graph_candidates.c.source_id == source_id.strip().lower())
        if version:
            query = query.where(knowledge_graph_candidates.c.version == version)
        if statuses:
            query = query.where(knowledge_graph_candidates.c.status.in_(tuple(item.value for item in statuses)))
        with self.engine.begin() as conn:
            rows = conn.execute(
                query.order_by(
                    knowledge_graph_candidates.c.source_id,
                    knowledge_graph_candidates.c.version,
                    knowledge_graph_candidates.c.chunk_id,
                    knowledge_graph_candidates.c.candidate_kind,
                    knowledge_graph_candidates.c.candidate_id,
                )
            ).mappings()
            return tuple(
                GraphCandidateRecord(
                    candidate_id=str(row["candidate_id"]),
                    source_id=str(row["source_id"]),
                    version=str(row["version"]),
                    chunk_id=str(row["chunk_id"]),
                    candidate_kind=str(row["candidate_kind"]),
                    status=KnowledgeGraphCandidateStatus(str(row["status"])),
                    confidence=float(row["confidence"]),
                    model=str(row["model"]),
                    prompt_version=str(row["prompt_version"]),
                    ontology_version=str(row["ontology_version"]),
                    payload=dict(row["payload_json"] or {}),
                    validation_errors=tuple(str(item) for item in (row["validation_errors_json"] or ())),
                )
                for row in rows
            )

    def review_graph_candidate(
        self,
        candidate_id: str,
        *,
        status: KnowledgeGraphCandidateStatus,
        actor_id: str,
        reason: str,
    ) -> KnowledgeGraphCandidateRecord:
        """Apply an audited operator decision without bypassing extraction validation."""

        normalized_id = candidate_id.strip()
        if status is KnowledgeGraphCandidateStatus.CANDIDATE:
            raise ValueError("operator review must confirm or reject a graph candidate")
        with self.engine.begin() as conn:
            row = conn.execute(
                select(knowledge_graph_candidates).where(
                    knowledge_graph_candidates.c.candidate_id == normalized_id
                )
            ).mappings().one_or_none()
            if row is None:
                raise FileNotFoundError(f"unknown knowledge graph candidate {normalized_id!r}")
            validation_errors = tuple(str(item) for item in (row["validation_errors_json"] or ()))
            if status is KnowledgeGraphCandidateStatus.CONFIRMED:
                blocking_errors = tuple(
                    item
                    for item in validation_errors
                    if not item.startswith(("subject_not_confirmed:", "object_not_confirmed:"))
                )
                if blocking_errors:
                    raise ValueError(
                        "candidate cannot be confirmed because extraction validation failed: "
                        + ", ".join(blocking_errors)
                    )
                payload = dict(row["payload_json"] or {})
                if str(row["candidate_kind"]) == "relation":
                    self._require_confirmed_relation_endpoints(
                        conn,
                        payload,
                        source_id=str(row["source_id"]),
                        version=str(row["version"]),
                    )
            else:
                payload = dict(row["payload_json"] or {})
            reviewed_at = _utc_now()
            payload["review"] = {
                "actor_id": actor_id.strip(),
                "reason": reason.strip(),
                "status": status.value,
                "reviewed_at": reviewed_at.isoformat(),
            }
            conn.execute(
                update(knowledge_graph_candidates)
                .where(knowledge_graph_candidates.c.candidate_id == normalized_id)
                .values(
                    status=status.value,
                    payload_json=payload,
                    updated_at=reviewed_at,
                )
            )
        return self.graph_candidate(normalized_id)

    def graph_candidate(self, candidate_id: str) -> KnowledgeGraphCandidateRecord:
        with self.engine.begin() as conn:
            row = conn.execute(
                select(knowledge_graph_candidates).where(
                    knowledge_graph_candidates.c.candidate_id == candidate_id.strip()
                )
            ).mappings().one_or_none()
        if row is None:
            raise FileNotFoundError(f"unknown knowledge graph candidate {candidate_id!r}")
        return self._graph_candidate_model(row)

    def graph_candidate_records(
        self,
        *,
        source_id: str | None = None,
        version: str | None = None,
        statuses: tuple[KnowledgeGraphCandidateStatus, ...] = tuple(KnowledgeGraphCandidateStatus),
    ) -> tuple[KnowledgeGraphCandidateRecord, ...]:
        candidates = self.list_graph_candidates(
            source_id=source_id,
            version=version,
            statuses=statuses,
        )
        return tuple(
            KnowledgeGraphCandidateRecord(
                candidate_id=item.candidate_id,
                source_id=item.source_id,
                version=item.version,
                chunk_id=item.chunk_id,
                candidate_kind=item.candidate_kind,
                status=item.status,
                confidence=item.confidence,
                model=item.model,
                prompt_version=item.prompt_version,
                ontology_version=item.ontology_version,
                payload=item.payload,
                validation_errors=item.validation_errors,
                review=dict(item.payload.get("review") or {}),
            )
            for item in candidates
        )

    @staticmethod
    def _graph_candidate_model(row: Any) -> KnowledgeGraphCandidateRecord:
        payload = dict(row["payload_json"] or {})
        return KnowledgeGraphCandidateRecord(
            candidate_id=str(row["candidate_id"]),
            source_id=str(row["source_id"]),
            version=str(row["version"]),
            chunk_id=str(row["chunk_id"]),
            candidate_kind=str(row["candidate_kind"]),
            status=KnowledgeGraphCandidateStatus(str(row["status"])),
            confidence=float(row["confidence"]),
            model=str(row["model"]),
            prompt_version=str(row["prompt_version"]),
            ontology_version=str(row["ontology_version"]),
            payload=payload,
            validation_errors=tuple(str(item) for item in (row["validation_errors_json"] or ())),
            review=dict(payload.get("review") or {}),
        )

    @staticmethod
    def _require_confirmed_relation_endpoints(
        conn: Any,
        payload: dict[str, Any],
        *,
        source_id: str,
        version: str,
    ) -> None:
        required_ids = {
            str(payload.get("subject_entity_id") or ""),
            str(payload.get("object_entity_id") or ""),
        } - {""}
        if len(required_ids) != 2:
            raise ValueError("relation candidate does not contain two valid entity endpoints")
        rows = conn.execute(
            select(
                knowledge_graph_candidates.c.status,
                knowledge_graph_candidates.c.payload_json,
            ).where(
                knowledge_graph_candidates.c.candidate_kind == "entity",
                knowledge_graph_candidates.c.source_id == source_id,
                knowledge_graph_candidates.c.version == version,
            )
        ).mappings()
        confirmed_ids = {
            str((row["payload_json"] or {}).get("entity_id") or "")
            for row in rows
            if str(row["status"]) == KnowledgeGraphCandidateStatus.CONFIRMED.value
        }
        missing = sorted(required_ids - confirmed_ids)
        if missing:
            raise ValueError("relation endpoints must be confirmed before the relation: " + ", ".join(missing))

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
        reranker: KnowledgeReranker | None = None,
        lexical_candidates: dict[tuple[str, str, str], float] | None = None,
        retrieval_notes: tuple[str, ...] = (),
        query_embedding_timeout_seconds: float = 12.0,
        retrieval_strategy: str = "hybrid",
        graph_expansion_enabled: bool = True,
    ) -> KnowledgeSearchResponse:
        normalized_strategy = str(retrieval_strategy or "hybrid").strip().lower()
        if normalized_strategy not in {"bm25", "hybrid"}:
            raise ValueError("retrieval strategy must be 'bm25' or 'hybrid'")
        effective_embedding = embedding_provider if normalized_strategy == "hybrid" else None
        effective_lexical = lexical_candidates if normalized_strategy == "hybrid" else None
        query_embedding = (
            _query_embedding_or_none(
                query,
                effective_embedding,
                timeout_seconds=query_embedding_timeout_seconds,
            )
            if normalized_strategy == "hybrid"
            else None
        )
        vector_ranks: dict[tuple[str, str, str], int] | None = None
        schema = self.schema_status()
        if (
            query_embedding is not None
            and effective_embedding is not None
            and str(schema.get("retrieval_backend") or "").startswith("pgvector_")
        ):
            vector_ranks = self._pgvector_candidate_ranks(
                query_embedding,
                provider=effective_embedding.provider_name,
                model=effective_embedding.model,
                limit=max(query.max_results * 8, 40),
            )
        candidate_keys = set((vector_ranks or {}).keys()) | set((effective_lexical or {}).keys())
        if not candidate_keys:
            retrieval_notes = (
                *retrieval_notes,
                f"sql_fallback_candidates_bounded:{_SQL_FALLBACK_CHUNK_LIMIT}",
            )
        documents = self._search_documents(
            query,
            embedding_provider=effective_embedding,
            vector_ranks=vector_ranks,
            lexical_candidates=effective_lexical,
        )
        graph_expansion = (
            self._graph_expansion(query, documents)
            if graph_expansion_enabled
            else expand_graph_records(query, entities=(), mentions=(), relations=())
        )
        if graph_expansion.reasons_by_chunk:
            documents = tuple(
                KnowledgeSearchDocument(
                    source=document.source,
                    chunk=document.chunk,
                    ttl_state=document.ttl_state,
                    embedding=document.embedding,
                    vector_rank=document.vector_rank,
                    lexical_rank=document.lexical_rank,
                    lexical_score=document.lexical_score,
                    graph_reasons=graph_expansion.reasons_by_chunk.get(
                        (document.source.source_id, document.source.version, document.chunk.chunk_id),
                        (),
                    ),
                )
                for document in documents
            )
        if not vector_ranks and not any(document.embedding for document in documents):
            query_embedding = None
        backend = retrieval_backend
        if backend is None:
            backend = (
                EmbeddingKnowledgeRetrievalBackend(
                    query_embedding=query_embedding,
                    vector_backend=str(schema.get("retrieval_backend") or "pgvector_exact") if vector_ranks else "json_cosine",
                    reranker=reranker,
                    graph_expansion=graph_expansion_enabled,
                )
                if normalized_strategy == "hybrid" and query_embedding is not None
                else HybridKnowledgeRetrievalBackend(
                    reranker=reranker,
                    graph_expansion=graph_expansion_enabled,
                )
                if normalized_strategy == "hybrid"
                else LexicalKnowledgeRetrievalBackend(
                    graph_expansion=graph_expansion_enabled,
                    reranker=None,
                )
            )
        result = retrieve_with_diagnostics(backend, query, documents)
        trace = result.trace.model_copy(
            update={
                "graph_enabled": bool(graph_expansion.reasons_by_chunk),
                "candidate_counts": {
                    **result.trace.candidate_counts,
                    "graph_direct_entities": graph_expansion.direct_entity_count,
                    "graph_expanded_entities": graph_expansion.expanded_entity_count,
                    "graph_relation_hops": graph_expansion.relation_hop_count,
                },
                "notes": tuple(dict.fromkeys((*result.trace.notes, *retrieval_notes))),
            }
        )
        return KnowledgeSearchResponse(query=query, hits=result.hits, retrieval=trace)

    def list_index_runs(self, *, limit: int | None = None, offset: int = 0) -> tuple[KnowledgeIndexRunRecord, ...]:
        with self.engine.begin() as conn:
            query = select(knowledge_index_runs).order_by(
                knowledge_index_runs.c.created_at.desc(),
                knowledge_index_runs.c.index_id.desc(),
            )
            if limit is not None:
                query = query.limit(limit)
            query = query.offset(offset)
            rows = conn.execute(query).mappings()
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

    def graph_view(
        self,
        *,
        source_id: str | None = None,
        max_nodes: int = 300,
        max_edges: int = 600,
    ) -> KnowledgeGraphViewResponse:
        normalized_source = source_id.strip().lower() if source_id else None
        with self.engine.begin() as conn:
            mention_query = select(knowledge_graph_mentions)
            relation_query = select(knowledge_graph_relations)
            if normalized_source:
                mention_query = mention_query.where(knowledge_graph_mentions.c.source_id == normalized_source)
                relation_query = relation_query.where(knowledge_graph_relations.c.source_id == normalized_source)
            mention_rows = list(conn.execute(mention_query).mappings())
            relation_rows = list(conn.execute(relation_query).mappings())
            entity_ids = {
                str(row["entity_id"])
                for row in mention_rows
            } | {
                str(row[key])
                for row in relation_rows
                for key in ("subject_entity_id", "object_entity_id")
            }
            ordered_entity_ids = sorted(entity_ids)
            selected_ids = set(ordered_entity_ids[:max_nodes])
            entity_rows = (
                list(
                    conn.execute(
                        select(knowledge_graph_entities).where(_chunked_in(knowledge_graph_entities.c.entity_id, selected_ids))
                    ).mappings()
                )
                if selected_ids
                else []
            )
        source_counts: dict[str, set[tuple[str, str]]] = {}
        for row in mention_rows:
            source_counts.setdefault(str(row["entity_id"]), set()).add((str(row["source_id"]), str(row["version"])))
        nodes = tuple(
            KnowledgeGraphNode(
                node_id=str(row["entity_id"]),
                node_type=str(row["entity_type"]),
                name=str(row["name"]),
                aliases=tuple(str(item) for item in (row["aliases_json"] or [])),
                source_count=len(source_counts.get(str(row["entity_id"]), set())),
                metadata=dict(row["metadata_json"] or {}),
            )
            for row in sorted(entity_rows, key=lambda item: (str(item["entity_type"]), str(item["name"])))
        )
        edges = tuple(
            KnowledgeGraphEdge(
                edge_id=str(row["relation_id"]),
                source_node_id=str(row["subject_entity_id"]),
                target_node_id=str(row["object_entity_id"]),
                predicate=str(row["predicate"]),
                confidence=float(row["confidence"]),
                source_id=str(row["source_id"]),
                version=str(row["version"]),
                chunk_id=str(row["chunk_id"]) if row["chunk_id"] else None,
                provenance=dict(row["provenance_json"] or {}),
            )
            for row in relation_rows
            if str(row["subject_entity_id"]) in selected_ids and str(row["object_entity_id"]) in selected_ids
        )[:max_edges]
        latest = self.list_index_runs()
        return KnowledgeGraphViewResponse(
            nodes=nodes,
            edges=edges,
            generation_id=latest[0].index_id if latest else None,
            truncated=len(ordered_entity_ids) > max_nodes or len(relation_rows) > max_edges,
            metadata={
                "source_id": normalized_source or "",
                "node_count": len(nodes),
                "edge_count": len(edges),
                "source": "authoritative_sql_graph_projection",
            },
        )

    def get_chunk(
        self,
        source_id: str,
        version: str,
        chunk_id: str,
        *,
        include_expired: bool = False,
    ) -> KnowledgeChunkReadResponse:
        source, chunks = self._published_source_chunks(source_id, version)
        ttl_state = source.ttl_state()
        if ttl_state == "expired" and not include_expired:
            raise ValueError(f"knowledge source {source_id}@{version} is expired")
        chunk = next((item for item in chunks if item.chunk_id == chunk_id), None)
        if chunk is None:
            raise FileNotFoundError(f"unknown knowledge chunk {source_id}@{version}/{chunk_id}")
        return KnowledgeChunkReadResponse(
            source=source,
            chunk=chunk,
            citation=citation_for_chunk(source, chunk, ttl_state=ttl_state),
        )

    def get_section(
        self,
        source_id: str,
        version: str,
        parent_section_id: str,
        *,
        max_chars: int = 12000,
        include_expired: bool = False,
    ) -> KnowledgeSectionReadResponse:
        source, chunks = self._published_source_chunks(source_id, version)
        ttl_state = source.ttl_state()
        if ttl_state == "expired" and not include_expired:
            raise ValueError(f"knowledge source {source_id}@{version} is expired")
        section_chunks = tuple(
            item
            for item in chunks
            if str(item.metadata.get("parent_section_id") or "") == parent_section_id
        )
        if not section_chunks:
            raise FileNotFoundError(
                f"unknown knowledge section {source_id}@{version}/{parent_section_id}"
            )
        remaining = max(1, min(200_000, int(max_chars)))
        selected: list[KnowledgeChunk] = []
        text_parts: list[str] = []
        truncated = False
        for chunk in section_chunks:
            if remaining <= 0:
                truncated = True
                break
            text_value = chunk.text[:remaining]
            selected.append(chunk.model_copy(update={"text": text_value}))
            text_parts.append(text_value)
            remaining -= len(text_value)
            if len(text_value) < len(chunk.text):
                truncated = True
                break
        return KnowledgeSectionReadResponse(
            source=source,
            parent_section_id=parent_section_id,
            chunks=tuple(selected),
            citations=tuple(citation_for_chunk(source, chunk, ttl_state=ttl_state) for chunk in selected),
            text="\n\n".join(text_parts),
            truncated=truncated or len(selected) < len(section_chunks),
        )

    def graph_expand(self, request: KnowledgeGraphExpandRequest) -> KnowledgeGraphExpandResponse:
        normalized_names = {item.strip().lower() for item in request.entity_names if item.strip()}
        normalized_ids = {item.strip() for item in request.entity_ids if item.strip()}
        relation_types = {item.strip().lower() for item in request.relation_types if item.strip()}
        with self.engine.begin() as conn:
            entity_rows = list(conn.execute(select(knowledge_graph_entities)).mappings())
            relation_query = select(knowledge_graph_relations)
            if request.source_id:
                relation_query = relation_query.where(
                    knowledge_graph_relations.c.source_id == request.source_id.strip().lower()
                )
            relation_rows = list(conn.execute(relation_query).mappings())
            mention_query = select(knowledge_graph_mentions)
            if request.source_id:
                mention_query = mention_query.where(
                    knowledge_graph_mentions.c.source_id == request.source_id.strip().lower()
                )
            mention_rows = list(conn.execute(mention_query).mappings())
        entities_by_id = {str(row["entity_id"]): row for row in entity_rows}
        seed_ids = {
            entity_id
            for entity_id, row in entities_by_id.items()
            if entity_id in normalized_ids
            or str(row["name"]).strip().lower() in normalized_names
            or normalized_names.intersection(str(alias).strip().lower() for alias in (row["aliases_json"] or []))
        }
        if not seed_ids:
            return KnowledgeGraphExpandResponse(seed_entity_ids=(), max_hops=request.max_hops)
        selected_ids = set(seed_ids)
        selected_relations: dict[str, Any] = {}
        frontier = set(seed_ids)
        truncated = False
        for _hop in range(request.max_hops):
            next_frontier: set[str] = set()
            for row in relation_rows:
                predicate = str(row["predicate"]).strip().lower()
                if relation_types and predicate not in relation_types:
                    continue
                subject = str(row["subject_entity_id"])
                target = str(row["object_entity_id"])
                if subject not in frontier and target not in frontier:
                    continue
                selected_relations[str(row["relation_id"])] = row
                next_frontier.update((subject, target))
                if len(selected_relations) >= request.max_results:
                    truncated = True
                    break
            new_ids = next_frontier - selected_ids
            selected_ids.update(next_frontier)
            frontier = new_ids
            if truncated or not frontier:
                break
        source_counts: dict[str, set[tuple[str, str]]] = {}
        for row in mention_rows:
            entity_id = str(row["entity_id"])
            if entity_id in selected_ids:
                source_counts.setdefault(entity_id, set()).add((str(row["source_id"]), str(row["version"])))
        nodes = tuple(
            KnowledgeGraphNode(
                node_id=entity_id,
                node_type=str(row["entity_type"]),
                name=str(row["name"]),
                aliases=tuple(str(item) for item in (row["aliases_json"] or [])),
                source_count=len(source_counts.get(entity_id, set())),
                metadata=dict(row["metadata_json"] or {}),
            )
            for entity_id, row in sorted(entities_by_id.items())
            if entity_id in selected_ids
        )
        edges = tuple(
            KnowledgeGraphEdge(
                edge_id=str(row["relation_id"]),
                source_node_id=str(row["subject_entity_id"]),
                target_node_id=str(row["object_entity_id"]),
                predicate=str(row["predicate"]),
                confidence=float(row["confidence"]),
                source_id=str(row["source_id"]),
                version=str(row["version"]),
                chunk_id=str(row["chunk_id"]) if row["chunk_id"] else None,
                provenance=dict(row["provenance_json"] or {}),
            )
            for row in selected_relations.values()
        )
        citation_cache: dict[tuple[str, str], tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]]] = {}
        citations: dict[tuple[str, str, str], Any] = {}

        def add_citation(source_id: str, version: str, chunk_id: str | None) -> None:
            if not chunk_id or len(citations) >= request.max_results:
                return
            source_key = (source_id, version)
            if source_key not in citation_cache:
                try:
                    citation_cache[source_key] = self._source_chunks(*source_key)
                except FileNotFoundError:
                    return
            source, chunks = citation_cache[source_key]
            chunk = next((item for item in chunks if item.chunk_id == chunk_id), None)
            if chunk is None:
                return
            citations[(source_id, version, chunk_id)] = citation_for_chunk(
                source,
                chunk,
                ttl_state=source.ttl_state(),
            )

        for edge in edges:
            add_citation(edge.source_id, edge.version, edge.chunk_id)
        for mention in mention_rows:
            if str(mention["entity_id"]) not in selected_ids:
                continue
            add_citation(
                str(mention["source_id"]),
                str(mention["version"]),
                str(mention["chunk_id"]) if mention["chunk_id"] else None,
            )
        return KnowledgeGraphExpandResponse(
            nodes=nodes,
            edges=edges,
            citations=tuple(citations.values()),
            seed_entity_ids=tuple(sorted(seed_ids)),
            max_hops=request.max_hops,
            truncated=truncated,
        )

    def verify_citation(
        self,
        request: KnowledgeCitationVerificationRequest,
    ) -> KnowledgeCitationVerificationResponse:
        reasons: list[str] = []
        try:
            source, chunks = self._source_chunks(request.source_id, request.version)
        except FileNotFoundError:
            return KnowledgeCitationVerificationResponse(
                valid=False,
                status="missing",
                reasons=("source_version_missing",),
                active_generation=self._active_generation_id(),
            )
        chunk = next((item for item in chunks if item.chunk_id == request.chunk_id), None)
        if chunk is None:
            return KnowledgeCitationVerificationResponse(
                valid=False,
                status="missing",
                reasons=("chunk_missing",),
                active_generation=self._active_generation_id(),
            )
        if source.status is not KnowledgeStatus.ACTIVE:
            reasons.append(f"source_status:{source.status.value}")
        if request.content_sha256 and source.content_sha256 != request.content_sha256:
            reasons.append("content_hash_mismatch")
        if request.text_sha256 and chunk.text_sha256 != request.text_sha256:
            reasons.append("chunk_hash_mismatch")
        ttl_state = source.ttl_state()
        if ttl_state == "expired":
            reasons.append("source_expired")
        status = (
            "disabled"
            if source.status is not KnowledgeStatus.ACTIVE
            else "expired"
            if ttl_state == "expired"
            else "stale"
            if reasons
            else "valid"
        )
        return KnowledgeCitationVerificationResponse(
            valid=not reasons,
            status=status,
            reasons=tuple(reasons),
            citation=citation_for_chunk(source, chunk, ttl_state=ttl_state),
            active_generation=self._active_generation_id(),
        )

    def get_document_metadata(self, source_id: str, version: str | None = None) -> KnowledgeDocumentMetadataResponse:
        with self.engine.begin() as conn:
            source_query = select(knowledge_sources).where(knowledge_sources.c.source_id == source_id.strip().lower())
            if version:
                source_query = source_query.where(knowledge_sources.c.version == version)
            source_row = conn.execute(
                source_query.order_by(knowledge_sources.c.updated_at.desc()).limit(1)
            ).mappings().one_or_none()
            if source_row is None:
                raise FileNotFoundError(f"unknown knowledge source {source_id}")
            source = KnowledgeSource.model_validate(source_row["source_json"])
            chunk_count = len(
                list(
                    conn.execute(
                        select(knowledge_chunks.c.chunk_id).where(
                            knowledge_chunks.c.source_id == source.source_id,
                            knowledge_chunks.c.version == source.version,
                        )
                    )
                )
            )
            document_row = conn.execute(
                select(knowledge_documents).where(knowledge_documents.c.source_id == source.source_id)
            ).mappings().one_or_none()
            version_row = None
            if document_row is not None:
                document_version = int(source.metadata.get("document_version") or document_row["active_version"] or 0)
                if document_version:
                    version_row = conn.execute(
                        select(knowledge_document_versions).where(
                            knowledge_document_versions.c.document_id == document_row["document_id"],
                            knowledge_document_versions.c.version == document_version,
                        )
                    ).mappings().one_or_none()
        document: dict[str, Any] = {}
        replication: dict[str, Any] = {}
        if document_row is not None:
            document = {
                "document_id": str(document_row["document_id"]),
                "status": str(document_row["status"]),
                "active_version": document_row["active_version"],
                "latest_version": document_row["latest_version"],
                "updated_at": _coerce_datetime(document_row["updated_at"]).isoformat(),
            }
        if version_row is not None:
            replication = dict(version_row["replication_json"] or {})
            document.update(
                {
                    "object_sha256": str(version_row["object_sha256"]),
                    "parser": str(version_row["parser"] or ""),
                    "parser_version": str(version_row["parser_version"] or ""),
                    "index_status": str(version_row["index_status"]),
                    "published_at": (
                        _coerce_datetime(version_row["published_at"]).isoformat()
                        if version_row["published_at"]
                        else None
                    ),
                }
            )
        return KnowledgeDocumentMetadataResponse(
            source=source,
            active_generation=self._active_generation_id(),
            chunk_count=chunk_count,
            document=document,
            replication=replication,
        )

    def _source_chunks(self, source_id: str, version: str) -> tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]]:
        with self.engine.begin() as conn:
            source_row = conn.execute(
                select(knowledge_sources).where(
                    knowledge_sources.c.source_id == source_id.strip().lower(),
                    knowledge_sources.c.version == version,
                )
            ).mappings().one_or_none()
            if source_row is None:
                raise FileNotFoundError(f"unknown knowledge source {source_id}@{version}")
            chunk_rows = conn.execute(
                select(knowledge_chunks)
                .where(
                    knowledge_chunks.c.source_id == source_id.strip().lower(),
                    knowledge_chunks.c.version == version,
                )
                .order_by(knowledge_chunks.c.ordinal)
            ).mappings()
            chunks = tuple(KnowledgeChunk.model_validate(row["chunk_json"]) for row in chunk_rows)
        return KnowledgeSource.model_validate(source_row["source_json"]), chunks

    def _published_source_chunks(self, source_id: str, version: str) -> tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]]:
        source, chunks = self._source_chunks(source_id, version)
        if source.status is not KnowledgeStatus.ACTIVE:
            raise ValueError(f"knowledge source {source_id}@{version} is not active")
        return source, chunks

    def _active_generation_id(self) -> str | None:
        runs = self.list_index_runs()
        return runs[0].index_id if runs else None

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
        vector_ranks: dict[tuple[str, str, str], int] | None = None,
        lexical_candidates: dict[tuple[str, str, str], float] | None = None,
    ) -> tuple[KnowledgeSearchDocument, ...]:
        now = _utc_now()
        documents: list[KnowledgeSearchDocument] = []
        # In the production PG + OpenSearch topology both retrieval systems
        # return a bounded candidate set.  Loading every chunk JSON and every
        # stored embedding (33k+ in the first Kali corpus) before fusing those
        # candidates defeated ANN/BM25 and made each Agent startup take more
        # than a minute.  Hydrate only the union required by RRF.  SQLite and
        # SQL-only validation retain the existing bounded-corpus fallback.
        candidate_keys = set((vector_ranks or {}).keys()) | set((lexical_candidates or {}).keys())
        candidate_chunks_by_source: dict[tuple[str, str], set[str]] = {}
        for source_id, version, chunk_id in candidate_keys:
            candidate_chunks_by_source.setdefault((source_id, version), set()).add(chunk_id)
        lexical_ranks = {
            key: rank
            for rank, (key, _score) in enumerate(
                sorted((lexical_candidates or {}).items(), key=lambda item: (-item[1], item[0])),
                start=1,
            )
        }
        fallback_chunks_remaining = _SQL_FALLBACK_CHUNK_LIMIT if not candidate_keys else None
        with self.engine.begin() as conn:
            source_query = select(knowledge_sources)
            if candidate_chunks_by_source:
                source_query = source_query.where(
                    or_(
                        *(
                            and_(
                                knowledge_sources.c.source_id == source_id,
                                knowledge_sources.c.version == version,
                            )
                            for source_id, version in candidate_chunks_by_source
                        )
                    )
                )
            source_rows = conn.execute(
                source_query.order_by(
                    knowledge_sources.c.source_type,
                    knowledge_sources.c.source_id,
                    knowledge_sources.c.version,
                )
            ).mappings()
            for row in source_rows:
                source = KnowledgeSource.model_validate(row["source_json"])
                if source.status is not KnowledgeStatus.ACTIVE:
                    continue
                if not source_owner_allowed(source.owner, query.owner):
                    continue
                if query.source_types and source.source_type not in query.source_types:
                    continue
                if not query.include_untrusted and source.trust_level is KnowledgeTrustLevel.NETWORK_UNTRUSTED:
                    continue
                ttl_state = source.ttl_state(as_of=now)
                if ttl_state == "expired" and not query.include_expired:
                    continue

                selected_chunk_ids = (
                    candidate_chunks_by_source.get((source.source_id, source.version))
                    if candidate_chunks_by_source
                    else None
                )
                # pgvector ranks already carry the semantic ordering; there is
                # no reason to deserialize the full JSON vector again.
                embedding_by_chunk = (
                    {}
                    if vector_ranks is not None
                    else _embedding_rows_by_chunk(
                        conn.execute(
                            _embedding_select_for(
                                source,
                                embedding_provider=embedding_provider,
                                chunk_ids=selected_chunk_ids,
                            )
                        ).mappings()
                    )
                )
                chunk_query = select(knowledge_chunks).where(
                        knowledge_chunks.c.source_id == source.source_id,
                        knowledge_chunks.c.version == source.version,
                    )
                if selected_chunk_ids is not None:
                    chunk_query = chunk_query.where(_chunked_in(knowledge_chunks.c.chunk_id, selected_chunk_ids))
                if fallback_chunks_remaining is not None:
                    chunk_query = chunk_query.limit(fallback_chunks_remaining)
                chunk_rows = conn.execute(chunk_query.order_by(knowledge_chunks.c.ordinal)).mappings()
                for chunk_row in chunk_rows:
                    chunk = KnowledgeChunk.model_validate(chunk_row["chunk_json"])
                    documents.append(
                        KnowledgeSearchDocument(
                            source=source,
                            chunk=chunk,
                            ttl_state=ttl_state,
                            embedding=embedding_by_chunk.get(chunk.chunk_id),
                            vector_rank=(vector_ranks or {}).get((source.source_id, source.version, chunk.chunk_id)),
                            lexical_rank=lexical_ranks.get((source.source_id, source.version, chunk.chunk_id)),
                            lexical_score=(lexical_candidates or {}).get((source.source_id, source.version, chunk.chunk_id)),
                        )
                    )
                    if fallback_chunks_remaining is not None:
                        fallback_chunks_remaining -= 1
                if fallback_chunks_remaining == 0:
                    break
        return tuple(documents)

    def _pgvector_candidate_ranks(
        self,
        query_embedding: tuple[float, ...],
        *,
        provider: str,
        model: str,
        limit: int,
    ) -> dict[tuple[str, str, str], int]:
        with self.engine.connect() as conn:
            if self.engine.dialect.name.lower() == "postgresql":
                if self.ann_algorithm == "hnsw":
                    conn.execute(
                        text("SELECT set_config('hnsw.ef_search', :value, true)"),
                        {"value": str(self.hnsw_ef_search)},
                    )
                elif self.ann_algorithm == "ivfflat":
                    conn.execute(
                        text("SELECT set_config('ivfflat.probes', :value, true)"),
                        {"value": str(self.ivfflat_probes)},
                    )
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
                (str(row["source_id"]), str(row["version"]), str(row["chunk_id"])): rank
                for rank, row in enumerate(rows, start=1)
            }

    def _graph_expansion(
        self,
        query: KnowledgeQuery,
        documents: tuple[KnowledgeSearchDocument, ...],
    ):
        if not documents:
            return expand_graph_records(query, entities=(), mentions=(), relations=())
        allowed_chunk_keys = {
            (document.source.source_id, document.source.version, document.chunk.chunk_id)
            for document in documents
        }
        with self.engine.connect() as conn:
            mention_query = select(knowledge_graph_mentions).where(
                or_(
                    *(
                        and_(
                            knowledge_graph_mentions.c.source_id == source_id,
                            knowledge_graph_mentions.c.version == version,
                            knowledge_graph_mentions.c.chunk_id == chunk_id,
                        )
                        for source_id, version, chunk_id in allowed_chunk_keys
                    )
                )
            )
            mention_rows = tuple(conn.execute(mention_query).mappings())
            # Entity and relation tables are the compact ontology (dozens of
            # rows in the initial corpus); mentions are the fan-out table
            # (135k+ rows). Keep the complete ontology for correct query-term
            # and one-hop matching while restricting only the expensive
            # mention lane to the already recalled chunk candidates.
            entity_rows = conn.execute(select(knowledge_graph_entities)).mappings()
            relation_rows = tuple(conn.execute(select(knowledge_graph_relations)).mappings())
            entities = tuple(
                GraphEntityRecord(
                    entity_id=str(row["entity_id"]),
                    entity_type=str(row["entity_type"]),
                    name=str(row["name"]),
                    aliases=tuple(str(value) for value in (row["aliases_json"] or ())),
                    metadata=dict(row["metadata_json"] or {}),
                )
                for row in entity_rows
            )
            mentions = tuple(
                GraphMentionRecord(
                    source_id=str(row["source_id"]),
                    version=str(row["version"]),
                    chunk_id=str(row["chunk_id"]),
                    entity_id=str(row["entity_id"]),
                    provenance=str(row["provenance"]),
                )
                for row in mention_rows
            )
            relations = tuple(
                GraphRelationRecord(
                    relation_id=str(row["relation_id"]),
                    source_id=str(row["source_id"]),
                    version=str(row["version"]),
                    chunk_id=str(row["chunk_id"]) if row["chunk_id"] is not None else None,
                    subject_entity_id=str(row["subject_entity_id"]),
                    predicate=str(row["predicate"]),
                    object_entity_id=str(row["object_entity_id"]),
                    confidence=float(row["confidence"]),
                    provenance=dict(row["provenance_json"] or {}),
                )
                for row in relation_rows
            )
        return expand_graph_records(
            query,
            entities=entities,
            mentions=mentions,
            relations=relations,
            allowed_chunk_keys=allowed_chunk_keys,
        )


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


def _embedding_input_sha256(source: KnowledgeSource, chunk: KnowledgeChunk) -> str:
    return hashlib.sha256(_embedding_text(source, chunk).encode("utf-8")).hexdigest()


def _embedding_row_matches(
    row: Any,
    source: KnowledgeSource,
    chunk: KnowledgeChunk,
    fingerprint: str,
) -> bool:
    stored_fingerprint = str(row["embedding_input_sha256"] or "")
    if stored_fingerprint:
        return stored_fingerprint == fingerprint
    # Pre-v6 rows have no input fingerprint. Only reuse an exact document and
    # chunk hash; cross-version reuse requires the new full-input fingerprint.
    return (
        str(row["content_sha256"]) == source.content_sha256
        and str(row["text_sha256"]) == chunk.text_sha256
    )


def _embedding_dimension(embeddings: dict[tuple[str, str, str], list[float]] | None) -> int:
    if not embeddings:
        return 0
    for vector in embeddings.values():
        return len(vector)
    return 0


def _embedding_select_for(
    source: KnowledgeSource,
    *,
    embedding_provider: KnowledgeEmbeddingProvider | None,
    chunk_ids: set[str] | None = None,
):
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
    if chunk_ids is not None:
        statement = statement.where(_chunked_in(knowledge_embeddings.c.chunk_id, chunk_ids))
    return statement




_IN_PARAM_CHUNK_SIZE = 5000


def _chunked_in(column: Any, values: Sequence[Any]) -> Any:
    """IN clause chunked under the PostgreSQL 65535 parameter limit."""
    items = list(dict.fromkeys(str(value) for value in values if value is not None))
    if not items:
        return column != column
    return or_(
        *(
            column.in_(items[index : index + _IN_PARAM_CHUNK_SIZE])
            for index in range(0, len(items), _IN_PARAM_CHUNK_SIZE)
        )
    )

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


_QUERY_EMBEDDING_CACHE: dict[str, tuple[float, ...]] = {}
_QUERY_EMBEDDING_CACHE_LOCK = threading.Lock()
_QUERY_EMBEDDING_CACHE_LIMIT = 256
_EMBEDDING_DEGRADED_UNTIL: dict[str, float] = {}
_EMBEDDING_DEGRADED_LOCK = threading.Lock()
_EMBEDDING_DEGRADED_SECONDS = 300


def _query_embedding_or_none(
    query: KnowledgeQuery,
    embedding_provider: KnowledgeEmbeddingProvider | None,
    *,
    timeout_seconds: float = 12.0,
) -> tuple[float, ...] | None:
    if embedding_provider is None:
        return None
    provider_key = (
        getattr(embedding_provider, "provider_name", None)
        or type(embedding_provider).__name__
    )
    query_text = _query_embedding_text(query)
    if not query_text.strip():
        return None
    cache_key = hashlib.sha256(query_text.encode("utf-8")).hexdigest()
    with _QUERY_EMBEDDING_CACHE_LOCK:
        cached = _QUERY_EMBEDDING_CACHE.get(cache_key)
    if cached is not None:
        return cached
    with _EMBEDDING_DEGRADED_LOCK:
        degraded_until = _EMBEDDING_DEGRADED_UNTIL.get(provider_key, 0.0)
    if time.monotonic() < degraded_until:
        # The embedding backend timed out recently; degrade to lexical/BM25
        # retrieval instead of burning the timeout on every Agent context
        # assembly.  The latch expires on its own once the backend recovers.
        return None

    def _embed() -> tuple[tuple[float, ...], ...]:
        return embedding_provider.embed_texts((query_text,))

    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="knowledge-query-embedding")
    try:
        vectors = executor.submit(_embed).result(timeout=max(0.1, float(timeout_seconds)))
    except Exception:
        # Degrade to lexical/BM25 retrieval instead of blocking Agent context
        # assembly on a slow embedding backend.
        with _EMBEDDING_DEGRADED_LOCK:
            _EMBEDDING_DEGRADED_UNTIL[provider_key] = time.monotonic() + _EMBEDDING_DEGRADED_SECONDS
        return None
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    result = vectors[0] if vectors else None
    if result is not None:
        with _QUERY_EMBEDDING_CACHE_LOCK:
            if len(_QUERY_EMBEDDING_CACHE) >= _QUERY_EMBEDDING_CACHE_LIMIT:
                _QUERY_EMBEDDING_CACHE.clear()
            _QUERY_EMBEDDING_CACHE[cache_key] = result
    return result


def _query_embedding_text(query: KnowledgeQuery) -> str:
    return " ".join(
        part
        for part in (
            query.query,
            " ".join(query.query_variants),
            " ".join(query.technologies),
            " ".join(query.services),
            " ".join(query.vulnerability_families),
            " ".join(query.asset_types),
            " ".join(query.stages),
            " ".join(query.tags),
        )
        if part
    )[:4000]
