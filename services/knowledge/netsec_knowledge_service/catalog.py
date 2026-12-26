from __future__ import annotations

import hashlib
import difflib
import json
import logging
import os
import re
import shutil
import threading
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

import yaml

from .models import (
    KnowledgeCatalogEntry,
    KnowledgeChunk,
    KnowledgeGraphCandidateStatus,
    KnowledgeQuery,
    KnowledgeReindexResponse,
    KnowledgeRetrievalTrace,
    KnowledgeSearchResponse,
    KnowledgeSource,
    KnowledgeSourceDocumentResponse,
    KnowledgeSourceDiffRequest,
    KnowledgeSourceDiffResponse,
    KnowledgeSourceRollbackRequest,
    KnowledgeSourceStatusUpdateRequest,
    KnowledgeSourceType,
    KnowledgeSourceUpsertRequest,
    KnowledgeSourceVersionListResponse,
    KnowledgeSourceVersionRecord,
    KnowledgeStatus,
    KnowledgeTrustLevel,
    source_owner_allowed,
)
from .embeddings import KnowledgeEmbeddingProvider, batched_embeddings
from .external_backends import Neo4jKnowledgeGraph, OpenSearchKnowledgeIndex
from .graph import (
    GraphEntityRecord,
    GraphIndexRecords,
    graph_records_for_source,
    graph_records_from_confirmed_candidates,
)
from .registry import KnowledgeRegistry, _split_frontmatter, default_runtime_knowledge_root, load_knowledge_file
from .sql_store import KnowledgeSqlCatalogStore
from .reranking import KnowledgeReranker
from .retrieval import HybridKnowledgeRetrievalBackend, LexicalKnowledgeRetrievalBackend
if TYPE_CHECKING:
    from .query_rewrite import QueryRewriteRunnable


KNOWLEDGE_CATALOG_CACHE_SCHEMA = "netsec.knowledge_catalog_cache/1"
# ``generated_at`` is the second key ``reindex()`` writes, so the header of the
# index snapshot carries it.  The rest of the document is tens of megabytes.
_INDEX_SNAPSHOT_HEAD_BYTES = 8192


class KnowledgeCatalogStore:
    """Runtime-editable knowledge catalog built around Markdown sources.

    Built-in knowledge remains version-controlled under `knowledge/`. Operator imports and status overrides are written
    under `runtime/knowledge-sources/`, so development artifacts and production runtime updates stay separate.
    """

    def __init__(
        self,
        *,
        runtime_root: str | Path | None = None,
        index_snapshot_path: str | Path | None = None,
        registry: KnowledgeRegistry | None = None,
        sql_store: KnowledgeSqlCatalogStore | None = None,
        catalog_cache_path: str | Path | None = None,
        embedding_provider: KnowledgeEmbeddingProvider | None = None,
        embedding_batch_size: int = 32,
        search_index: OpenSearchKnowledgeIndex | None = None,
        graph_replica: Neo4jKnowledgeGraph | None = None,
        reranker: KnowledgeReranker | None = None,
        query_rewriter: QueryRewriteRunnable | None = None,
        query_rewrite_model: str = "",
        retrieval_strategy: str = "hybrid",
        graph_expansion_enabled: bool = True,
    ) -> None:
        self.runtime_root = Path(runtime_root) if runtime_root is not None else default_runtime_knowledge_root()
        self.index_snapshot_path = (
            Path(index_snapshot_path) if index_snapshot_path is not None else self.runtime_root / "INDEX.json"
        )
        # ``list_catalog`` is a status-page projection, but building it from
        # scratch re-reads and re-chunks the whole Markdown corpus (measured
        # 15.7s) and re-parses the multi-megabyte INDEX.json snapshot.  The
        # sidecar caches the parsed sources behind the registry's metadata-only
        # signature, plus the snapshot's own generated_at behind its stat.
        self.catalog_cache_path = (
            Path(catalog_cache_path)
            if catalog_cache_path is not None
            else self.runtime_root.parent / "state" / "knowledge-catalog-cache.json"
        )
        self._catalog_lock = threading.RLock()
        self._catalog_cache_key: tuple[int, int] | None = None
        self._catalog_cache_payload: dict[str, Any] = {}
        self._catalog_sources_signature: tuple[tuple[str, int, int], ...] | None = None
        self._catalog_sources_cache: tuple[tuple[KnowledgeSource, int], ...] | None = None
        self._reindexed_at_key: tuple[int, int] | None = None
        self._reindexed_at_value: datetime | None = None
        self.sql_store = sql_store
        self.embedding_provider = embedding_provider
        self.embedding_batch_size = max(1, int(embedding_batch_size))
        self.search_index = search_index
        self.graph_replica = graph_replica
        self.reranker = reranker
        self.query_rewriter = query_rewriter
        self.query_rewrite_model = query_rewrite_model
        normalized_strategy = str(retrieval_strategy or "hybrid").strip().lower()
        if normalized_strategy not in {"bm25", "hybrid"}:
            raise ValueError("retrieval strategy must be 'bm25' or 'hybrid'")
        self.retrieval_strategy = normalized_strategy
        self.graph_expansion_enabled = bool(graph_expansion_enabled)
        if registry is None:
            backend = (
                HybridKnowledgeRetrievalBackend(reranker=reranker)
                if normalized_strategy == "hybrid"
                else LexicalKnowledgeRetrievalBackend(
                    graph_expansion=self.graph_expansion_enabled
                )
            )
            self.registry = KnowledgeRegistry(retrieval_backend=backend)
        else:
            self.registry = registry
        self._rag_graph_cache: dict[tuple[Any, ...], Any] = {}

    def list_catalog(
        self,
        *,
        statuses: tuple[KnowledgeStatus, ...] = (KnowledgeStatus.ACTIVE,),
        include_expired: bool = False,
        owner: str | None = None,
    ) -> tuple[KnowledgeCatalogEntry, ...]:
        reindexed_at = self._last_reindexed_at()
        index_snapshot_path = str(self.index_snapshot_path) if self.index_snapshot_path.exists() else None
        entries: list[KnowledgeCatalogEntry] = []
        now = _utc_now()
        for source, chunk_count in self._catalog_sources():
            if source.status not in statuses:
                continue
            if owner and not source_owner_allowed(source.owner, owner):
                continue
            if not include_expired and source.ttl_state(as_of=now) == "expired":
                continue
            entries.append(
                KnowledgeCatalogEntry(
                    source=source,
                    chunk_count=chunk_count,
                    markdown_path=source.path or "",
                    managed=_is_relative_to(Path(source.path or ""), self.runtime_root),
                    index_snapshot_path=index_snapshot_path,
                    reindexed_at=reindexed_at,
                )
            )
        return tuple(sorted(entries, key=lambda item: (item.source.status.value, item.source.source_id)))

    def _catalog_sources(self) -> tuple[tuple[KnowledgeSource, int], ...]:
        """Parsed sources for the catalog, reused while the files are unchanged.

        Only the parsed projection is cached: every request still re-applies
        the status/TTL/owner filters and re-sorts, so the cache can never hide
        a source from a caller that asks for a different slice.
        """

        signature = self.registry.document_signature()
        with self._catalog_lock:
            if signature and self._catalog_sources_signature == signature and self._catalog_sources_cache is not None:
                return self._catalog_sources_cache
            if signature:
                persisted = self._load_catalog_sources(signature)
                if persisted is not None:
                    self._catalog_sources_signature = signature
                    self._catalog_sources_cache = persisted
                    return persisted
            documents = self.registry.iter_documents()
            sources = tuple((source, len(chunks)) for source, chunks in documents)
            if signature:
                self._catalog_sources_signature = signature
                self._catalog_sources_cache = sources
                self._persist_catalog_sources(signature, sources)
            return sources

    def _read_catalog_cache(self) -> dict[str, Any]:
        try:
            cache_stat = self.catalog_cache_path.stat()
        except OSError:
            return {}
        key = (cache_stat.st_mtime_ns, cache_stat.st_size)
        with self._catalog_lock:
            if self._catalog_cache_key == key:
                return self._catalog_cache_payload
        try:
            payload = json.loads(self.catalog_cache_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if not isinstance(payload, dict) or payload.get("schema_version") != KNOWLEDGE_CATALOG_CACHE_SCHEMA:
            return {}
        with self._catalog_lock:
            self._catalog_cache_key = key
            self._catalog_cache_payload = payload
        return payload

    def _load_catalog_sources(
        self,
        signature: tuple[tuple[str, int, int], ...],
    ) -> tuple[tuple[KnowledgeSource, int], ...] | None:
        payload = self._read_catalog_cache()
        if [list(row) for row in signature] != payload.get("signature"):
            return None
        rows = payload.get("sources")
        if not isinstance(rows, list):
            return None
        try:
            sources = tuple(
                (KnowledgeSource.model_validate(row["source"]), int(row.get("chunk_count") or 0))
                for row in rows
                if isinstance(row, dict) and isinstance(row.get("source"), dict)
            )
        except (ValueError, TypeError, KeyError):
            return None
        return sources or None

    def _persist_catalog_sources(
        self,
        signature: tuple[tuple[str, int, int], ...],
        sources: tuple[tuple[KnowledgeSource, int], ...],
    ) -> None:
        try:
            index_signature = self._index_snapshot_signature()
            reindexed_at = self._last_reindexed_at()
            payload = {
                "schema_version": KNOWLEDGE_CATALOG_CACHE_SCHEMA,
                "signature": [list(row) for row in signature],
                "index_snapshot": {
                    "signature": list(index_signature) if index_signature else None,
                    "reindexed_at": reindexed_at.isoformat() if reindexed_at is not None else None,
                },
                "sources": [
                    {"source": source.model_dump(mode="json"), "chunk_count": chunk_count}
                    for source, chunk_count in sources
                ],
            }
            self.catalog_cache_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.catalog_cache_path.with_suffix(".tmp")
            temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            os.replace(temporary, self.catalog_cache_path)
        except Exception:  # noqa: BLE001 - cache persistence is best-effort.
            pass

    def search(
        self,
        query: KnowledgeQuery,
        *,
        skip_query_rewrite: bool = False,
        skip_reranker: bool = False,
        query_embedding_timeout_seconds: float = 12.0,
        bounded_candidates_only: bool = False,
        allow_registry_fallback: bool = True,
    ) -> KnowledgeSearchResponse:
        """Search authoritative SQL with optional generation-matched OpenSearch BM25 candidates."""

        rewrite_notes: list[str] = []
        if not skip_query_rewrite and self.query_rewriter is not None and _should_rewrite_query(query):
            rewritten, rewrite_notes = _bounded_query_rewrite(self, query)
            if rewritten is not None:
                query = rewritten

        if self.sql_store is None or not self.sql_store.has_indexed_documents():
            if not allow_registry_fallback:
                return KnowledgeSearchResponse(
                    query=query,
                    hits=(),
                    retrieval=KnowledgeRetrievalTrace(
                        notes=("registry_fallback_disabled",),
                    ),
                )
            return self.registry.search(query)
        lexical_candidates: dict[tuple[str, str, str], float] | None = None
        notes: list[str] = list(rewrite_notes)
        if self.search_index is not None and str(getattr(query, "query", "") or "").strip():
            # Agent startup must never fall back to deserializing the complete
            # SQL corpus when a configured OpenSearch lane is temporarily
            # unavailable. An empty candidate map explicitly means bounded
            # degradation; interactive search keeps its broader SQL fallback.
            if bounded_candidates_only:
                lexical_candidates = {}
            latest_runs = self.sql_store.list_index_runs()
            latest = latest_runs[0] if latest_runs else None
            replication = (
                latest.metadata.get("replication", {}).get("search_index", {})
                if latest is not None and isinstance(latest.metadata, dict)
                else {}
            )
            generation_matches = bool(
                latest
                and replication.get("status") == "synced"
                and replication.get("generation_id") == latest.index_id
            )
            if generation_matches:
                availability = getattr(self.search_index, "available", None)
                if callable(availability) and not availability():
                    notes.append("opensearch_unavailable_skipped")
                else:
                    try:
                        rows = self.search_index.search_bm25(
                            query=_expanded_search_text(query),
                            limit=max(int(query.max_results) * 8, 40),
                            filters=_search_index_filters(query),
                        )
                        lexical_candidates = {
                            (str(row.get("source_id") or ""), str(row.get("version") or ""), str(row.get("chunk_id") or "")): float(row.get("score") or 0.0)
                            for row in rows
                            if row.get("source_id")
                            and row.get("version")
                            and row.get("chunk_id")
                            and row.get("index_generation") == latest.index_id
                        }
                        notes.append("opensearch_bm25_generation_verified")
                    except Exception as exc:
                        notes.append(f"opensearch_bm25_failed_using_sql_fallback:{type(exc).__name__}")
            else:
                notes.append("opensearch_replica_stale_using_sql_bm25_fallback")
        reranker = None if skip_reranker else self.reranker
        if reranker is not None:
            availability = getattr(reranker, "available", None)
            if callable(availability) and not availability():
                notes.append("reranker_unavailable_skipped")
                reranker = None
        return self.sql_store.search(
            query,
            embedding_provider=self.embedding_provider,
            lexical_candidates=lexical_candidates,
            retrieval_notes=tuple(notes),
            reranker=reranker,
            retrieval_strategy=self.retrieval_strategy,
            graph_expansion_enabled=self.graph_expansion_enabled,
            query_embedding_timeout_seconds=query_embedding_timeout_seconds,
        )

    def build_rag_retriever(
        self,
        *,
        reranker: KnowledgeReranker | None = None,
        top_n: int = 8,
    ):
        """Return a mature LangChain retriever over this authoritative catalog.

        The retriever reuses ``KnowledgeCatalogStore.search`` and therefore
        keeps SQL/pgvector/OpenSearch/Neo4j fallbacks, citation metadata and
        trust/TTL semantics. It is intentionally a composition boundary, not a
        second search engine.
        """

        from .rag_pipeline import build_knowledge_rag_retriever

        return build_knowledge_rag_retriever(
            search=self.search,
            reranker=reranker,
            top_n=top_n,
        )

    def search_with_rag(
        self,
        query: KnowledgeQuery,
        *,
        skip_query_rewrite: bool = True,
        skip_reranker: bool = True,
        query_embedding_timeout_seconds: float = 4.0,
        bounded_candidates_only: bool = True,
        allow_registry_fallback: bool = True,
        reranker: KnowledgeReranker | None = None,
        top_n: int | None = None,
    ) -> KnowledgeSearchResponse:
        """Search through the authoritative backend, then finalize ranking
        through the LangChain RAG retriever.

        This is the actual Agent-facing RAG entry point. It intentionally keeps
        the existing ``KnowledgeSearchResponse`` contract so the Web knowledge
        console, Agent context assembly and graph endpoints are unchanged.
        The LangChain retriever is used for final ordering/filtering, not as a
        second data source.
        """

        effective_query = query
        rewrite_notes: list[str] = []
        if not skip_query_rewrite and self.query_rewriter is not None and _should_rewrite_query(query):
            rewritten, rewrite_notes = _bounded_query_rewrite(self, query)
            if rewritten is not None:
                effective_query = rewritten
        response = self.search(
            effective_query,
            skip_query_rewrite=True,
            skip_reranker=skip_reranker,
            query_embedding_timeout_seconds=query_embedding_timeout_seconds,
            bounded_candidates_only=bounded_candidates_only,
            allow_registry_fallback=allow_registry_fallback,
        )
        if not response.hits:
            return response

        resolved_top_n = max(1, int(top_n or effective_query.max_results or len(response.hits)))

        def search_for_rag(inner_query: KnowledgeQuery) -> KnowledgeSearchResponse:
            return self.search(
                inner_query,
                skip_query_rewrite=skip_query_rewrite,
                skip_reranker=skip_reranker,
                query_embedding_timeout_seconds=query_embedding_timeout_seconds,
                bounded_candidates_only=bounded_candidates_only,
                allow_registry_fallback=allow_registry_fallback,
            )

        graph_key = (
            skip_query_rewrite,
            skip_reranker,
            query_embedding_timeout_seconds,
            bounded_candidates_only,
            reranker.name if reranker is not None else "",
            resolved_top_n,
        )
        rag_graph = self._rag_graph_cache.get(graph_key)
        if rag_graph is None:
            from .rag_graph import build_knowledge_rag_graph
            from .rag_pipeline import KnowledgeBaseRetriever, KnowledgeRerankCompressor

            base_retriever = KnowledgeBaseRetriever(search=search_for_rag, k=max(16, resolved_top_n * 2))
            compressor = (
                KnowledgeRerankCompressor(reranker=reranker, top_n=resolved_top_n)
                if reranker is not None
                else None
            )
            rag_graph = build_knowledge_rag_graph(
                retriever=base_retriever,
                compressor=compressor,
            )
            self._rag_graph_cache[graph_key] = rag_graph
        try:
            documents = list((rag_graph.invoke({"query": effective_query.query}) or {}).get("documents") or ())
        except Exception as exc:  # noqa: BLE001 - RAG ordering is an enhancement, never a hard dependency.
            logging.getLogger(__name__).warning(
                "RAG final ranking failed and fell back to authoritative ordering: %s",
                type(exc).__name__,
            )
            return response

        hit_by_key = {
            (hit.source.source_id, hit.source.version, hit.chunk.chunk_id): hit
            for hit in response.hits
        }
        reordered: list[Any] = []
        seen: set[tuple[str, str, str]] = set()
        for document in documents:
            metadata = document.metadata or {}
            key = (
                str(metadata.get("source_id") or ""),
                str(metadata.get("version") or ""),
                str(metadata.get("chunk_id") or ""),
            )
            hit = hit_by_key.get(key)
            if hit is None or key in seen:
                continue
            seen.add(key)
            reordered.append(hit)
        if not reordered:
            return response

        trace = response.retrieval.model_copy(
            update={
                "notes": tuple(dict.fromkeys((*response.retrieval.notes, *rewrite_notes, "rag_pipeline_final_ranking"))),
            }
        )
        return KnowledgeSearchResponse(query=effective_query, hits=tuple(reordered), retrieval=trace)

    def load_source(self, source_id: str) -> KnowledgeSourceDocumentResponse:
        source, chunks = self.registry.find_source(source_id, statuses=(KnowledgeStatus.ACTIVE,))
        if source.ttl_state() == "expired":
            raise FileNotFoundError(f"active knowledge source {source_id!r} is expired")
        return KnowledgeSourceDocumentResponse(source=source, chunks=chunks)

    def managed_source_snapshot(self, source_id: str) -> tuple[KnowledgeSource, str]:
        """Read a runtime-managed source regardless of lifecycle status."""

        source, _chunks = self.registry.find_source(source_id, statuses=tuple(KnowledgeStatus))
        path = self._managed_source_path(source)
        return source, _read_body(path)

    def remove_managed_source(
        self,
        source_id: str,
        *,
        defer_reindex: bool = False,
    ) -> tuple[KnowledgeSource, KnowledgeReindexResponse | None]:
        """Remove a managed projection and rebuild every derived retrieval lane.

        The source directory is first moved to a quarantine path. If the
        authoritative SQL generation cannot be committed, it is restored so a
        failed delete never silently drops the only readable projection.
        """

        source, _chunks = self.registry.find_source(source_id, statuses=tuple(KnowledgeStatus))
        source_path = self._managed_source_path(source)
        source_dir = source_path.parent
        runtime_root = self.runtime_root.resolve()
        trash_root = runtime_root.parent / f".{runtime_root.name}-trash"
        trash_root.mkdir(parents=True, exist_ok=True)
        quarantine = trash_root / f"{_safe_path_part(source.source_id)}-{uuid4().hex}"
        source_dir.replace(quarantine)
        if defer_reindex:
            shutil.rmtree(quarantine, ignore_errors=True)
            return source, None
        try:
            reindex = self.reindex()
        except Exception:
            source_dir.parent.mkdir(parents=True, exist_ok=True)
            quarantine.replace(source_dir)
            raise
        shutil.rmtree(quarantine, ignore_errors=True)
        return source, reindex

    def touch_source_freshness(
        self,
        source_id: str,
        *,
        retrieved_at: datetime,
        metadata: dict[str, Any] | None = None,
    ) -> KnowledgeCatalogEntry:
        """Update mutable fetch freshness while preserving immutable content/version hashes."""

        source, _chunks = self.registry.find_source(source_id)
        path = Path(source.path or self._runtime_markdown_path(source_id))
        if not path.exists():
            raise FileNotFoundError(f"knowledge source {source_id!r} has no managed Markdown projection")
        body = _read_body(path)
        updated = source.model_copy(
            update={
                "retrieved_at": retrieved_at,
                "metadata": {**source.metadata, **(metadata or {})},
                "updated_at": _utc_now(),
            }
        )
        self._write_source(path, updated, body)
        self.reindex()
        return self._entry_for_path(path)

    def upsert_source(self, request: KnowledgeSourceUpsertRequest) -> KnowledgeCatalogEntry:
        source_path = self._runtime_markdown_path(request.source_id)
        if source_path.exists() and not request.replace_existing:
            raise ValueError(f"knowledge source {request.source_id} already exists")
        existing_source: KnowledgeSource | None = None
        try:
            existing_source, _ = self.registry.find_source(request.source_id)
        except FileNotFoundError:
            existing_source = None
        now = _utc_now()
        body = request.body.strip()
        source = KnowledgeSource(
            source_id=request.source_id,
            title=request.title,
            source_type=request.source_type,
            status=request.status,
            trust_level=request.trust_level or _default_trust_level(request.source_type),
            uri=request.uri,
            version=request.version,
            retrieved_at=request.retrieved_at,
            ttl_seconds=request.ttl_seconds,
            content_sha256=hashlib.sha256(body.encode("utf-8")).hexdigest(),
            summary=request.summary,
            tags=request.tags,
            applies_to=request.applies_to,
            knowledge_graph=request.knowledge_graph,
            metadata={
                **request.metadata,
                "last_updated_by": request.actor_id,
                "runtime_managed": True,
            },
            path=str(source_path),
            created_at=existing_source.created_at if existing_source else now,
            updated_at=now,
        )
        self._write_source(source_path, source, body)
        self.reindex()
        return self._entry_for_path(source_path)

    def publish_ingested_source(
        self,
        source: KnowledgeSource,
        body: str,
        *,
        defer_reindex: bool = False,
    ) -> tuple[KnowledgeCatalogEntry, KnowledgeReindexResponse]:
        """Atomically publish a parsed document projection and rebuild replicas.

        SQL/document lifecycle remains authoritative. The Markdown projection is
        switched only for the rebuild attempt, and restored if the authoritative
        SQL generation cannot be committed.
        """

        source_path = self._runtime_markdown_path(source.source_id)
        source_path.parent.mkdir(parents=True, exist_ok=True)
        previous = source_path.read_bytes() if source_path.exists() else None
        candidate = source_path.with_name(f".{source_path.name}.publish.tmp")
        published = source.model_copy(update={"path": str(source_path)})
        candidate.write_text(knowledge_to_markdown(published, body), encoding="utf-8")
        candidate.replace(source_path)
        if defer_reindex:
            return self._entry_for_path(source_path), None  # type: ignore[return-value]
        try:
            response = self.reindex()
        except Exception:
            if previous is None:
                source_path.unlink(missing_ok=True)
            else:
                restore = source_path.with_name(f".{source_path.name}.restore.tmp")
                restore.write_bytes(previous)
                restore.replace(source_path)
            raise
        return self._entry_for_path(source_path), response

    def update_source_status(
        self,
        source_id: str,
        request: KnowledgeSourceStatusUpdateRequest,
        *,
        defer_reindex: bool = False,
    ) -> KnowledgeCatalogEntry:
        source, _ = self.registry.find_source(source_id)
        if not source.path:
            raise ValueError(f"knowledge source {source_id} has no editable path")
        body = _read_body(Path(source.path))
        runtime_path = self._runtime_markdown_path(source.source_id)
        metadata = dict(source.metadata)
        metadata.update(
            {
                "last_status_updated_by": request.actor_id,
                "runtime_managed": True,
            }
        )
        if request.reason:
            metadata["last_status_reason"] = request.reason[:500]
        updated = KnowledgeSource.model_validate(
            {
                **source.model_dump(mode="python", exclude={"path"}),
                "status": request.status,
                "metadata": metadata,
                "path": str(runtime_path),
                "updated_at": _utc_now(),
            }
        )
        self._write_source(runtime_path, updated, body)
        if not defer_reindex:
            self.reindex()
        return self._entry_for_path(runtime_path)

    def list_source_versions(self, source_id: str) -> KnowledgeSourceVersionListResponse:
        normalized = source_id.strip().lower()
        versions: list[KnowledgeSourceVersionRecord] = []
        try:
            source, _ = self.registry.find_source(normalized, statuses=tuple(KnowledgeStatus))
        except FileNotFoundError:
            source = None
        if source is not None and source.path:
            versions.append(
                _version_record_for_path(
                    Path(source.path),
                    version_id="current",
                    is_current=True,
                    runtime_root=self.runtime_root,
                )
            )
        for path in sorted(self._version_archive_dir(normalized).glob("*.md"), reverse=True):
            try:
                versions.append(
                    _version_record_for_path(
                        path,
                        version_id=path.stem,
                        is_current=False,
                        runtime_root=self.runtime_root,
                    )
                )
            except (OSError, ValueError):
                continue
        return KnowledgeSourceVersionListResponse(
            source_id=normalized,
            versions=tuple(versions),
        )

    def diff_source_versions(
        self,
        source_id: str,
        request: KnowledgeSourceDiffRequest,
    ) -> KnowledgeSourceDiffResponse:
        left_path, left_record = self._resolve_version_path(source_id, request.left_version_id)
        right_path, right_record = self._resolve_version_path(source_id, request.right_version_id)
        left_lines = left_path.read_text(encoding="utf-8").splitlines(keepends=True)
        right_lines = right_path.read_text(encoding="utf-8").splitlines(keepends=True)
        diff = "".join(
            difflib.unified_diff(
                left_lines,
                right_lines,
                fromfile=f"{left_record.source_id}@{left_record.version_id}",
                tofile=f"{right_record.source_id}@{right_record.version_id}",
                n=request.context_lines,
            )
        )
        return KnowledgeSourceDiffResponse(
            source_id=source_id.strip().lower(),
            left=left_record,
            right=right_record,
            unified_diff=diff,
            changed=bool(diff),
        )

    def rollback_source(
        self,
        source_id: str,
        request: KnowledgeSourceRollbackRequest,
        *,
        defer_reindex: bool = False,
    ) -> KnowledgeCatalogEntry:
        normalized = source_id.strip().lower()
        rollback_path, rollback_record = self._resolve_version_path(normalized, request.version_id)
        rollback_source, _ = load_knowledge_file(rollback_path)
        body = _read_body(rollback_path)
        runtime_path = self._runtime_markdown_path(normalized)
        metadata = dict(rollback_source.metadata)
        metadata.update(
            {
                "last_updated_by": request.actor_id,
                "runtime_managed": True,
                "rollback_from_version_id": rollback_record.version_id,
            }
        )
        if request.reason:
            metadata["rollback_reason"] = request.reason[:500]
        restored = KnowledgeSource.model_validate(
            {
                **rollback_source.model_dump(mode="python", exclude={"path"}),
                "status": request.status or rollback_source.status,
                "metadata": metadata,
                "path": str(runtime_path),
                "updated_at": _utc_now(),
            }
        )
        self._write_source(runtime_path, restored, body)
        if not defer_reindex:
            self.reindex()
        return self._entry_for_path(runtime_path)

    def reindex(self, *, owner: str | None = None) -> KnowledgeReindexResponse:
        generated_at = _utc_now()
        documents = (
            tuple(item for item in self.registry.iter_documents() if source_owner_allowed(item[0].owner, owner))
            if owner
            else self.registry.iter_documents()
        )
        source_count = len(documents)
        chunk_count = sum(len(chunks) for _, chunks in documents)
        embeddings: dict[tuple[str, str, str], list[float]] = {}
        embedding_replication: dict[str, Any]
        if self.embedding_provider is None:
            embedding_replication = {"status": "disabled", "chunk_count": 0}
        else:
            embedding_replication = {
                "status": "building",
                "chunk_count": 0,
                "expected_chunk_count": chunk_count,
                "provider": self.embedding_provider.provider_name,
                "model": self.embedding_provider.model,
                "resumable": True,
            }
        payload: dict[str, Any] = {
            "schema_version": "netsec.runtime_v3_knowledge_index/1",
            "generated_at": generated_at.isoformat(),
            "source_count": source_count,
            "chunk_count": chunk_count,
            "roots": [str(root) for root in self.registry.roots],
            "sources": [
                {
                    "source": source.model_dump(mode="json"),
                    "chunk_count": len(chunks),
                    "chunks": [chunk.model_dump(mode="json") for chunk in chunks],
                }
                for source, chunks in documents
            ],
        }
        self.index_snapshot_path.parent.mkdir(parents=True, exist_ok=True)
        self.index_snapshot_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        sql_response: KnowledgeReindexResponse | None = None
        if self.sql_store is not None:
            sql_response = self.sql_store.sync_registry(
                self.registry,
                generated_at=generated_at,
                backend="file_registry",
                embedding_provider_name=self.embedding_provider.provider_name if self.embedding_provider else None,
                embedding_model=self.embedding_provider.model if self.embedding_provider else None,
                embeddings=None,
                embedding_batch_size=self.embedding_batch_size,
                index_snapshot_path=self.index_snapshot_path,
                extra_metadata={
                    "snapshot_source_count": source_count,
                    "snapshot_chunk_count": chunk_count,
                    "embedding_status": (
                        "built"
                        if embedding_replication["status"] == "synced"
                        else embedding_replication["status"]
                    ),
                    "vector_index": embedding_replication,
                },
            )
        if self.embedding_provider is not None:
            if self.sql_store is not None and sql_response is not None and sql_response.index_id:
                embedding_replication = self.sql_store.sync_embeddings(
                    documents,
                    provider=self.embedding_provider,
                    batch_size=self.embedding_batch_size,
                    index_id=sql_response.index_id,
                )
            else:
                try:
                    embeddings = _build_embedding_map(
                        documents,
                        self.embedding_provider,
                        batch_size=self.embedding_batch_size,
                    )
                    embedding_replication = {
                        "status": "synced",
                        "chunk_count": len(embeddings),
                        "expected_chunk_count": chunk_count,
                        "reused_chunk_count": 0,
                        "embedded_chunk_count": len(embeddings),
                        "provider": self.embedding_provider.provider_name,
                        "model": self.embedding_provider.model,
                        "dimension": len(next(iter(embeddings.values()), [])),
                        "resumable": False,
                    }
                except Exception as exc:
                    embedding_replication = {
                        "status": "failed",
                        "chunk_count": 0,
                        "expected_chunk_count": chunk_count,
                        "provider": self.embedding_provider.provider_name,
                        "model": self.embedding_provider.model,
                        "resumable": False,
                        "error_type": type(exc).__name__,
                        "message": str(exc)[:500],
                    }
        generation_id = (
            sql_response.index_id
            if sql_response is not None and sql_response.index_id
            else f"knowledge-index-{generated_at.strftime('%Y%m%d%H%M%S%f')}"
        )
        replication = {
            "vector_index": embedding_replication,
            **self._sync_derived_replicas(
                documents,
                generated_at=generated_at,
                generation_id=generation_id,
            ),
        }
        if self.sql_store is not None and sql_response is not None and sql_response.index_id:
            self.sql_store.update_index_run_metadata(sql_response.index_id, {"replication": replication})
        return KnowledgeReindexResponse(
            reindexed_at=generated_at,
            index_snapshot_path=str(self.index_snapshot_path),
            source_count=source_count,
            chunk_count=chunk_count,
            index_id=sql_response.index_id if sql_response is not None else None,
            replication=replication,
        )

    def _sync_derived_replicas(
        self,
        documents: tuple[tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]], ...],
        *,
        generated_at: datetime,
        generation_id: str,
    ) -> dict[str, dict[str, Any]]:
        """Publish only retrievable chunks to optional, rebuildable replicas."""

        active_documents = tuple(
            (source, chunks)
            for source, chunks in documents
            if source.status is KnowledgeStatus.ACTIVE and source.ttl_state(as_of=generated_at) != "expired"
        )
        replication: dict[str, dict[str, Any]] = {}
        if self.search_index is None:
            replication["search_index"] = {"status": "disabled", "chunk_count": 0}
        else:
            search_documents = tuple(
                (source, chunk)
                for source, chunks in active_documents
                for chunk in chunks
            )
            try:
                result = self.search_index.replace_documents(
                    documents=search_documents,
                    generation_id=generation_id,
                )
                replication["search_index"] = {
                    "status": "synced",
                    **result,
                }
            except Exception as exc:
                replication["search_index"] = {
                    "status": "failed",
                    "chunk_count": 0,
                    "error_type": type(exc).__name__,
                    "message": str(exc)[:500],
                }

        if self.graph_replica is None:
            replication["knowledge_graph"] = {"status": "disabled", "entity_count": 0, "relation_count": 0}
            return replication
        records = _graph_records_for_documents(active_documents, generated_at=generated_at)
        if self.sql_store is not None:
            active_source_versions = {(source.source_id, source.version) for source, _chunks in active_documents}
            confirmed_candidates = tuple(
                candidate
                for candidate in self.sql_store.list_graph_candidates(
                    statuses=(KnowledgeGraphCandidateStatus.CONFIRMED,)
                )
                if (candidate.source_id, candidate.version) in active_source_versions
            )
            if confirmed_candidates:
                records = _merge_graph_records(
                    records,
                    graph_records_from_confirmed_candidates(confirmed_candidates),
                )
        try:
            counts = self.graph_replica.replace_graph(records, generation_id=generation_id)
            replication["knowledge_graph"] = {"status": "synced", **counts}
        except Exception as exc:
            replication["knowledge_graph"] = {
                "status": "failed",
                "entity_count": 0,
                "relation_count": 0,
                "error_type": type(exc).__name__,
                "message": str(exc)[:500],
            }
        return replication

    def _entry_for_path(self, path: Path) -> KnowledgeCatalogEntry:
        source, chunks = load_knowledge_file(path)
        return KnowledgeCatalogEntry(
            source=source,
            chunk_count=len(chunks),
            markdown_path=str(path),
            managed=True,
            index_snapshot_path=str(self.index_snapshot_path) if self.index_snapshot_path.exists() else None,
            reindexed_at=self._last_reindexed_at(),
        )

    def _runtime_markdown_path(self, source_id: str) -> Path:
        return self.runtime_root / _safe_path_part(source_id) / "KNOWLEDGE.md"

    def _managed_source_path(self, source: KnowledgeSource) -> Path:
        if not source.path:
            raise ValueError(f"knowledge source {source.source_id!r} has no editable path")
        path = Path(source.path).resolve()
        runtime_root = self.runtime_root.resolve()
        if runtime_root != path.parent and runtime_root not in path.parents:
            raise ValueError(f"knowledge source {source.source_id!r} is built-in and cannot be removed")
        if path.name.upper() != "KNOWLEDGE.MD" or path.parent == runtime_root:
            raise ValueError(f"knowledge source {source.source_id!r} is not a managed source package")
        return path

    def _write_source(self, path: Path, source: KnowledgeSource, body: str) -> None:
        if path.exists():
            self._archive_current_source(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(knowledge_to_markdown(source, body), encoding="utf-8")

    def _archive_current_source(self, path: Path) -> Path | None:
        try:
            existing_source, _ = load_knowledge_file(path)
            existing_text = path.read_text(encoding="utf-8")
        except (OSError, ValueError):
            return None
        archived_at = _utc_now()
        archive_name = (
            f"{archived_at.strftime('%Y%m%dT%H%M%S%fZ')}-"
            f"{_safe_path_part(existing_source.version)}-{existing_source.content_sha256[:12]}.md"
        )
        archive_path = self._version_archive_dir(existing_source.source_id) / archive_name
        archive_path.parent.mkdir(parents=True, exist_ok=True)
        archive_path.write_text(existing_text, encoding="utf-8")
        return archive_path

    def _version_archive_dir(self, source_id: str) -> Path:
        return self.runtime_root / _safe_path_part(source_id) / "versions"

    def _resolve_version_path(self, source_id: str, version_id: str) -> tuple[Path, KnowledgeSourceVersionRecord]:
        normalized = source_id.strip().lower()
        requested = version_id.strip()
        if requested == "current":
            source, _ = self.registry.find_source(normalized, statuses=tuple(KnowledgeStatus))
            if not source.path:
                raise FileNotFoundError(f"knowledge source {normalized} has no current markdown path")
            path = Path(source.path)
            return path, _version_record_for_path(
                path,
                version_id="current",
                is_current=True,
                runtime_root=self.runtime_root,
            )
        candidate = self._version_archive_dir(normalized) / f"{requested}.md"
        if not candidate.exists():
            raise FileNotFoundError(f"unknown knowledge source version {normalized}@{requested}")
        return candidate, _version_record_for_path(
            candidate,
            version_id=candidate.stem,
            is_current=False,
            runtime_root=self.runtime_root,
        )

    def _last_reindexed_at(self) -> datetime | None:
        key = self._index_snapshot_signature()
        if key is None:
            return None
        with self._catalog_lock:
            if self._reindexed_at_key == key:
                return self._reindexed_at_value
        # The INDEX.json snapshot is tens of megabytes; parsing it on every
        # catalog read cost 0.6-0.8s per TTL cycle.  Its generated_at only
        # changes when the snapshot is rewritten, so the parsed value is
        # cached in-process and mirrored into the sidecar for the next cold
        # start.
        cached = self._read_catalog_cache().get("index_snapshot")
        if (
            isinstance(cached, dict)
            and isinstance(cached.get("signature"), list)
            and [key[0], key[1]] == cached.get("signature")
        ):
            raw = cached.get("reindexed_at")
            value = _parse_iso_datetime(raw) if isinstance(raw, str) else None
            with self._catalog_lock:
                self._reindexed_at_key = key
                self._reindexed_at_value = value
            return value
        value = self._parse_index_snapshot_generated_at()
        with self._catalog_lock:
            self._reindexed_at_key = key
            self._reindexed_at_value = value
        return value

    def _index_snapshot_signature(self) -> tuple[int, int] | None:
        try:
            snapshot_stat = self.index_snapshot_path.stat()
        except OSError:
            return None
        return (snapshot_stat.st_mtime_ns, snapshot_stat.st_size)

    def _parse_index_snapshot_generated_at(self) -> datetime | None:
        """Read ``generated_at`` from the snapshot header, not the whole file.

        The index snapshot is tens of megabytes (measured 45MB here), and
        parsing it blocked the process for ~0.8s of CPU; under console load the
        ``knowledge_catalog`` stage that owned it was measured at 13.9s.
        ``reindex()`` writes ``generated_at`` as the second key, so a bounded
        header read answers the same question for about a millisecond.
        """

        try:
            with self.index_snapshot_path.open("r", encoding="utf-8") as handle:
                head = handle.read(_INDEX_SNAPSHOT_HEAD_BYTES)
        except OSError:
            return None
        match = re.search(r'"generated_at"\s*:\s*"([^"]+)"', head)
        if match is not None:
            return _parse_iso_datetime(match.group(1))
        # Unknown writer laid the document out differently: pay for the full
        # parse rather than report a wrong timestamp.
        return self._parse_index_snapshot_generated_at_full()

    def _parse_index_snapshot_generated_at_full(self) -> datetime | None:
        try:
            payload = json.loads(self.index_snapshot_path.read_text(encoding="utf-8"))
        except (ValueError, OSError, json.JSONDecodeError):
            return None
        value = payload.get("generated_at")
        return _parse_iso_datetime(value) if isinstance(value, str) else None


def knowledge_to_markdown(source: KnowledgeSource, body: str) -> str:
    payload = source.model_dump(mode="json", exclude={"path"})
    frontmatter = yaml.safe_dump(payload, sort_keys=False, allow_unicode=True).strip()
    return f"---\n{frontmatter}\n---\n{body.strip()}\n"


def _parse_iso_datetime(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _build_embedding_map(
    documents: tuple[tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]], ...],
    provider: KnowledgeEmbeddingProvider | None,
    *,
    batch_size: int,
    existing: dict[tuple[str, str, str], list[float]] | None = None,
) -> dict[tuple[str, str, str], list[float]]:
    if provider is None:
        return {}
    result = {key: list(vector) for key, vector in (existing or {}).items()}
    keys: list[tuple[str, str, str]] = []
    texts: list[str] = []
    for source, chunks in documents:
        for chunk in chunks:
            key = (source.source_id, source.version, chunk.chunk_id)
            if key in result:
                continue
            keys.append(key)
            texts.append(_embedding_text(source, chunk))
    if not texts:
        return result
    vectors = batched_embeddings(provider, texts, batch_size=batch_size)
    result.update({key: list(vector) for key, vector in zip(keys, vectors, strict=True)})
    return result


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


def _graph_records_for_documents(
    documents: tuple[tuple[KnowledgeSource, tuple[KnowledgeChunk, ...]], ...],
    *,
    generated_at: datetime,
) -> GraphIndexRecords:
    entities: dict[str, GraphEntityRecord] = {}
    mentions = {}
    relations = {}
    for source, chunks in documents:
        records = graph_records_for_source(
            source,
            chunk_ids=(chunk.chunk_id for chunk in chunks),
            created_at=generated_at,
        )
        for entity in records.entities:
            existing = entities.get(entity.entity_id)
            if existing is None:
                entities[entity.entity_id] = entity
                continue
            entities[entity.entity_id] = GraphEntityRecord(
                entity_id=existing.entity_id,
                entity_type=existing.entity_type,
                name=existing.name,
                aliases=tuple(sorted(set(existing.aliases) | set(entity.aliases))),
                metadata={**existing.metadata, **entity.metadata},
            )
        for mention in records.mentions:
            key = (mention.source_id, mention.version, mention.chunk_id, mention.entity_id)
            mentions[key] = mention
        for relation in records.relations:
            relations[relation.relation_id] = relation
    return GraphIndexRecords(
        entities=tuple(sorted(entities.values(), key=lambda item: item.entity_id)),
        mentions=tuple(sorted(mentions.values(), key=lambda item: (
            item.source_id,
            item.version,
            item.chunk_id,
            item.entity_id,
        ))),
        relations=tuple(sorted(relations.values(), key=lambda item: item.relation_id)),
    )


def _merge_graph_records(*record_sets: GraphIndexRecords) -> GraphIndexRecords:
    entities = {
        entity.entity_id: entity
        for records in record_sets
        for entity in records.entities
    }
    mentions = {
        (mention.source_id, mention.version, mention.chunk_id, mention.entity_id): mention
        for records in record_sets
        for mention in records.mentions
    }
    relations = {
        relation.relation_id: relation
        for records in record_sets
        for relation in records.relations
    }
    return GraphIndexRecords(
        entities=tuple(sorted(entities.values(), key=lambda item: item.entity_id)),
        mentions=tuple(
            sorted(
                mentions.values(),
                key=lambda item: (item.source_id, item.version, item.chunk_id, item.entity_id),
            )
        ),
        relations=tuple(sorted(relations.values(), key=lambda item: item.relation_id)),
    )


def _version_record_for_path(
    path: Path,
    *,
    version_id: str,
    is_current: bool,
    runtime_root: Path,
) -> KnowledgeSourceVersionRecord:
    source, _ = load_knowledge_file(path)
    markdown_text = path.read_text(encoding="utf-8")
    archived_at = _archived_at_from_version_id(version_id) if not is_current else None
    return KnowledgeSourceVersionRecord(
        version_id=version_id,
        source_id=source.source_id,
        source_version=source.version,
        status=source.status,
        title=source.title,
        content_sha256=source.content_sha256,
        markdown_sha256=hashlib.sha256(markdown_text.encode("utf-8")).hexdigest(),
        markdown_path=str(path),
        is_current=is_current,
        managed=_is_relative_to(path, runtime_root),
        archived_at=archived_at,
        updated_at=source.updated_at,
    )


def _archived_at_from_version_id(version_id: str) -> datetime | None:
    prefix = version_id.split("-", 1)[0]
    try:
        return datetime.strptime(prefix, "%Y%m%dT%H%M%S%fZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _read_body(path: Path) -> str:
    _, body = _split_frontmatter(path.read_text(encoding="utf-8"))
    return body.strip()


def _default_trust_level(source_type: KnowledgeSourceType) -> KnowledgeTrustLevel:
    if source_type is KnowledgeSourceType.BUILTIN:
        return KnowledgeTrustLevel.BUILTIN_REVIEWED
    if source_type is KnowledgeSourceType.UPSTREAM:
        return KnowledgeTrustLevel.UPSTREAM_REVIEWED
    if source_type is KnowledgeSourceType.WEB:
        return KnowledgeTrustLevel.NETWORK_UNTRUSTED
    return KnowledgeTrustLevel.OPERATOR_REVIEWED


def _should_rewrite_query(query: KnowledgeQuery) -> bool:
    if query.rewrite_mode == "never" or query.query_variants or not query.query.strip():
        return False
    if query.rewrite_mode == "always":
        return True
    normalized = query.query.strip().lower()
    # Machine-built context queries concatenate many structured fields.  They
    # are already rich enough for BM25/hybrid retrieval and sending hundreds of
    # words to the LLM only adds latency without improving the result.
    if len(normalized) > 700:
        return False
    # Exact identifiers do not benefit from an additional model round. This is
    # an efficiency shortcut; the Agent can still force rewrite_mode=always.
    if re.fullmatch(r"cve-\d{4}-\d{4,}", normalized):
        return False
    if re.fullmatch(r"[a-f0-9]{32,128}", normalized):
        return False
    return len(normalized.split()) >= 3


def _bounded_query_rewrite(
    store: KnowledgeCatalogStore,
    query: KnowledgeQuery,
) -> tuple[KnowledgeQuery | None, list[str]]:
    """Rewrite a knowledge query with a hard timeout so slow LLMs degrade fast.

    A hung or slow model backend must not block Agent context assembly.  On
    timeout or failure the original query is kept and a note records the event.
    """

    def _rewrite() -> KnowledgeQuery:
        from .query_rewrite import rewrite_knowledge_query

        return rewrite_knowledge_query(
            query,
            runnable=store.query_rewriter,
            model_name=store.query_rewrite_model or "configured-knowledge-role",
            authorized_target_terms=query.authorized_target_terms,
        )

    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="knowledge-query-rewrite")
    try:
        rewritten = executor.submit(_rewrite).result(timeout=8.0)
    except FutureTimeoutError:
        return None, ["query_rewrite_timed_out_using_original"]
    except Exception as exc:  # noqa: BLE001 - retrieval must degrade without losing the original query.
        return None, [f"query_rewrite_failed_using_original:{type(exc).__name__}"]
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return rewritten, ["query_rewrite_applied"]


def _safe_path_part(value: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in {"-", "_", "."} else "-" for char in value.lower())
    return cleaned.strip(".-_")[:160] or "knowledge-source"


def _expanded_search_text(query: Any) -> str:
    return " ".join(
        part
        for part in (
            str(getattr(query, "query", "") or ""),
            " ".join(getattr(query, "query_variants", ()) or ()),
            " ".join(getattr(query, "technologies", ()) or ()),
            " ".join(getattr(query, "services", ()) or ()),
            " ".join(getattr(query, "vulnerability_families", ()) or ()),
            " ".join(getattr(query, "asset_types", ()) or ()),
            " ".join(getattr(query, "stages", ()) or ()),
            " ".join(getattr(query, "tags", ()) or ()),
        )
        if part
    )


def _search_index_filters(query: Any) -> dict[str, tuple[str, ...]]:
    filters: dict[str, tuple[str, ...]] = {}
    source_types = tuple(str(getattr(item, "value", item)) for item in (getattr(query, "source_types", ()) or ()))
    if source_types:
        filters["source_type"] = source_types
    if not bool(getattr(query, "include_untrusted", True)):
        filters["trust_level"] = tuple(
            level.value for level in KnowledgeTrustLevel if level is not KnowledgeTrustLevel.NETWORK_UNTRUSTED
        )
    return filters


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
    except (ValueError, OSError):
        return False
    return True


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)
