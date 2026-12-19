from __future__ import annotations

import re
import mimetypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from datetime import datetime, timedelta

from .catalog import KnowledgeCatalogStore
from .chunking import chunk_knowledge_markdown
from .document_parser import KnowledgeDocumentParser
from .document_store import KnowledgeDocumentSqlStore
from .graph import GraphExtractionRunnable, graph_candidate_records_for_chunks
from .models import (
    KnowledgeApplicability,
    KnowledgeCatalogAdoptRequest,
    KnowledgeCatalogOrphanRecord,
    KnowledgeCatalogReconciliationResponse,
    KnowledgeDocumentDetailResponse,
    KnowledgeDocumentListResponse,
    KnowledgeDocumentMutationResponse,
    KnowledgeDocumentPurgeRequest,
    KnowledgeDocumentPurgeResponse,
    KnowledgeDocumentPreviewResponse,
    KnowledgeDocumentRecord,
    KnowledgeDocumentRollbackRequest,
    KnowledgeDocumentReprocessRequest,
    KnowledgeDocumentStatus,
    KnowledgeDocumentStatusUpdateRequest,
    KnowledgeDocumentVersionRecord,
    KnowledgeDocumentVersionCleanupResponse,
    KnowledgeObjectGarbageCandidate,
    KnowledgeObjectGarbageCollectionPreview,
    KnowledgeObjectGarbageCollectionRequest,
    KnowledgeObjectGarbageCollectionResponse,
    KnowledgeGraphSpec,
    KnowledgeIngestionJobStatus,
    KnowledgeIngestionStage,
    KnowledgeIndexRunRecord,
    KnowledgeProjectionReconciliationResponse,
    KnowledgeSource,
    KnowledgeSourceStatusUpdateRequest,
    KnowledgeSourceType,
    KnowledgeStatus,
    KnowledgeTrustLevel,
    utc_now,
)
from .object_store import KnowledgeObjectRef, KnowledgeObjectStore


# Graph extraction issues one LLM call per chunk.  Large imported corpora
# (CyberStrike bundles, standards dumps) must not turn a single upload into a
# multi-thousand-call LLM storm; beyond this quota the graph lane is skipped
# and recorded as skipped_scale instead of failing the whole ingestion.
GRAPH_EXTRACTION_MAX_CHUNKS = 60
GRAPH_EXTRACTION_BATCH_SIZE = 1


@dataclass(frozen=True, slots=True)
class KnowledgeDocumentUpload:
    data: bytes
    filename: str
    content_type: str
    actor_id: str = "operator"
    owner: str = "global"
    document_id: str | None = None
    source_id: str | None = None
    title: str | None = None
    summary: str = ""
    tags: tuple[str, ...] = ()
    source_type: KnowledgeSourceType = KnowledgeSourceType.IMPORTED_FILE
    source_status: KnowledgeStatus = KnowledgeStatus.ACTIVE
    trust_level: KnowledgeTrustLevel = KnowledgeTrustLevel.OPERATOR_REVIEWED
    applies_to: KnowledgeApplicability = field(default_factory=KnowledgeApplicability)
    knowledge_graph: KnowledgeGraphSpec = field(default_factory=KnowledgeGraphSpec)
    metadata: dict[str, Any] | None = None
    uri: str | None = None
    retrieved_at: datetime | None = None
    ttl_seconds: int | None = None


class KnowledgeDocumentIngestionService:
    """End-to-end document ingestion with failure-safe publication semantics."""

    def __init__(
        self,
        *,
        object_store: KnowledgeObjectStore,
        document_store: KnowledgeDocumentSqlStore,
        catalog_store: KnowledgeCatalogStore,
        parser: KnowledgeDocumentParser | None = None,
        graph_extraction_runnable: GraphExtractionRunnable | None = None,
        graph_extraction_model: str = "",
    ) -> None:
        self.object_store = object_store
        self.document_store = document_store
        self.catalog_store = catalog_store
        self.parser = parser or KnowledgeDocumentParser()
        self.graph_extraction_runnable = graph_extraction_runnable
        self.graph_extraction_model = graph_extraction_model

    def ingest(self, upload: KnowledgeDocumentUpload) -> KnowledgeDocumentMutationResponse:
        prepared = self._prepare_ingestion(upload)
        if isinstance(prepared, KnowledgeDocumentMutationResponse):
            return prepared
        document, version, job_id = prepared
        return self._process(
            document=document,
            version=version,
            job_id=job_id,
            actor_id=upload.actor_id,
        )

    def enqueue(self, upload: KnowledgeDocumentUpload) -> KnowledgeDocumentMutationResponse:
        """Durably queue ingestion and return before parsing or indexing starts."""

        prepared = self._prepare_ingestion(upload)
        if isinstance(prepared, KnowledgeDocumentMutationResponse):
            return prepared
        document, version, job_id = prepared
        return KnowledgeDocumentMutationResponse(
            document=document,
            version=version,
            job=self.document_store.get_job(job_id),
            reindex=None,
        )

    def _prepare_ingestion(
        self,
        upload: KnowledgeDocumentUpload,
    ) -> KnowledgeDocumentMutationResponse | tuple[KnowledgeDocumentRecord, KnowledgeDocumentVersionRecord, str]:
        filename = Path(upload.filename).name.strip() or "knowledge-document"
        source_id = _stable_slug(upload.source_id or upload.document_id or Path(filename).stem)
        document_id = _stable_slug(upload.document_id or source_id)
        title = (upload.title or Path(filename).stem or source_id).strip()
        object_ref = self.object_store.put_bytes(
            upload.data,
            content_type=upload.content_type or "application/octet-stream",
            namespace="raw",
        )
        try:
            existing_document = self.document_store.get_document(document_id)
        except FileNotFoundError:
            existing_document = None
        if existing_document is not None and existing_document.latest.object_sha256 == object_ref.sha256:
            freshness_metadata = {
                "content_noop": True,
                "source_uri": upload.uri or str(existing_document.metadata.get("source_uri") or ""),
                "retrieved_at": upload.retrieved_at.isoformat() if upload.retrieved_at else str(existing_document.metadata.get("retrieved_at") or ""),
                "ttl_seconds": upload.ttl_seconds or existing_document.metadata.get("ttl_seconds") or "",
                "owner": upload.owner or str(existing_document.metadata.get("owner") or "global"),
                **(upload.metadata or {}),
            }
            document, current_version, current_job = self.document_store.touch_document_metadata(
                document_id,
                actor_id=upload.actor_id,
                metadata=freshness_metadata,
            )
            if upload.retrieved_at is not None:
                self.catalog_store.touch_source_freshness(
                    source_id,
                    retrieved_at=upload.retrieved_at,
                    metadata=freshness_metadata,
                )
            return KnowledgeDocumentMutationResponse(
                document=document,
                version=current_version,
                job=current_job,
                reindex=None,
            )
        version, job = self.document_store.create_version(
            document_id=document_id,
            source_id=source_id,
            title=title,
            original_filename=filename,
            content_type=object_ref.content_type,
            object_ref=object_ref,
            source_type=upload.source_type,
            trust_level=upload.trust_level,
            tags=tuple(sorted(set(upload.tags))),
            actor_id=upload.actor_id,
            metadata={
                "summary": upload.summary,
                "source_uri": upload.uri or "",
                "retrieved_at": upload.retrieved_at.isoformat() if upload.retrieved_at else "",
                "ttl_seconds": upload.ttl_seconds or "",
                "source_status": upload.source_status.value,
                "applies_to": upload.applies_to.model_dump(mode="json"),
                "knowledge_graph": upload.knowledge_graph.model_dump(mode="json"),
                "owner": upload.owner or "global",
                **(upload.metadata or {}),
            },
        )
        return self.document_store.get_document(document_id), version, job.job_id

    def retry(self, document_id: str, *, version: int | None, actor_id: str) -> KnowledgeDocumentMutationResponse:
        document = self.document_store.get_document(document_id)
        target_version = version or document.latest_version
        record = self.document_store.get_version(document_id, target_version)
        if record.status not in {KnowledgeDocumentStatus.FAILED, KnowledgeDocumentStatus.DEGRADED}:
            raise ValueError("only failed or degraded document versions can be retried")
        job = self.document_store.create_retry_job(document_id, target_version, actor_id=actor_id)
        # Queue the retry instead of blocking the request: the maintenance
        # daemon resumes durable queued jobs and reports stage/status through
        # the document lifecycle.  The frontend polls status instead of
        # waiting on one synchronous request.
        return KnowledgeDocumentMutationResponse(
            document=document,
            version=record,
            job=self.document_store.get_job(job.job_id),
            reindex=None,
        )

    def reprocess(
        self,
        document_id: str,
        request: KnowledgeDocumentReprocessRequest,
    ) -> KnowledgeDocumentMutationResponse:
        """Create a new immutable version and rebuild it from retained raw data."""

        document = self.document_store.get_document(document_id)
        source_version = request.version or document.active_version or document.latest_version
        previous = self.document_store.get_version(document_id, source_version)
        object_ref = KnowledgeObjectRef(
            uri=previous.object_uri,
            sha256=previous.object_sha256,
            byte_size=previous.byte_size,
            content_type=previous.content_type,
        )
        version, job = self.document_store.create_version(
            document_id=document.document_id,
            source_id=document.source_id,
            title=document.title,
            original_filename=previous.original_filename,
            content_type=previous.content_type,
            object_ref=object_ref,
            source_type=document.source_type,
            trust_level=document.trust_level,
            tags=document.tags,
            actor_id=request.actor_id,
            metadata={
                **document.metadata,
                "reprocessed_from_version": source_version,
                "reprocess_reason": request.reason or "",
            },
        )
        # Queue the rebuild and let the maintenance daemon run the full
        # pipeline (parse -> chunk -> embed -> BM25/Neo4j replicas).  A
        # synchronous rebuild can take minutes when the embedding or graph
        # model backend is slow, which blocks the Web confirm dialog.
        return KnowledgeDocumentMutationResponse(
            document=self.document_store.get_document(document_id),
            version=version,
            job=self.document_store.get_job(job.job_id),
            reindex=None,
        )

    def reconcile_catalog(self) -> KnowledgeCatalogReconciliationResponse:
        document_source_ids = tuple(sorted(document.source_id for document in self.list_documents().documents))
        owned = set(document_source_ids)
        orphans: list[KnowledgeCatalogOrphanRecord] = []
        for entry in self.catalog_store.list_catalog(statuses=tuple(KnowledgeStatus), include_expired=True):
            if not entry.managed or entry.source.source_id in owned:
                continue
            raw_uri = self._catalog_raw_object_uri(entry.source)
            raw_available = bool(raw_uri and self.object_store.exists(raw_uri))
            orphans.append(
                KnowledgeCatalogOrphanRecord(
                    source_id=entry.source.source_id,
                    title=entry.source.title,
                    status=entry.source.status,
                    source_type=entry.source.source_type,
                    trust_level=entry.source.trust_level,
                    chunk_count=entry.chunk_count,
                    conversion_mode="raw_object" if raw_available else "markdown_snapshot",
                    original_object_available=raw_available,
                )
            )
        return KnowledgeCatalogReconciliationResponse(
            orphan_sources=tuple(sorted(orphans, key=lambda item: item.source_id)),
            document_source_ids=document_source_ids,
        )

    def reconcile_projection_status(
        self,
        index_run: KnowledgeIndexRunRecord,
        *,
        actor_id: str,
        reason: str | None = None,
    ) -> KnowledgeProjectionReconciliationResponse:
        replication = index_run.metadata.get("replication")
        if not isinstance(replication, dict):
            raise ValueError(f"knowledge index run {index_run.index_id!r} has no replication result")
        required = ("vector_index", "search_index", "knowledge_graph")
        projection_statuses = {
            name: str((replication.get(name) or {}).get("status") or "missing")
            for name in required
        }
        if any(status != "synced" for status in projection_statuses.values()):
            raise ValueError(
                f"knowledge index run {index_run.index_id!r} is not fully synced: {projection_statuses}"
            )
        raw_source_ids = index_run.metadata.get("source_ids")
        source_ids = tuple(
            dict.fromkeys(str(source_id) for source_id in raw_source_ids or () if str(source_id).strip())
        )
        if not source_ids:
            raise ValueError(f"knowledge index run {index_run.index_id!r} has no source manifest")
        reconciled_count = self.document_store.reconcile_successful_projection(
            index_id=index_run.index_id,
            source_ids=source_ids,
            replication={str(name): dict(details) for name, details in replication.items() if isinstance(details, dict)},
            projection_statuses=projection_statuses,
            actor_id=actor_id,
            reason=reason,
        )
        return KnowledgeProjectionReconciliationResponse(
            index_id=index_run.index_id,
            source_count=len(source_ids),
            reconciled_document_count=reconciled_count,
            unchanged_source_count=len(source_ids) - reconciled_count,
            projection_statuses=projection_statuses,
        )

    def adopt_catalog_source(
        self,
        source_id: str,
        request: KnowledgeCatalogAdoptRequest,
    ) -> KnowledgeDocumentMutationResponse:
        if any(item.source_id == source_id for item in self.list_documents().documents):
            raise ValueError(f"knowledge source {source_id!r} is already managed by a document")
        source, body = self.catalog_store.managed_source_snapshot(source_id)
        raw_uri = self._catalog_raw_object_uri(source)
        use_raw = bool(raw_uri and self.object_store.exists(raw_uri))
        original_filename = str(source.metadata.get("original_filename") or f"{source.source_id}.md")
        data = self.object_store.read_bytes(raw_uri) if use_raw and raw_uri else body.encode("utf-8")
        filename = original_filename if use_raw else f"{source.source_id}.md"
        content_type = (
            mimetypes.guess_type(filename)[0] or "application/octet-stream"
            if use_raw
            else "text/markdown; charset=utf-8"
        )
        return self.ingest(
            KnowledgeDocumentUpload(
                data=data,
                filename=filename,
                content_type=content_type,
                actor_id=request.actor_id,
                document_id=source.source_id,
                source_id=source.source_id,
                title=source.title,
                summary=source.summary,
                tags=source.tags,
                source_type=source.source_type,
                source_status=source.status,
                trust_level=source.trust_level,
                applies_to=source.applies_to,
                knowledge_graph=source.knowledge_graph,
                uri=source.uri,
                retrieved_at=source.retrieved_at,
                ttl_seconds=source.ttl_seconds,
                metadata={
                    **source.metadata,
                    "catalog_adopted": True,
                    "catalog_adoption_mode": "raw_object" if use_raw else "markdown_snapshot",
                    "catalog_adoption_reason": request.reason or "",
                    "catalog_source_version": source.version,
                },
            )
        )

    def cleanup_failed_version(self, document_id: str, version: int) -> KnowledgeDocumentVersionCleanupResponse:
        document, retained = self.document_store.cleanup_failed_version(document_id, version)
        return KnowledgeDocumentVersionCleanupResponse(
            document=document,
            removed_version=version,
            retained_object_uris=retained,
        )

    def purge(
        self,
        document_id: str,
        request: KnowledgeDocumentPurgeRequest,
        *,
        defer_reindex: bool = False,
    ) -> KnowledgeDocumentPurgeResponse:
        document = self.document_store.get_document(document_id)
        if request.confirmation not in {document.document_id, document.source_id}:
            raise ValueError("purge confirmation must match the document or source id")
        source_exists = any(
            entry.source.source_id == document.source_id
            for entry in self.catalog_store.list_catalog(statuses=tuple(KnowledgeStatus), include_expired=True)
        )
        if source_exists:
            _source, reindex = self.catalog_store.remove_managed_source(
                document.source_id,
                defer_reindex=defer_reindex,
            )
        else:
            reindex = None if defer_reindex else self.catalog_store.reindex()
        source_id, retained = self.document_store.purge_document(document_id)
        cleanup_pending = bool(
            reindex is not None
            and any(
                str(details.get("status") or "") == "failed"
                for details in reindex.replication.values()
                if isinstance(details, dict)
            )
        )
        return KnowledgeDocumentPurgeResponse(
            document_id=document_id,
            source_id=source_id,
            retained_object_uris=retained,
            reindex=reindex,
            replica_cleanup_pending=cleanup_pending,
        )

    def preview_object_garbage_collection(
        self,
        *,
        minimum_age_seconds: int = 86400,
    ) -> KnowledgeObjectGarbageCollectionPreview:
        """Find unreferenced immutable objects without mutating storage.

        The grace period protects objects written by an in-flight ingestion before
        its lifecycle rows have committed. SQL document versions and runtime
        catalog metadata are both treated as authoritative references.
        """

        stored_objects = self.object_store.list_objects()
        referenced = set(self.document_store.referenced_object_uris())
        referenced_raw_hashes: set[str] = set()
        for entry in self.catalog_store.list_catalog(statuses=tuple(KnowledgeStatus), include_expired=True):
            source = entry.source
            if source.uri and source.uri.startswith(("cas://", "s3://")):
                referenced.add(source.uri)
            for key in ("original_object_uri", "extracted_markdown_uri"):
                uri = str(source.metadata.get(key) or "")
                if uri.startswith(("cas://", "s3://")):
                    referenced.add(uri)
            digest = str(source.metadata.get("original_object_sha256") or "").lower()
            if len(digest) == 64 and all(char in "0123456789abcdef" for char in digest):
                referenced_raw_hashes.add(digest)
        for item in stored_objects:
            if item.namespace == "raw" and item.sha256 in referenced_raw_hashes:
                referenced.add(item.uri)

        cutoff = utc_now() - timedelta(seconds=max(0, minimum_age_seconds))
        candidates = tuple(
            KnowledgeObjectGarbageCandidate(
                uri=item.uri,
                namespace=item.namespace,
                sha256=item.sha256,
                byte_size=item.byte_size,
                last_modified=item.last_modified,
            )
            for item in stored_objects
            if item.uri not in referenced and item.last_modified <= cutoff
        )
        return KnowledgeObjectGarbageCollectionPreview(
            scanned_object_count=len(stored_objects),
            referenced_object_count=sum(1 for item in stored_objects if item.uri in referenced),
            candidate_count=len(candidates),
            candidate_bytes=sum(item.byte_size for item in candidates),
            minimum_age_seconds=max(0, minimum_age_seconds),
            candidates=candidates,
        )

    def collect_object_garbage(
        self,
        request: KnowledgeObjectGarbageCollectionRequest,
    ) -> KnowledgeObjectGarbageCollectionResponse:
        if request.confirmation != "DELETE UNUSED OBJECTS":
            raise ValueError("object cleanup confirmation must be DELETE UNUSED OBJECTS")
        preview = self.preview_object_garbage_collection(minimum_age_seconds=request.minimum_age_seconds)
        eligible = {item.uri: item for item in preview.candidates}
        requested = tuple(dict.fromkeys(request.object_uris))
        deleted: list[str] = []
        deleted_bytes = 0
        skipped: list[str] = []
        for uri in requested:
            candidate = eligible.get(uri)
            if candidate is None:
                skipped.append(uri)
                continue
            self.object_store.delete(uri)
            deleted.append(uri)
            deleted_bytes += candidate.byte_size
        return KnowledgeObjectGarbageCollectionResponse(
            deleted_object_uris=tuple(deleted),
            deleted_bytes=deleted_bytes,
            skipped_object_uris=tuple(skipped),
            preview=preview,
        )

    def remove_orphan_catalog_source(
        self,
        source_id: str,
        request: KnowledgeDocumentPurgeRequest,
    ) -> KnowledgeDocumentPurgeResponse:
        if request.confirmation != source_id:
            raise ValueError("purge confirmation must match the source id")
        if any(document.source_id == source_id for document in self.list_documents().documents):
            raise ValueError("managed document sources must be purged through the document endpoint")
        source, reindex = self.catalog_store.remove_managed_source(source_id)
        cleanup_pending = any(
            str(details.get("status") or "") == "failed"
            for details in reindex.replication.values()
            if isinstance(details, dict)
        )
        return KnowledgeDocumentPurgeResponse(
            document_id=source.source_id,
            source_id=source.source_id,
            reindex=reindex,
            replica_cleanup_pending=cleanup_pending,
        )

    def _catalog_raw_object_uri(self, source: KnowledgeSource) -> str | None:
        if source.uri and source.uri.startswith(("cas://", "s3://")):
            return source.uri
        digest = str(source.metadata.get("original_object_sha256") or "")
        if len(digest) == 64:
            candidate = f"cas://raw/sha256/{digest}"
            if self.object_store.exists(candidate):
                return candidate
        return None

    def rollback(
        self,
        document_id: str,
        request: KnowledgeDocumentRollbackRequest,
        *,
        defer_reindex: bool = False,
    ) -> KnowledgeDocumentMutationResponse:
        document = self.document_store.get_document(document_id)
        previous = self.document_store.get_version(document_id, request.version)
        object_ref = KnowledgeObjectRef(
            uri=previous.object_uri,
            sha256=previous.object_sha256,
            byte_size=previous.byte_size,
            content_type=previous.content_type,
        )
        version, job = self.document_store.create_version(
            document_id=document.document_id,
            source_id=document.source_id,
            title=document.title,
            original_filename=previous.original_filename,
            content_type=previous.content_type,
            object_ref=object_ref,
            source_type=document.source_type,
            trust_level=document.trust_level,
            tags=document.tags,
            actor_id=request.actor_id,
            metadata={
                **document.metadata,
                "rollback_from_version": request.version,
                "rollback_reason": request.reason or "",
            },
        )
        return self._process(
            document=self.document_store.get_document(document_id),
            version=version,
            job_id=job.job_id,
            actor_id=request.actor_id,
            defer_reindex=defer_reindex,
        )

    def set_status(
        self,
        document_id: str,
        request: KnowledgeDocumentStatusUpdateRequest,
        *,
        defer_reindex: bool = False,
    ) -> KnowledgeDocumentRecord:
        document = self.document_store.get_document(document_id)
        source_status = KnowledgeStatus.ACTIVE if request.status == "active" else KnowledgeStatus.DISABLED
        self.catalog_store.update_source_status(
            document.source_id,
            KnowledgeSourceStatusUpdateRequest(
                actor_id=request.actor_id,
                status=source_status,
                reason=request.reason,
            ),
            defer_reindex=defer_reindex,
        )
        return self.document_store.set_document_status(
            document_id,
            KnowledgeDocumentStatus.ACTIVE if request.status == "active" else KnowledgeDocumentStatus.DISABLED,
            actor_id=request.actor_id,
            reason=request.reason,
        )

    def list_documents(self, *, limit: int | None = None, offset: int = 0) -> KnowledgeDocumentListResponse:
        return self.document_store.list_documents(limit=limit, offset=offset)

    def detail(self, document_id: str) -> KnowledgeDocumentDetailResponse:
        return self.document_store.detail(document_id)

    def preview(self, document_id: str, version: int | None = None) -> KnowledgeDocumentPreviewResponse:
        document = self.document_store.get_document(document_id)
        record = self.document_store.get_version(document_id, version or document.latest_version)
        if not record.extracted_markdown_uri:
            raise FileNotFoundError(f"knowledge document {document_id}@{record.version} has no parsed Markdown")
        markdown = self.object_store.read_bytes(record.extracted_markdown_uri).decode("utf-8")
        return KnowledgeDocumentPreviewResponse(
            document_id=document_id,
            version=record.version,
            markdown=markdown,
            parser=record.parser,
            warnings=record.warnings,
        )

    def raw_content(self, document_id: str, version: int | None = None) -> tuple[KnowledgeDocumentVersionRecord, bytes]:
        document = self.document_store.get_document(document_id)
        record = self.document_store.get_version(document_id, version or document.latest_version)
        return record, self.object_store.read_bytes(record.object_uri)

    def recover_pending_jobs(self, *, limit: int = 20) -> tuple[KnowledgeDocumentMutationResponse, ...]:
        """Resume durable queued/running ingestion jobs after process restart."""

        recovered: list[KnowledgeDocumentMutationResponse] = []
        for job in self.document_store.recoverable_jobs(limit=limit):
            document = self.document_store.get_document(job.document_id)
            version = self.document_store.get_version(job.document_id, job.version)
            if version.status in {
                KnowledgeDocumentStatus.ACTIVE,
                KnowledgeDocumentStatus.DEGRADED,
                KnowledgeDocumentStatus.DRAFT,
                KnowledgeDocumentStatus.DISABLED,
                KnowledgeDocumentStatus.SUPERSEDED,
            }:
                continue
            recovered.append(
                self._process(
                    document=document,
                    version=version,
                    job_id=job.job_id,
                    actor_id="knowledge_ingestion_recovery",
                    retry=True,
                    defer_reindex=True,
                )
            )
        if recovered:
            # One generation rebuild for the whole recovered batch instead of
            # N full reindexes (one per document).  The last response carries
            # the authoritative replication result.
            final_reindex = self.catalog_store.reindex()
            last = recovered[-1]
            recovered[-1] = last.model_copy(update={"reindex": final_reindex})
        return tuple(recovered)

    def _process(
        self,
        *,
        document: KnowledgeDocumentRecord,
        version: KnowledgeDocumentVersionRecord,
        job_id: str,
        actor_id: str,
        retry: bool = False,
        defer_reindex: bool = False,
    ) -> KnowledgeDocumentMutationResponse:
        try:
            self.document_store.update_job(
                job_id,
                stage=KnowledgeIngestionStage.EXTRACTING,
                status=KnowledgeIngestionJobStatus.RUNNING,
                increment_attempt=True,
                metadata={"retry": retry},
            )
            self.document_store.update_version(
                document.document_id,
                version.version,
                status=KnowledgeDocumentStatus.EXTRACTING,
                index_status="extracting",
                values={"error_message": None},
            )
            raw = self.object_store.read_bytes(version.object_uri)
            parsed = self.parser.parse(raw, filename=version.original_filename, content_type=version.content_type)
            markdown_ref = self.object_store.put_bytes(
                parsed.markdown.encode("utf-8"),
                content_type="text/markdown; charset=utf-8",
                namespace="derived",
            )
            configured_source_status = KnowledgeStatus(
                str(document.metadata.get("source_status") or KnowledgeStatus.ACTIVE.value)
            )
            preserve_disabled = document.status is KnowledgeDocumentStatus.DISABLED
            source = KnowledgeSource(
                source_id=document.source_id,
                title=document.title,
                owner=str(document.metadata.get("owner") or "global"),
                source_type=document.source_type,
                # Reprocessing and rollback rebuild derived replicas but must
                # not silently undo the operator's document-level disable.
                status=KnowledgeStatus.DISABLED if preserve_disabled else configured_source_status,
                trust_level=document.trust_level,
                uri=str(document.metadata.get("source_uri") or version.object_uri),
                version=str(version.version),
                retrieved_at=_optional_datetime(document.metadata.get("retrieved_at")),
                ttl_seconds=_optional_int(document.metadata.get("ttl_seconds")),
                content_sha256=markdown_ref.sha256,
                summary=str(document.metadata.get("summary") or ""),
                tags=document.tags,
                applies_to=KnowledgeApplicability.model_validate(document.metadata.get("applies_to") or {}),
                knowledge_graph=KnowledgeGraphSpec.model_validate(document.metadata.get("knowledge_graph") or {}),
                metadata={
                    "document_id": document.document_id,
                    "document_version": version.version,
                    "original_filename": version.original_filename,
                    "original_object_uri": version.object_uri,
                    "original_object_sha256": version.object_sha256,
                    "extracted_markdown_uri": markdown_ref.uri,
                    "parser": parsed.parser,
                    "parser_version": parsed.parser_version or "",
                    "page_count": parsed.page_count,
                    "runtime_managed": True,
                    "last_updated_by": actor_id,
                    "etag": str(document.metadata.get("etag") or ""),
                    "last_modified": str(document.metadata.get("last_modified") or ""),
                    "stale_while_revalidate_seconds": int(
                        document.metadata.get("stale_while_revalidate_seconds") or 0
                    ),
                },
                created_at=document.created_at,
                updated_at=utc_now(),
            )
            chunks = chunk_knowledge_markdown(
                source,
                parsed.markdown,
                filename=version.original_filename,
                content_type=version.content_type,
                embedding_provider=self.catalog_store.embedding_provider,
            )
            self.document_store.update_job(
                job_id,
                stage=KnowledgeIngestionStage.CHUNKING,
                status=KnowledgeIngestionJobStatus.RUNNING,
                metadata={"chunk_count": len(chunks)},
            )
            graph_extraction: dict[str, Any] = {"status": "disabled", "candidate_count": 0}
            if self.graph_extraction_runnable is not None and self.catalog_store.sql_store is not None:
                self.document_store.update_job(
                    job_id,
                    stage=KnowledgeIngestionStage.GRAPH_INDEXING,
                    status=KnowledgeIngestionJobStatus.RUNNING,
                )
                if len(chunks) > GRAPH_EXTRACTION_MAX_CHUNKS:
                    # Large corpora would otherwise trigger one LLM call per
                    # chunk.  Skipping the derived graph lane keeps ingestion
                    # fast and marks the lane explicitly instead of failing it.
                    graph_extraction = {
                        "status": "skipped_scale",
                        "candidate_count": 0,
                        "chunk_count": len(chunks),
                        "max_chunk_count": GRAPH_EXTRACTION_MAX_CHUNKS,
                        "model": self.graph_extraction_model,
                        "reason": "chunk count exceeds graph extraction quota; candidate extraction skipped",
                        "batch_size": GRAPH_EXTRACTION_BATCH_SIZE,
                    }
                else:
                    try:
                        extraction_failures: dict[str, str] = {}
                        graph_candidates = graph_candidate_records_for_chunks(
                            source,
                            chunks,
                            runnable=self.graph_extraction_runnable,
                            model_name=self.graph_extraction_model or "configured-knowledge-role",
                            max_workers=2,
                            batch_size=GRAPH_EXTRACTION_BATCH_SIZE,
                            failures=extraction_failures,
                        )
                        self.catalog_store.sql_store.replace_graph_candidates(
                            source.source_id,
                            source.version,
                            graph_candidates,
                            replace_all_versions=True,
                        )
                        if graph_candidates:
                            extraction_status = "synced" if not extraction_failures else "partial"
                        elif extraction_failures:
                            extraction_status = "failed"
                        else:
                            extraction_status = "synced"
                        graph_extraction = {
                            "status": extraction_status,
                            "candidate_count": len(graph_candidates),
                            "confirmed_count": sum(1 for item in graph_candidates if item.status.value == "confirmed"),
                            "review_count": sum(1 for item in graph_candidates if item.status.value == "candidate"),
                            "rejected_count": sum(1 for item in graph_candidates if item.status.value == "rejected"),
                            "model": self.graph_extraction_model,
                            "batch_size": GRAPH_EXTRACTION_BATCH_SIZE,
                            "failed_chunk_count": len(extraction_failures),
                            "failed_chunks": dict(list(extraction_failures.items())[:10]),
                        }
                    except Exception as exc:  # noqa: BLE001 - graph is a rebuildable derived lane.
                        graph_extraction = {
                            "status": "failed",
                            "candidate_count": 0,
                            "model": self.graph_extraction_model,
                            "error_type": type(exc).__name__,
                            "message": str(exc)[:500],
                        }
            self.document_store.update_version(
                document.document_id,
                version.version,
                status=KnowledgeDocumentStatus.INDEXING,
                index_status="indexing",
                values={
                    "extracted_markdown_uri": markdown_ref.uri,
                    "extracted_text_sha256": markdown_ref.sha256,
                    "parser": parsed.parser,
                    "parser_version": parsed.parser_version,
                    "page_count": parsed.page_count,
                    "chunk_count": len(chunks),
                    "warnings_json": list(parsed.warnings),
                    "metadata_json": {**version.metadata, **parsed.metadata},
                },
            )
            self.document_store.update_job(
                job_id,
                stage=KnowledgeIngestionStage.PUBLISHING,
                status=KnowledgeIngestionJobStatus.RUNNING,
            )
            entry, reindex = self.catalog_store.publish_ingested_source(
                source,
                parsed.markdown,
                defer_reindex=defer_reindex,
            )
            replication = (
                {
                    "deferred_reindex": {"status": "pending", "reason": "batch recovery will rebuild replicas once"},
                    # Keep the derived graph lane visible even when the
                    # synchronous reindex is deferred, otherwise extraction
                    # failures are silently lost from the job record.
                    "graph_candidate_extraction": graph_extraction,
                }
                if reindex is None
                else {**reindex.replication, "graph_candidate_extraction": graph_extraction}
            )
            degraded = any(
                str(details.get("status")) in {"failed", "partial"}
                for details in replication.values()
                if isinstance(details, dict)
            )
            self.document_store.update_version(
                document.document_id,
                version.version,
                values={
                    "extracted_markdown_path": entry.markdown_path,
                    "replication_json": replication,
                },
            )
            published = self.document_store.publish_version(
                document.document_id,
                version.version,
                degraded=degraded,
                replication=replication,
                actor_id=actor_id,
                published_status=_document_status_for_source(configured_source_status, degraded=degraded),
                document_status_override=(
                    KnowledgeDocumentStatus.DISABLED if preserve_disabled else None
                ),
            )
            job = self.document_store.update_job(
                job_id,
                stage=KnowledgeIngestionStage.COMPLETED,
                status=(KnowledgeIngestionJobStatus.DEGRADED if degraded else KnowledgeIngestionJobStatus.SUCCEEDED),
                metadata={
                    "index_id": reindex.index_id if reindex is not None else "",
                    "replication": replication,
                },
            )
            return KnowledgeDocumentMutationResponse(
                document=published,
                version=self.document_store.get_version(document.document_id, version.version),
                job=job,
                reindex=reindex,
            )
        except Exception as exc:
            self.document_store.fail_version(document.document_id, version.version, exc)
            job = self.document_store.update_job(
                job_id,
                stage=KnowledgeIngestionStage.COMPLETED,
                status=KnowledgeIngestionJobStatus.FAILED,
                error=exc,
            )
            failed_document = self.document_store.get_document(document.document_id)
            return KnowledgeDocumentMutationResponse(
                document=failed_document,
                version=self.document_store.get_version(document.document_id, version.version),
                job=job,
                reindex=None,
            )


def _stable_slug(value: str) -> str:
    normalized = re.sub(r"[^a-z0-9_.:-]+", "-", value.strip().lower()).strip("-._:")
    if len(normalized) < 2:
        normalized = f"document-{normalized or 'knowledge'}"
    return normalized[:160]


def _optional_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and value:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    return None


def _optional_int(value: Any) -> int | None:
    if value in (None, ""):
        return None
    return int(value)


def _document_status_for_source(source_status: KnowledgeStatus, *, degraded: bool) -> KnowledgeDocumentStatus:
    if source_status is KnowledgeStatus.DRAFT:
        return KnowledgeDocumentStatus.DRAFT
    if source_status is not KnowledgeStatus.ACTIVE:
        return KnowledgeDocumentStatus.DISABLED
    return KnowledgeDocumentStatus.DEGRADED if degraded else KnowledgeDocumentStatus.ACTIVE
