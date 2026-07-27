from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from datetime import datetime

from .catalog import KnowledgeCatalogStore
from .chunking import chunk_knowledge_markdown
from .document_parser import KnowledgeDocumentParser
from .document_store import KnowledgeDocumentSqlStore
from .graph import GraphExtractionRunnable, graph_candidate_records_for_chunks
from .models import (
    KnowledgeApplicability,
    KnowledgeDocumentDetailResponse,
    KnowledgeDocumentListResponse,
    KnowledgeDocumentMutationResponse,
    KnowledgeDocumentPreviewResponse,
    KnowledgeDocumentRecord,
    KnowledgeDocumentRollbackRequest,
    KnowledgeDocumentStatus,
    KnowledgeDocumentStatusUpdateRequest,
    KnowledgeDocumentVersionRecord,
    KnowledgeGraphSpec,
    KnowledgeIngestionJobStatus,
    KnowledgeIngestionStage,
    KnowledgeSource,
    KnowledgeSourceStatusUpdateRequest,
    KnowledgeSourceType,
    KnowledgeStatus,
    KnowledgeTrustLevel,
    utc_now,
)
from .object_store import KnowledgeObjectRef, KnowledgeObjectStore


@dataclass(frozen=True, slots=True)
class KnowledgeDocumentUpload:
    data: bytes
    filename: str
    content_type: str
    actor_id: str = "operator"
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
                **(upload.metadata or {}),
            },
        )
        return self.document_store.get_document(document_id), version, job.job_id

    def retry(self, document_id: str, *, version: int | None, actor_id: str) -> KnowledgeDocumentMutationResponse:
        document = self.document_store.get_document(document_id)
        target_version = version or document.latest_version
        record = self.document_store.get_version(document_id, target_version)
        job = self.document_store.latest_job(document_id, target_version)
        if record.status not in {KnowledgeDocumentStatus.FAILED, KnowledgeDocumentStatus.DEGRADED}:
            raise ValueError("only failed or degraded document versions can be retried")
        return self._process(document=document, version=record, job_id=job.job_id, actor_id=actor_id, retry=True)

    def rollback(self, document_id: str, request: KnowledgeDocumentRollbackRequest) -> KnowledgeDocumentMutationResponse:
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
        )

    def set_status(self, document_id: str, request: KnowledgeDocumentStatusUpdateRequest) -> KnowledgeDocumentRecord:
        document = self.document_store.get_document(document_id)
        source_status = KnowledgeStatus.ACTIVE if request.status == "active" else KnowledgeStatus.DISABLED
        self.catalog_store.update_source_status(
            document.source_id,
            KnowledgeSourceStatusUpdateRequest(
                actor_id=request.actor_id,
                status=source_status,
                reason=request.reason,
            ),
        )
        return self.document_store.set_document_status(
            document_id,
            KnowledgeDocumentStatus.ACTIVE if request.status == "active" else KnowledgeDocumentStatus.DISABLED,
            actor_id=request.actor_id,
            reason=request.reason,
        )

    def list_documents(self) -> KnowledgeDocumentListResponse:
        return self.document_store.list_documents()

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
                )
            )
        return tuple(recovered)

    def _process(
        self,
        *,
        document: KnowledgeDocumentRecord,
        version: KnowledgeDocumentVersionRecord,
        job_id: str,
        actor_id: str,
        retry: bool = False,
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
            source = KnowledgeSource(
                source_id=document.source_id,
                title=document.title,
                source_type=document.source_type,
                status=KnowledgeStatus(str(document.metadata.get("source_status") or KnowledgeStatus.ACTIVE.value)),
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
                    "original_object_sha256": version.object_sha256,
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
                try:
                    graph_candidates = graph_candidate_records_for_chunks(
                        source,
                        chunks,
                        runnable=self.graph_extraction_runnable,
                        model_name=self.graph_extraction_model or "configured-knowledge-role",
                    )
                    self.catalog_store.sql_store.replace_graph_candidates(
                        source.source_id,
                        source.version,
                        graph_candidates,
                    )
                    graph_extraction = {
                        "status": "synced",
                        "candidate_count": len(graph_candidates),
                        "confirmed_count": sum(1 for item in graph_candidates if item.status.value == "confirmed"),
                        "review_count": sum(1 for item in graph_candidates if item.status.value == "candidate"),
                        "rejected_count": sum(1 for item in graph_candidates if item.status.value == "rejected"),
                        "model": self.graph_extraction_model,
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
            entry, reindex = self.catalog_store.publish_ingested_source(source, parsed.markdown)
            replication = {**reindex.replication, "graph_candidate_extraction": graph_extraction}
            degraded = any(
                str(details.get("status")) == "failed"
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
                published_status=_document_status_for_source(source.status, degraded=degraded),
            )
            job = self.document_store.update_job(
                job_id,
                stage=KnowledgeIngestionStage.COMPLETED,
                status=(KnowledgeIngestionJobStatus.DEGRADED if degraded else KnowledgeIngestionJobStatus.SUCCEEDED),
                metadata={"index_id": reindex.index_id or "", "replication": replication},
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
