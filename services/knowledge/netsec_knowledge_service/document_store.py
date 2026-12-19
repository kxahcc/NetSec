from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import and_, delete, func, insert, select, update
from sqlalchemy.engine import Engine

from .models import (
    KnowledgeDocumentDetailResponse,
    KnowledgeDocumentListResponse,
    KnowledgeDocumentRecord,
    KnowledgeDocumentStatus,
    KnowledgeDocumentVersionRecord,
    KnowledgeIngestionJobRecord,
    KnowledgeIngestionJobStatus,
    KnowledgeIngestionStage,
    KnowledgeSourceType,
    KnowledgeTrustLevel,
)
from .object_store import KnowledgeObjectRef
from .sql_schema import (
    initialize_knowledge_schema,
    knowledge_document_versions,
    knowledge_documents,
    knowledge_graph_candidates,
    knowledge_ingestion_jobs,
    knowledge_outbox,
)


# A crashed/restarted daemon leaves RUNNING jobs behind.  Without bounds, every
# restart retries them forever and a single stuck job blocks the whole queue.
# RUNNING jobs are only recoverable after they go stale, and each job gets a
# finite number of recovery attempts before it is left for the operator.
MAX_RECOVERABLE_JOB_ATTEMPTS = 8
RECOVERABLE_RUNNING_STALE_SECONDS = 600


class KnowledgeDocumentSqlStore:
    """Transactional lifecycle store for raw document aggregates and versions."""

    def __init__(self, engine: Engine) -> None:
        self.engine = initialize_knowledge_schema(engine)

    def referenced_object_uris(self) -> tuple[str, ...]:
        """Return every immutable object still referenced by document lifecycle state."""

        with self.engine.begin() as conn:
            rows = conn.execute(
                select(
                    knowledge_document_versions.c.object_uri,
                    knowledge_document_versions.c.extracted_markdown_uri,
                )
            ).mappings()
            return tuple(
                dict.fromkeys(
                    str(uri)
                    for row in rows
                    for uri in (row["object_uri"], row["extracted_markdown_uri"])
                    if uri
                )
            )

    def create_version(
        self,
        *,
        document_id: str,
        source_id: str,
        title: str,
        original_filename: str,
        content_type: str,
        object_ref: KnowledgeObjectRef,
        source_type: KnowledgeSourceType,
        trust_level: KnowledgeTrustLevel,
        tags: tuple[str, ...],
        actor_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> tuple[KnowledgeDocumentVersionRecord, KnowledgeIngestionJobRecord]:
        now = _utc_now()
        with self.engine.begin() as conn:
            existing = conn.execute(
                select(knowledge_documents)
                .where(knowledge_documents.c.document_id == document_id)
                .with_for_update()
            ).mappings().one_or_none()
            if existing is None:
                version = 1
                conn.execute(
                    insert(knowledge_documents).values(
                        document_id=document_id,
                        source_id=source_id,
                        title=title,
                        status=KnowledgeDocumentStatus.UPLOADED.value,
                        active_version=None,
                        latest_version=version,
                        source_type=source_type.value,
                        trust_level=trust_level.value,
                        tags_json=list(tags),
                        metadata_json={"created_by": actor_id, **(metadata or {})},
                        created_at=now,
                        updated_at=now,
                    )
                )
            else:
                if str(existing["source_id"]) != source_id:
                    raise ValueError(f"document {document_id} is already bound to source {existing['source_id']}")
                version = int(existing["latest_version"]) + 1
                conn.execute(
                    update(knowledge_documents)
                    .where(knowledge_documents.c.document_id == document_id)
                    .values(
                        title=title,
                        latest_version=version,
                        source_type=source_type.value,
                        trust_level=trust_level.value,
                        tags_json=list(tags),
                        metadata_json={**dict(existing["metadata_json"] or {}), "last_updated_by": actor_id, **(metadata or {})},
                        updated_at=now,
                    )
                )
            conn.execute(
                insert(knowledge_document_versions).values(
                    document_id=document_id,
                    version=version,
                    status=KnowledgeDocumentStatus.UPLOADED.value,
                    index_status="pending",
                    original_filename=original_filename,
                    content_type=content_type,
                    byte_size=object_ref.byte_size,
                    object_uri=object_ref.uri,
                    object_sha256=object_ref.sha256,
                    source_id=source_id,
                    source_version=str(version),
                    extracted_markdown_path=None,
                    extracted_markdown_uri=None,
                    extracted_text_sha256=None,
                    parser=None,
                    parser_version=None,
                    page_count=0,
                    chunk_count=0,
                    warnings_json=[],
                    replication_json={},
                    error_message=None,
                    metadata_json={"uploaded_by": actor_id, **(metadata or {})},
                    published_at=None,
                    superseded_at=None,
                    created_at=now,
                    updated_at=now,
                )
            )
            job_id = f"knowledge-ingest-{uuid4().hex}"
            conn.execute(
                insert(knowledge_ingestion_jobs).values(
                    job_id=job_id,
                    document_id=document_id,
                    version=version,
                    stage=KnowledgeIngestionStage.STORED.value,
                    status=KnowledgeIngestionJobStatus.QUEUED.value,
                    attempts=0,
                    error_type=None,
                    error_message=None,
                    metadata_json={"actor_id": actor_id},
                    created_at=now,
                    updated_at=now,
                    completed_at=None,
                )
            )
            self._append_outbox(
                conn,
                aggregate_id=document_id,
                event_type="knowledge.document.version_uploaded",
                payload={"document_id": document_id, "version": version, "object_sha256": object_ref.sha256},
                now=now,
            )
        return self.get_version(document_id, version), self.get_job(job_id)

    def update_version(
        self,
        document_id: str,
        version: int,
        *,
        status: KnowledgeDocumentStatus | None = None,
        index_status: str | None = None,
        values: dict[str, Any] | None = None,
    ) -> KnowledgeDocumentVersionRecord:
        changes = dict(values or {})
        if status is not None:
            changes["status"] = status.value
        if index_status is not None:
            changes["index_status"] = index_status
        changes["updated_at"] = _utc_now()
        with self.engine.begin() as conn:
            result = conn.execute(
                update(knowledge_document_versions)
                .where(
                    knowledge_document_versions.c.document_id == document_id,
                    knowledge_document_versions.c.version == version,
                )
                .values(**changes)
            )
            if result.rowcount != 1:
                raise FileNotFoundError(f"unknown knowledge document version {document_id}@{version}")
        return self.get_version(document_id, version)

    def update_job(
        self,
        job_id: str,
        *,
        stage: KnowledgeIngestionStage,
        status: KnowledgeIngestionJobStatus,
        error: Exception | None = None,
        metadata: dict[str, Any] | None = None,
        increment_attempt: bool = False,
    ) -> KnowledgeIngestionJobRecord:
        now = _utc_now()
        with self.engine.begin() as conn:
            row = conn.execute(
                select(knowledge_ingestion_jobs).where(knowledge_ingestion_jobs.c.job_id == job_id)
            ).mappings().one_or_none()
            if row is None:
                raise FileNotFoundError(f"unknown knowledge ingestion job {job_id}")
            conn.execute(
                update(knowledge_ingestion_jobs)
                .where(knowledge_ingestion_jobs.c.job_id == job_id)
                .values(
                    stage=stage.value,
                    status=status.value,
                    attempts=int(row["attempts"]) + (1 if increment_attempt else 0),
                    error_type=type(error).__name__ if error else None,
                    error_message=str(error)[:2000] if error else None,
                    metadata_json={**dict(row["metadata_json"] or {}), **(metadata or {})},
                    updated_at=now,
                    completed_at=(
                        now
                        if status in {
                            KnowledgeIngestionJobStatus.SUCCEEDED,
                            KnowledgeIngestionJobStatus.DEGRADED,
                            KnowledgeIngestionJobStatus.FAILED,
                        }
                        else None
                    ),
                )
            )
        return self.get_job(job_id)

    def create_retry_job(self, document_id: str, version: int, *, actor_id: str) -> KnowledgeIngestionJobRecord:
        """Create a separate retry attempt so failed job history stays auditable."""

        self.get_version(document_id, version)
        now = _utc_now()
        job_id = f"knowledge-ingest-{uuid4().hex}"
        with self.engine.begin() as conn:
            conn.execute(
                insert(knowledge_ingestion_jobs).values(
                    job_id=job_id,
                    document_id=document_id,
                    version=version,
                    stage=KnowledgeIngestionStage.STORED.value,
                    status=KnowledgeIngestionJobStatus.QUEUED.value,
                    attempts=0,
                    error_type=None,
                    error_message=None,
                    metadata_json={"actor_id": actor_id, "retry": True},
                    created_at=now,
                    updated_at=now,
                    completed_at=None,
                )
            )
        return self.get_job(job_id)

    def publish_version(
        self,
        document_id: str,
        version: int,
        *,
        degraded: bool,
        replication: dict[str, dict[str, Any]],
        actor_id: str,
        published_status: KnowledgeDocumentStatus | None = None,
        document_status_override: KnowledgeDocumentStatus | None = None,
    ) -> KnowledgeDocumentRecord:
        now = _utc_now()
        version_status = published_status or (
            KnowledgeDocumentStatus.DEGRADED if degraded else KnowledgeDocumentStatus.ACTIVE
        )
        document_status = document_status_override or version_status
        with self.engine.begin() as conn:
            document = conn.execute(
                select(knowledge_documents)
                .where(knowledge_documents.c.document_id == document_id)
                .with_for_update()
            ).mappings().one_or_none()
            if document is None:
                raise FileNotFoundError(f"unknown knowledge document {document_id}")
            previous_version = document["active_version"]
            if previous_version and int(previous_version) != version:
                conn.execute(
                    update(knowledge_document_versions)
                    .where(
                        knowledge_document_versions.c.document_id == document_id,
                        knowledge_document_versions.c.version == int(previous_version),
                    )
                    .values(status=KnowledgeDocumentStatus.SUPERSEDED.value, superseded_at=now, updated_at=now)
                )
            conn.execute(
                update(knowledge_document_versions)
                .where(
                    knowledge_document_versions.c.document_id == document_id,
                    knowledge_document_versions.c.version == version,
                )
                .values(
                    status=version_status.value,
                    index_status="degraded" if degraded else "ready",
                    replication_json=replication,
                    error_message=None,
                    published_at=now,
                    superseded_at=None,
                    updated_at=now,
                )
            )
            conn.execute(
                update(knowledge_documents)
                .where(knowledge_documents.c.document_id == document_id)
                .values(
                    status=document_status.value,
                    active_version=version,
                    metadata_json={**dict(document["metadata_json"] or {}), "last_published_by": actor_id},
                    updated_at=now,
                )
            )
            self._append_outbox(
                conn,
                aggregate_id=document_id,
                event_type="knowledge.document.version_published",
                payload={
                    "document_id": document_id,
                    "version": version,
                    "degraded": degraded,
                    "version_status": version_status.value,
                    "document_status": document_status.value,
                },
                now=now,
            )
        return self.get_document(document_id)

    def fail_version(self, document_id: str, version: int, error: Exception) -> KnowledgeDocumentRecord:
        now = _utc_now()
        with self.engine.begin() as conn:
            document = conn.execute(
                select(knowledge_documents).where(knowledge_documents.c.document_id == document_id)
            ).mappings().one_or_none()
            if document is None:
                raise FileNotFoundError(f"unknown knowledge document {document_id}")
            conn.execute(
                update(knowledge_document_versions)
                .where(
                    knowledge_document_versions.c.document_id == document_id,
                    knowledge_document_versions.c.version == version,
                )
                .values(
                    status=KnowledgeDocumentStatus.FAILED.value,
                    index_status="failed",
                    error_message=str(error)[:2000],
                    updated_at=now,
                )
            )
            if document["active_version"] is None:
                conn.execute(
                    update(knowledge_documents)
                    .where(knowledge_documents.c.document_id == document_id)
                    .values(status=KnowledgeDocumentStatus.FAILED.value, updated_at=now)
                )
            self._append_outbox(
                conn,
                aggregate_id=document_id,
                event_type="knowledge.document.version_failed",
                payload={
                    "document_id": document_id,
                    "version": version,
                    "error_type": type(error).__name__,
                    "message": str(error)[:500],
                },
                now=now,
            )
        return self.get_document(document_id)

    def set_document_status(self, document_id: str, status: KnowledgeDocumentStatus, *, actor_id: str, reason: str | None) -> KnowledgeDocumentRecord:
        if status not in {KnowledgeDocumentStatus.ACTIVE, KnowledgeDocumentStatus.DISABLED}:
            raise ValueError("document status mutation supports active or disabled")
        now = _utc_now()
        with self.engine.begin() as conn:
            row = conn.execute(
                select(knowledge_documents).where(knowledge_documents.c.document_id == document_id)
            ).mappings().one_or_none()
            if row is None:
                raise FileNotFoundError(f"unknown knowledge document {document_id}")
            if status is KnowledgeDocumentStatus.ACTIVE and row["active_version"] is None:
                raise ValueError("document has no published version to activate")
            conn.execute(
                update(knowledge_documents)
                .where(knowledge_documents.c.document_id == document_id)
                .values(
                    status=status.value,
                    metadata_json={
                        **dict(row["metadata_json"] or {}),
                        "last_status_updated_by": actor_id,
                        "last_status_reason": reason or "",
                    },
                    updated_at=now,
                )
            )
        return self.get_document(document_id)

    def reconcile_successful_projection(
        self,
        *,
        index_id: str,
        source_ids: tuple[str, ...],
        replication: dict[str, dict[str, Any]],
        projection_statuses: dict[str, str],
        actor_id: str,
        reason: str | None,
    ) -> int:
        """Promote repaired active versions without rewriting ingestion-job history."""

        if not source_ids:
            return 0
        now = _utc_now()
        version_join = knowledge_documents.join(
            knowledge_document_versions,
            and_(
                knowledge_document_versions.c.document_id == knowledge_documents.c.document_id,
                knowledge_document_versions.c.version == knowledge_documents.c.active_version,
            ),
        )
        with self.engine.begin() as conn:
            rows = tuple(
                conn.execute(
                    select(
                        knowledge_documents.c.document_id,
                        knowledge_documents.c.source_id,
                        knowledge_documents.c.active_version,
                        knowledge_documents.c.metadata_json.label("document_metadata"),
                        knowledge_document_versions.c.metadata_json.label("version_metadata"),
                        knowledge_document_versions.c.replication_json.label("version_replication"),
                    )
                    .select_from(version_join)
                    .where(
                        knowledge_documents.c.source_id.in_(source_ids),
                        knowledge_documents.c.status == KnowledgeDocumentStatus.DEGRADED.value,
                        knowledge_document_versions.c.status == KnowledgeDocumentStatus.DEGRADED.value,
                    )
                    .with_for_update()
                ).mappings()
            )
            for row in rows:
                reconciliation = {
                    "index_id": index_id,
                    "actor_id": actor_id,
                    "reason": reason or "",
                    "projection_statuses": projection_statuses,
                    "reconciled_at": now.isoformat(),
                }
                conn.execute(
                    update(knowledge_document_versions)
                    .where(
                        knowledge_document_versions.c.document_id == row["document_id"],
                        knowledge_document_versions.c.version == int(row["active_version"]),
                    )
                    .values(
                        status=KnowledgeDocumentStatus.ACTIVE.value,
                        index_status="ready",
                        replication_json={**dict(row["version_replication"] or {}), **replication},
                        error_message=None,
                        metadata_json={
                            **dict(row["version_metadata"] or {}),
                            "last_projection_reconciliation": reconciliation,
                        },
                        updated_at=now,
                    )
                )
                conn.execute(
                    update(knowledge_documents)
                    .where(knowledge_documents.c.document_id == row["document_id"])
                    .values(
                        status=KnowledgeDocumentStatus.ACTIVE.value,
                        metadata_json={
                            **dict(row["document_metadata"] or {}),
                            "last_projection_reconciliation": reconciliation,
                        },
                        updated_at=now,
                    )
                )
                self._append_outbox(
                    conn,
                    aggregate_id=str(row["document_id"]),
                    event_type="knowledge.document.projection_reconciled",
                    payload={
                        "document_id": str(row["document_id"]),
                        "source_id": str(row["source_id"]),
                        "version": int(row["active_version"]),
                        **reconciliation,
                    },
                    now=now,
                )
        return len(rows)

    def get_document(self, document_id: str) -> KnowledgeDocumentRecord:
        with self.engine.begin() as conn:
            row = conn.execute(
                select(knowledge_documents).where(knowledge_documents.c.document_id == document_id)
            ).mappings().one_or_none()
            if row is None:
                raise FileNotFoundError(f"unknown knowledge document {document_id}")
            latest = conn.execute(
                select(knowledge_document_versions).where(
                    knowledge_document_versions.c.document_id == document_id,
                    knowledge_document_versions.c.version == row["latest_version"],
                )
            ).mappings().one()
        return _document_record(row, latest)

    def get_version(self, document_id: str, version: int) -> KnowledgeDocumentVersionRecord:
        with self.engine.begin() as conn:
            row = conn.execute(
                select(knowledge_document_versions).where(
                    knowledge_document_versions.c.document_id == document_id,
                    knowledge_document_versions.c.version == version,
                )
            ).mappings().one_or_none()
        if row is None:
            raise FileNotFoundError(f"unknown knowledge document version {document_id}@{version}")
        return _version_record(row)

    def get_job(self, job_id: str) -> KnowledgeIngestionJobRecord:
        with self.engine.begin() as conn:
            row = conn.execute(
                select(knowledge_ingestion_jobs).where(knowledge_ingestion_jobs.c.job_id == job_id)
            ).mappings().one_or_none()
        if row is None:
            raise FileNotFoundError(f"unknown knowledge ingestion job {job_id}")
        return _job_record(row)

    def latest_job(self, document_id: str, version: int) -> KnowledgeIngestionJobRecord:
        with self.engine.begin() as conn:
            row = conn.execute(
                select(knowledge_ingestion_jobs)
                .where(
                    knowledge_ingestion_jobs.c.document_id == document_id,
                    knowledge_ingestion_jobs.c.version == version,
                )
                .order_by(knowledge_ingestion_jobs.c.created_at.desc())
                .limit(1)
            ).mappings().one_or_none()
        if row is None:
            raise FileNotFoundError(f"no ingestion job for {document_id}@{version}")
        return _job_record(row)

    def recoverable_jobs(self, *, limit: int = 20) -> tuple[KnowledgeIngestionJobRecord, ...]:
        now = datetime.now(timezone.utc)
        stale_cutoff = now - timedelta(seconds=RECOVERABLE_RUNNING_STALE_SECONDS)
        with self.engine.begin() as conn:
            rows = conn.execute(
                select(knowledge_ingestion_jobs)
                .where(
                    knowledge_ingestion_jobs.c.status.in_(
                        (
                            KnowledgeIngestionJobStatus.QUEUED.value,
                            KnowledgeIngestionJobStatus.RUNNING.value,
                        )
                    )
                )
                .order_by(knowledge_ingestion_jobs.c.updated_at, knowledge_ingestion_jobs.c.created_at)
                .limit(max(1, min(500, int(limit) * 4)))
            ).mappings()
            candidates = tuple(_job_record(row) for row in rows)
        filtered: list[KnowledgeIngestionJobRecord] = []
        for record in candidates:
            if record.attempts >= MAX_RECOVERABLE_JOB_ATTEMPTS:
                continue
            if record.status is KnowledgeIngestionJobStatus.RUNNING and record.updated_at > stale_cutoff:
                # A recent RUNNING job may belong to a live worker in another
                # process; do not double-process it.
                continue
            filtered.append(record)
            if len(filtered) >= max(1, min(500, int(limit))):
                break
        return tuple(filtered)

    def touch_document_metadata(
        self,
        document_id: str,
        *,
        actor_id: str,
        metadata: dict[str, Any],
        event_type: str = "knowledge.document.refresh_noop",
    ) -> tuple[KnowledgeDocumentRecord, KnowledgeDocumentVersionRecord, KnowledgeIngestionJobRecord]:
        """Record freshness/no-op state without creating a duplicate content version."""

        now = _utc_now()
        with self.engine.begin() as conn:
            document = conn.execute(
                select(knowledge_documents).where(knowledge_documents.c.document_id == document_id)
            ).mappings().one_or_none()
            if document is None:
                raise FileNotFoundError(f"unknown knowledge document {document_id}")
            latest_version = int(document["latest_version"])
            version = conn.execute(
                select(knowledge_document_versions).where(
                    knowledge_document_versions.c.document_id == document_id,
                    knowledge_document_versions.c.version == latest_version,
                )
            ).mappings().one()
            conn.execute(
                update(knowledge_documents)
                .where(knowledge_documents.c.document_id == document_id)
                .values(
                    metadata_json={
                        **dict(document["metadata_json"] or {}),
                        **metadata,
                        "last_refreshed_by": actor_id,
                    },
                    updated_at=now,
                )
            )
            conn.execute(
                update(knowledge_document_versions)
                .where(
                    knowledge_document_versions.c.document_id == document_id,
                    knowledge_document_versions.c.version == latest_version,
                )
                .values(
                    metadata_json={**dict(version["metadata_json"] or {}), **metadata},
                    updated_at=now,
                )
            )
            self._append_outbox(
                conn,
                aggregate_id=document_id,
                event_type=event_type,
                payload={"document_id": document_id, "version": latest_version, **metadata},
                now=now,
            )
        return (
            self.get_document(document_id),
            self.get_version(document_id, latest_version),
            self.latest_job(document_id, latest_version),
        )

    def list_documents(self, *, limit: int | None = None, offset: int = 0) -> KnowledgeDocumentListResponse:
        with self.engine.begin() as conn:
            query = select(knowledge_documents).order_by(knowledge_documents.c.updated_at.desc())
            if limit is not None:
                query = query.limit(limit)
            query = query.offset(offset)
            document_rows = list(conn.execute(query).mappings())
            records: list[KnowledgeDocumentRecord] = []
            for row in document_rows:
                latest = conn.execute(
                    select(knowledge_document_versions).where(
                        knowledge_document_versions.c.document_id == row["document_id"],
                        knowledge_document_versions.c.version == row["latest_version"],
                    )
                ).mappings().one()
                records.append(_document_record(row, latest))
        return KnowledgeDocumentListResponse(documents=tuple(records))

    def detail(self, document_id: str) -> KnowledgeDocumentDetailResponse:
        document = self.get_document(document_id)
        with self.engine.begin() as conn:
            rows = conn.execute(
                select(knowledge_document_versions)
                .where(knowledge_document_versions.c.document_id == document_id)
                .order_by(knowledge_document_versions.c.version.desc())
            ).mappings()
            versions = tuple(_version_record(row) for row in rows)
            job_rows = conn.execute(
                select(knowledge_ingestion_jobs)
                .where(knowledge_ingestion_jobs.c.document_id == document_id)
                .order_by(knowledge_ingestion_jobs.c.created_at.desc())
            ).mappings()
            jobs = tuple(_job_record(row) for row in job_rows)
        return KnowledgeDocumentDetailResponse(document=document, versions=versions, jobs=jobs)

    def cleanup_failed_version(self, document_id: str, version: int) -> tuple[KnowledgeDocumentRecord, tuple[str, ...]]:
        """Remove one unpublished failed attempt without touching its immutable CAS objects."""

        now = _utc_now()
        with self.engine.begin() as conn:
            document = conn.execute(
                select(knowledge_documents)
                .where(knowledge_documents.c.document_id == document_id)
                .with_for_update()
            ).mappings().one_or_none()
            if document is None:
                raise FileNotFoundError(f"unknown knowledge document {document_id}")
            record = conn.execute(
                select(knowledge_document_versions).where(
                    knowledge_document_versions.c.document_id == document_id,
                    knowledge_document_versions.c.version == version,
                )
            ).mappings().one_or_none()
            if record is None:
                raise FileNotFoundError(f"unknown knowledge document version {document_id}@{version}")
            if str(record["status"]) != KnowledgeDocumentStatus.FAILED.value:
                raise ValueError("only failed document versions can be cleaned")
            if document["active_version"] is not None and int(document["active_version"]) == version:
                raise ValueError("the active document version cannot be cleaned")
            remaining_version = conn.execute(
                select(func.max(knowledge_document_versions.c.version)).where(
                    knowledge_document_versions.c.document_id == document_id,
                    knowledge_document_versions.c.version != version,
                )
            ).scalar_one_or_none()
            if remaining_version is None:
                raise ValueError("use document purge when the failed version is the only version")
            conn.execute(
                delete(knowledge_ingestion_jobs).where(
                    knowledge_ingestion_jobs.c.document_id == document_id,
                    knowledge_ingestion_jobs.c.version == version,
                )
            )
            conn.execute(
                delete(knowledge_graph_candidates).where(
                    knowledge_graph_candidates.c.source_id == str(document["source_id"]),
                    knowledge_graph_candidates.c.version == str(version),
                )
            )
            conn.execute(
                delete(knowledge_document_versions).where(
                    knowledge_document_versions.c.document_id == document_id,
                    knowledge_document_versions.c.version == version,
                )
            )
            active_status = None
            if document["active_version"] is not None:
                active_status = conn.execute(
                    select(knowledge_document_versions.c.status).where(
                        knowledge_document_versions.c.document_id == document_id,
                        knowledge_document_versions.c.version == int(document["active_version"]),
                    )
                ).scalar_one_or_none()
            next_status = (
                str(document["status"])
                if str(document["status"]) == KnowledgeDocumentStatus.DISABLED.value
                else str(active_status or document["status"])
            )
            conn.execute(
                update(knowledge_documents)
                .where(knowledge_documents.c.document_id == document_id)
                .values(latest_version=int(remaining_version), status=next_status, updated_at=now)
            )
            self._append_outbox(
                conn,
                aggregate_id=document_id,
                event_type="knowledge.document.failed_version_cleaned",
                payload={"document_id": document_id, "version": version},
                now=now,
            )
        retained = tuple(
            dict.fromkeys(
                str(uri)
                for uri in (record["object_uri"], record["extracted_markdown_uri"])
                if uri
            )
        )
        return self.get_document(document_id), retained

    def purge_document(self, document_id: str) -> tuple[str, tuple[str, ...]]:
        """Delete lifecycle metadata after its published projection was removed."""

        with self.engine.begin() as conn:
            document = conn.execute(
                select(knowledge_documents).where(knowledge_documents.c.document_id == document_id)
            ).mappings().one_or_none()
            if document is None:
                raise FileNotFoundError(f"unknown knowledge document {document_id}")
            versions = list(
                conn.execute(
                    select(
                        knowledge_document_versions.c.object_uri,
                        knowledge_document_versions.c.extracted_markdown_uri,
                    ).where(knowledge_document_versions.c.document_id == document_id)
                ).mappings()
            )
            source_id = str(document["source_id"])
            conn.execute(delete(knowledge_graph_candidates).where(knowledge_graph_candidates.c.source_id == source_id))
            conn.execute(delete(knowledge_ingestion_jobs).where(knowledge_ingestion_jobs.c.document_id == document_id))
            conn.execute(delete(knowledge_document_versions).where(knowledge_document_versions.c.document_id == document_id))
            conn.execute(delete(knowledge_outbox).where(knowledge_outbox.c.aggregate_id == document_id))
            conn.execute(delete(knowledge_documents).where(knowledge_documents.c.document_id == document_id))
        retained = tuple(
            dict.fromkeys(
                str(uri)
                for row in versions
                for uri in (row["object_uri"], row["extracted_markdown_uri"])
                if uri
            )
        )
        return source_id, retained

    def _append_outbox(self, conn: Any, *, aggregate_id: str, event_type: str, payload: dict[str, Any], now: datetime) -> None:
        conn.execute(
            insert(knowledge_outbox).values(
                event_id=f"knowledge-event-{uuid4().hex}",
                aggregate_type="knowledge_document",
                aggregate_id=aggregate_id,
                event_type=event_type,
                payload_json=payload,
                status="pending",
                attempts=0,
                available_at=now,
                created_at=now,
                processed_at=None,
                last_error=None,
            )
        )


def _document_record(row: Any, latest: Any) -> KnowledgeDocumentRecord:
    return KnowledgeDocumentRecord(
        document_id=str(row["document_id"]),
        source_id=str(row["source_id"]),
        title=str(row["title"]),
        status=KnowledgeDocumentStatus(str(row["status"])),
        active_version=int(row["active_version"]) if row["active_version"] is not None else None,
        latest_version=int(row["latest_version"]),
        source_type=KnowledgeSourceType(str(row["source_type"])),
        trust_level=KnowledgeTrustLevel(str(row["trust_level"])),
        tags=tuple(str(item) for item in (row["tags_json"] or [])),
        metadata=dict(row["metadata_json"] or {}),
        latest=_version_record(latest),
        created_at=_coerce_datetime(row["created_at"]),
        updated_at=_coerce_datetime(row["updated_at"]),
    )


def _version_record(row: Any) -> KnowledgeDocumentVersionRecord:
    return KnowledgeDocumentVersionRecord(
        document_id=str(row["document_id"]),
        version=int(row["version"]),
        status=KnowledgeDocumentStatus(str(row["status"])),
        index_status=str(row["index_status"]),
        original_filename=str(row["original_filename"]),
        content_type=str(row["content_type"]),
        byte_size=int(row["byte_size"]),
        object_uri=str(row["object_uri"]),
        object_sha256=str(row["object_sha256"]),
        source_id=str(row["source_id"]) if row["source_id"] else None,
        source_version=str(row["source_version"]) if row["source_version"] else None,
        extracted_markdown_path=str(row["extracted_markdown_path"]) if row["extracted_markdown_path"] else None,
        extracted_markdown_uri=str(row["extracted_markdown_uri"]) if row["extracted_markdown_uri"] else None,
        extracted_text_sha256=str(row["extracted_text_sha256"]) if row["extracted_text_sha256"] else None,
        parser=str(row["parser"]) if row["parser"] else None,
        parser_version=str(row["parser_version"]) if row["parser_version"] else None,
        page_count=int(row["page_count"] or 0),
        chunk_count=int(row["chunk_count"] or 0),
        warnings=tuple(str(item) for item in (row["warnings_json"] or [])),
        replication=dict(row["replication_json"] or {}),
        error_message=str(row["error_message"]) if row["error_message"] else None,
        metadata=dict(row["metadata_json"] or {}),
        published_at=_coerce_datetime(row["published_at"]) if row["published_at"] else None,
        superseded_at=_coerce_datetime(row["superseded_at"]) if row["superseded_at"] else None,
        created_at=_coerce_datetime(row["created_at"]),
        updated_at=_coerce_datetime(row["updated_at"]),
    )


def _job_record(row: Any) -> KnowledgeIngestionJobRecord:
    return KnowledgeIngestionJobRecord(
        job_id=str(row["job_id"]),
        document_id=str(row["document_id"]),
        version=int(row["version"]),
        stage=KnowledgeIngestionStage(str(row["stage"])),
        status=KnowledgeIngestionJobStatus(str(row["status"])),
        attempts=int(row["attempts"] or 0),
        error_type=str(row["error_type"]) if row["error_type"] else None,
        error_message=str(row["error_message"]) if row["error_message"] else None,
        metadata=dict(row["metadata_json"] or {}),
        created_at=_coerce_datetime(row["created_at"]),
        updated_at=_coerce_datetime(row["updated_at"]),
        completed_at=_coerce_datetime(row["completed_at"]) if row["completed_at"] else None,
    )


def _coerce_datetime(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)
