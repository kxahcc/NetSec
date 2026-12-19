from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

import httpx
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, urlparse
from fastapi import File, Form, Query, Request, UploadFile
from fastapi.responses import Response
from starlette.exceptions import HTTPException as StarletteHTTPException
from netsec_knowledge_service import (
    KnowledgeCatalogEntry,
    KnowledgeCatalogAdoptRequest,
    KnowledgeCatalogResponse,
    KnowledgeCatalogReconciliationResponse,
    KnowledgeChunkReadResponse,
    KnowledgeConditionalHttpFetcher,
    KnowledgeCitationVerificationRequest,
    KnowledgeCitationVerificationResponse,
    KnowledgeDocumentDetailResponse,
    KnowledgeDocumentListResponse,
    KnowledgeDocumentMutationResponse,
    KnowledgeDocumentPurgeRequest,
    KnowledgeDocumentPurgeResponse,
    KnowledgeDocumentPreviewResponse,
    KnowledgeDocumentRecord,
    KnowledgeDocumentRefreshControlRequest,
    KnowledgeDocumentRefreshResponse,
    KnowledgeDocumentMetadataResponse,
    KnowledgeDocumentRollbackRequest,
    KnowledgeDocumentReprocessRequest,
    KnowledgeDocumentStatusUpdateRequest,
    KnowledgeDocumentUpload,
    KnowledgeDocumentVersionCleanupResponse,
    KnowledgeObjectGarbageCollectionPreview,
    KnowledgeObjectGarbageCollectionRequest,
    KnowledgeObjectGarbageCollectionResponse,
    KnowledgeGraphCandidateListResponse,
    KnowledgeGraphCandidateReviewRequest,
    KnowledgeGraphCandidateReviewResponse,
    KnowledgeGraphCandidateStatus,
    KnowledgeGraphViewResponse,
    KnowledgeGraphExpandRequest,
    KnowledgeGraphExpandResponse,
    KnowledgeMaintenanceRunResponse,
    KnowledgeOnlineSearchRequest,
    KnowledgeQuery,
    KnowledgeProjectionReconciliationResponse,
    KnowledgeRetrievalEvaluationListResponse,
    KnowledgeRetrievalEvaluationRecord,
    KnowledgeRetrievalEvaluationRequest,
    KnowledgeReindexRequest,
    KnowledgeReindexResponse,
    KnowledgeReindexScheduledResponse,
    KnowledgeSearchResponse,
    KnowledgeSectionReadResponse,
    KnowledgeSourceDiffRequest,
    KnowledgeSourceDiffResponse,
    KnowledgeSourceDocumentResponse,
    KnowledgeSourceRollbackRequest,
    KnowledgeSourceStatusUpdateRequest,
    KnowledgeSourceType,
    KnowledgeSourceUpsertRequest,
    KnowledgeSourceVersionListResponse,
    KnowledgeStatus,
    KnowledgeTrustLevel,
    KnowledgeUrlIngestRequest,
    evaluate_knowledge_retrieval,
)
from netsec_v2_contracts import (
    ContractViolation,
)

from typing import Any
from .app_helpers import (
    _persist_network_context_results,
    _require_knowledge_document_service,
)
from .app_models import (
    EngagementKnowledgeOnlineSearchResponse,
    KnowledgeCatalogMutationResponse,
    KnowledgeIndexRunListResponse,
    KnowledgeSourceListResponse,
)


def register_knowledge_routes(
    app: Any,
    *,
    _tenant_owner_from_request: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_document_service: Any,
    active_knowledge_online_search_gateway: Any,
    active_knowledge_refresh_service: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_store: Any,
    active_agent_runtime_config_store: Any,
    knowledge_maintenance_daemon: Any,
    knowledge_reindex_pending: Any,
    knowledge_catalog_view_cache: Any,
) -> None:
    _register_knowledge_source_and_catalog_routes(
        app,
        _tenant_owner_from_request=_tenant_owner_from_request,
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_knowledge_document_service=active_knowledge_document_service,
        active_knowledge_online_search_gateway=active_knowledge_online_search_gateway,
        active_knowledge_refresh_service=active_knowledge_refresh_service,
        active_knowledge_registry=active_knowledge_registry,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_store=active_store,
        active_agent_runtime_config_store=active_agent_runtime_config_store,
        knowledge_maintenance_daemon=knowledge_maintenance_daemon,
        knowledge_reindex_pending=knowledge_reindex_pending,
        knowledge_catalog_view_cache=knowledge_catalog_view_cache,
    )

    _register_knowledge_document_routes(
        app,
        _tenant_owner_from_request=_tenant_owner_from_request,
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_knowledge_document_service=active_knowledge_document_service,
        active_knowledge_online_search_gateway=active_knowledge_online_search_gateway,
        active_knowledge_refresh_service=active_knowledge_refresh_service,
        active_knowledge_registry=active_knowledge_registry,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_store=active_store,
        active_agent_runtime_config_store=active_agent_runtime_config_store,
        knowledge_maintenance_daemon=knowledge_maintenance_daemon,
        knowledge_reindex_pending=knowledge_reindex_pending,
        knowledge_catalog_view_cache=knowledge_catalog_view_cache,
    )


def _register_knowledge_source_and_catalog_routes(
    app: Any,
    *,
    _tenant_owner_from_request: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_document_service: Any,
    active_knowledge_online_search_gateway: Any,
    active_knowledge_refresh_service: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_store: Any,
    active_agent_runtime_config_store: Any,
    knowledge_maintenance_daemon: Any,
    knowledge_reindex_pending: Any,
    knowledge_catalog_view_cache: Any,
) -> None:
    @app.get("/knowledge/sources", response_model=KnowledgeSourceListResponse)
    def list_knowledge_sources(
        request: Request,
        include_non_production: bool = False,
        include_expired: bool = False,
    ) -> KnowledgeSourceListResponse:
        owner, _is_admin = _tenant_owner_from_request(request)
        statuses = (
            tuple(KnowledgeStatus)
            if include_non_production
            else (KnowledgeStatus.ACTIVE,)
        )
        entries = active_knowledge_catalog_store.list_catalog(
            statuses=statuses,
            include_expired=include_expired,
            owner=owner,
        )
        return KnowledgeSourceListResponse(
            sources=tuple(entry.source for entry in entries)
        )

    @app.get("/knowledge/catalog", response_model=KnowledgeCatalogResponse)
    def list_knowledge_catalog(
        request: Request,
        include_non_production: bool = True,
        include_expired: bool = True,
    ) -> KnowledgeCatalogResponse:
        """The knowledge catalog, served stale while it revalidates.

        Measured 2026-10-25: the underlying catalog rebuild takes 14s when the
        parsed-source cache misses. Expiring the entry and rebuilding inside the
        request made the knowledge page stall on every mount after the short TTL;
        the cached view is now served immediately and refreshed in the background.
        """
        owner, _is_admin = _tenant_owner_from_request(request)
        statuses = (
            tuple(KnowledgeStatus)
            if include_non_production
            else (KnowledgeStatus.ACTIVE,)
        )
        cache_key = f"knowledge:{owner or 'system'}:{int(include_non_production)}:{int(include_expired)}"

        def _build() -> KnowledgeCatalogResponse:
            return KnowledgeCatalogResponse(
                entries=active_knowledge_catalog_store.list_catalog(
                    statuses=statuses,
                    include_expired=include_expired,
                    owner=owner,
                )
            )

        return knowledge_catalog_view_cache.serve(cache_key, _build)

    @app.get(
        "/knowledge/sources/{source_id}", response_model=KnowledgeSourceDocumentResponse
    )
    def load_knowledge_source_document(
        request: Request, source_id: str
    ) -> KnowledgeSourceDocumentResponse:
        owner, _is_admin = _tenant_owner_from_request(request)
        try:
            loaded = active_knowledge_catalog_store.load_source(source_id)
        except FileNotFoundError as exc:
            raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc
        if owner and str(loaded.source.owner or "global") not in {"global", owner}:
            raise StarletteHTTPException(
                status_code=404, detail="knowledge source not found"
            )
        return loaded

    @app.get("/knowledge/index-runs", response_model=KnowledgeIndexRunListResponse)
    def list_knowledge_index_runs(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> KnowledgeIndexRunListResponse:
        if active_knowledge_sql_store is None:
            return KnowledgeIndexRunListResponse()
        return KnowledgeIndexRunListResponse(
            index_runs=active_knowledge_sql_store.list_index_runs(
                limit=limit, offset=offset
            )
        )

    @app.get("/knowledge/graph", response_model=KnowledgeGraphViewResponse)
    def get_knowledge_graph(
        source_id: str | None = None,
        max_nodes: int = Query(default=300, ge=1, le=1000),
        max_edges: int = Query(default=600, ge=1, le=2000),
    ) -> KnowledgeGraphViewResponse:
        if active_knowledge_sql_store is None:
            return KnowledgeGraphViewResponse(
                metadata={"status": "sql_storage_unavailable"}
            )
        return active_knowledge_sql_store.graph_view(
            source_id=source_id,
            max_nodes=max_nodes,
            max_edges=max_edges,
        )

    @app.get(
        "/knowledge/graph/candidates",
        response_model=KnowledgeGraphCandidateListResponse,
    )
    def list_knowledge_graph_candidates(
        source_id: str | None = None,
        version: str | None = None,
        status: KnowledgeGraphCandidateStatus | None = None,
    ) -> KnowledgeGraphCandidateListResponse:
        if active_knowledge_sql_store is None:
            return KnowledgeGraphCandidateListResponse()
        statuses = (
            (status,) if status is not None else tuple(KnowledgeGraphCandidateStatus)
        )
        candidates = active_knowledge_sql_store.graph_candidate_records(
            source_id=source_id,
            version=version,
            statuses=statuses,
        )
        counts = {
            candidate_status.value: sum(
                1 for item in candidates if item.status is candidate_status
            )
            for candidate_status in KnowledgeGraphCandidateStatus
        }
        return KnowledgeGraphCandidateListResponse(candidates=candidates, counts=counts)

    @app.post(
        "/knowledge/graph/candidates/{candidate_id}:review",
        response_model=KnowledgeGraphCandidateReviewResponse,
    )
    def review_knowledge_graph_candidate(
        candidate_id: str,
        request: KnowledgeGraphCandidateReviewRequest,
    ) -> KnowledgeGraphCandidateReviewResponse:
        if active_knowledge_sql_store is None:
            raise StarletteHTTPException(
                status_code=503, detail="SQL-backed Knowledge storage is unavailable."
            )
        try:
            candidate = active_knowledge_sql_store.review_graph_candidate(
                candidate_id,
                status=KnowledgeGraphCandidateStatus(request.status),
                actor_id=request.actor_id,
                reason=request.reason,
            )
            # Replica rebuild happens in the background so the review request
            # returns immediately; the frontend polls index runs for the new
            # generation.
            knowledge_reindex_pending.set()
            return KnowledgeGraphCandidateReviewResponse(
                candidate=candidate, reindex=None
            )
        except FileNotFoundError as exc:
            raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc

    @app.get(
        "/knowledge/chunks/{source_id}/{version}/{chunk_id:path}",
        response_model=KnowledgeChunkReadResponse,
    )
    def get_knowledge_chunk(
        source_id: str,
        version: str,
        chunk_id: str,
        include_expired: bool = False,
    ) -> KnowledgeChunkReadResponse:
        if active_knowledge_sql_store is None:
            raise StarletteHTTPException(
                status_code=503, detail="SQL-backed Knowledge storage is unavailable."
            )
        try:
            return active_knowledge_sql_store.get_chunk(
                source_id,
                version,
                chunk_id,
                include_expired=include_expired,
            )
        except FileNotFoundError as exc:
            raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc

    @app.get(
        "/knowledge/sections/{source_id}/{version}/{parent_section_id:path}",
        response_model=KnowledgeSectionReadResponse,
    )
    def get_knowledge_section(
        source_id: str,
        version: str,
        parent_section_id: str,
        max_chars: int = Query(default=12000, ge=1, le=200000),
        include_expired: bool = False,
    ) -> KnowledgeSectionReadResponse:
        if active_knowledge_sql_store is None:
            raise StarletteHTTPException(
                status_code=503, detail="SQL-backed Knowledge storage is unavailable."
            )
        try:
            return active_knowledge_sql_store.get_section(
                source_id,
                version,
                parent_section_id,
                max_chars=max_chars,
                include_expired=include_expired,
            )
        except FileNotFoundError as exc:
            raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc

    @app.post("/knowledge/graph:expand", response_model=KnowledgeGraphExpandResponse)
    def expand_knowledge_graph(
        request: KnowledgeGraphExpandRequest,
    ) -> KnowledgeGraphExpandResponse:
        if active_knowledge_sql_store is None:
            raise StarletteHTTPException(
                status_code=503, detail="SQL-backed Knowledge storage is unavailable."
            )
        return active_knowledge_sql_store.graph_expand(request)

    @app.post(
        "/knowledge/citations:verify",
        response_model=KnowledgeCitationVerificationResponse,
    )
    def verify_knowledge_citation(
        request: KnowledgeCitationVerificationRequest,
    ) -> KnowledgeCitationVerificationResponse:
        if active_knowledge_sql_store is None:
            raise StarletteHTTPException(
                status_code=503, detail="SQL-backed Knowledge storage is unavailable."
            )
        return active_knowledge_sql_store.verify_citation(request)

    @app.get(
        "/knowledge/sources/{source_id}/metadata",
        response_model=KnowledgeDocumentMetadataResponse,
    )
    def get_knowledge_document_metadata(
        source_id: str,
        version: str | None = None,
    ) -> KnowledgeDocumentMetadataResponse:
        if active_knowledge_sql_store is None:
            raise StarletteHTTPException(
                status_code=503, detail="SQL-backed Knowledge storage is unavailable."
            )
        try:
            return active_knowledge_sql_store.get_document_metadata(source_id, version)
        except FileNotFoundError as exc:
            # The SQL/pgvector projection may lag behind the portable file
            # registry (index runs with backend=file_registry). Fall back to
            # the authoritative registry so metadata/citation lookups never
            # 404 for sources that demonstrably exist in the catalog.
            try:
                source, chunks = active_knowledge_registry.find_source(source_id)
            except FileNotFoundError:
                raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc
            return KnowledgeDocumentMetadataResponse(
                source=source,
                chunk_count=len(chunks),
                document={
                    "status": source.status.value,
                    "active_version": source.version,
                    "latest_version": source.version,
                },
            )

    @app.get("/knowledge/documents", response_model=KnowledgeDocumentListResponse)
    def list_knowledge_documents(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> KnowledgeDocumentListResponse:
        owner, _is_admin = _tenant_owner_from_request(request)
        response = _require_knowledge_document_service(
            active_knowledge_document_service
        ).list_documents(
            limit=limit,
            offset=offset,
        )
        documents = response.documents
        if owner:
            documents = tuple(
                document
                for document in documents
                if str((document.metadata or {}).get("owner") or "global")
                in {"global", owner}
            )
        return KnowledgeDocumentListResponse(documents=documents)


def _register_knowledge_document_routes(
    app: Any,
    *,
    _tenant_owner_from_request: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_document_service: Any,
    active_knowledge_online_search_gateway: Any,
    active_knowledge_refresh_service: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_store: Any,
    active_agent_runtime_config_store: Any,
    knowledge_maintenance_daemon: Any,
    knowledge_reindex_pending: Any,
    knowledge_catalog_view_cache: Any,
) -> None:
    _register_knowledge_document_mutation_routes(
        app,
        _tenant_owner_from_request=_tenant_owner_from_request,
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_knowledge_document_service=active_knowledge_document_service,
        active_knowledge_online_search_gateway=active_knowledge_online_search_gateway,
        active_knowledge_refresh_service=active_knowledge_refresh_service,
        active_knowledge_registry=active_knowledge_registry,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_store=active_store,
        active_agent_runtime_config_store=active_agent_runtime_config_store,
        knowledge_maintenance_daemon=knowledge_maintenance_daemon,
        knowledge_reindex_pending=knowledge_reindex_pending,
        knowledge_catalog_view_cache=knowledge_catalog_view_cache,
    )

    _register_knowledge_preview_and_maintenance_routes(
        app,
        _tenant_owner_from_request=_tenant_owner_from_request,
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        active_knowledge_document_service=active_knowledge_document_service,
        active_knowledge_online_search_gateway=active_knowledge_online_search_gateway,
        active_knowledge_refresh_service=active_knowledge_refresh_service,
        active_knowledge_registry=active_knowledge_registry,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_store=active_store,
        active_agent_runtime_config_store=active_agent_runtime_config_store,
        knowledge_maintenance_daemon=knowledge_maintenance_daemon,
        knowledge_reindex_pending=knowledge_reindex_pending,
        knowledge_catalog_view_cache=knowledge_catalog_view_cache,
    )


def _register_knowledge_document_mutation_routes(
    app: Any,
    *,
    _tenant_owner_from_request: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_document_service: Any,
    active_knowledge_online_search_gateway: Any,
    active_knowledge_refresh_service: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_store: Any,
    active_agent_runtime_config_store: Any,
    knowledge_maintenance_daemon: Any,
    knowledge_reindex_pending: Any,
    knowledge_catalog_view_cache: Any,
) -> None:
    @app.get(
        "/knowledge/reconciliation",
        response_model=KnowledgeCatalogReconciliationResponse,
    )
    def reconcile_knowledge_catalog() -> KnowledgeCatalogReconciliationResponse:
        return knowledge_catalog_view_cache.serve(
            "knowledge:reconciliation:system",
            lambda: _require_knowledge_document_service(
                active_knowledge_document_service
            ).reconcile_catalog(),
        )

    @app.post(
        "/knowledge/documents:reconcile-projections",
        response_model=KnowledgeProjectionReconciliationResponse,
    )
    def reconcile_knowledge_document_projections(
        request: KnowledgeReindexRequest,
    ) -> KnowledgeProjectionReconciliationResponse:
        if active_knowledge_sql_store is None:
            raise StarletteHTTPException(
                status_code=503, detail="SQL-backed Knowledge storage is unavailable."
            )
        runs = active_knowledge_sql_store.list_index_runs()
        if not runs:
            raise StarletteHTTPException(
                status_code=409,
                detail="No Knowledge index run is available to reconcile.",
            )
        try:
            return _require_knowledge_document_service(
                active_knowledge_document_service
            ).reconcile_projection_status(
                runs[0],
                actor_id=request.actor_id,
                reason=request.reason,
            )
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc

    @app.get(
        "/knowledge/objects/gc-preview",
        response_model=KnowledgeObjectGarbageCollectionPreview,
    )
    def preview_knowledge_object_garbage_collection(
        minimum_age_seconds: int = 86400,
    ) -> KnowledgeObjectGarbageCollectionPreview:
        if minimum_age_seconds < 0 or minimum_age_seconds > 31_536_000:
            raise ContractViolation(
                "minimum_age_seconds must be between 0 and 31536000"
            )
        return _require_knowledge_document_service(
            active_knowledge_document_service
        ).preview_object_garbage_collection(minimum_age_seconds=minimum_age_seconds)

    @app.post(
        "/knowledge/objects:gc", response_model=KnowledgeObjectGarbageCollectionResponse
    )
    def collect_knowledge_object_garbage(
        request: KnowledgeObjectGarbageCollectionRequest,
    ) -> KnowledgeObjectGarbageCollectionResponse:
        try:
            return _require_knowledge_document_service(
                active_knowledge_document_service
            ).collect_object_garbage(request)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc

    @app.post(
        "/knowledge/catalog/{source_id}:adopt",
        response_model=KnowledgeDocumentMutationResponse,
    )
    def adopt_knowledge_catalog_source(
        source_id: str,
        request: KnowledgeCatalogAdoptRequest,
    ) -> KnowledgeDocumentMutationResponse:
        try:
            response = _require_knowledge_document_service(
                active_knowledge_document_service
            ).adopt_catalog_source(
                source_id,
                request,
            )
        except (FileNotFoundError, ValueError) as exc:
            raise ContractViolation(str(exc)) from exc
        knowledge_catalog_view_cache.invalidate()
        return response

    @app.delete(
        "/knowledge/catalog/{source_id}",
        response_model=KnowledgeDocumentPurgeResponse,
    )
    def purge_orphan_knowledge_catalog_source(
        source_id: str,
        request: KnowledgeDocumentPurgeRequest,
    ) -> KnowledgeDocumentPurgeResponse:
        try:
            response = _require_knowledge_document_service(
                active_knowledge_document_service
            ).remove_orphan_catalog_source(
                source_id,
                request,
            )
        except FileNotFoundError as exc:
            raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        knowledge_catalog_view_cache.invalidate()
        return response

    @app.get(
        "/knowledge/documents/{document_id}",
        response_model=KnowledgeDocumentDetailResponse,
    )
    def get_knowledge_document(document_id: str) -> KnowledgeDocumentDetailResponse:
        try:
            return _require_knowledge_document_service(
                active_knowledge_document_service
            ).detail(document_id)
        except FileNotFoundError as exc:
            raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc

    @app.post(
        "/knowledge/documents:upload", response_model=KnowledgeDocumentMutationResponse
    )
    def upload_knowledge_document(
        http_request: Request,
        file: UploadFile = File(...),
        actor_id: str = Form("operator"),
        document_id: str | None = Form(None),
        source_id: str | None = Form(None),
        title: str | None = Form(None),
        summary: str = Form(""),
        tags: str = Form(""),
        source_type: str = Form(KnowledgeSourceType.IMPORTED_FILE.value),
        trust_level: str = Form(KnowledgeTrustLevel.OPERATOR_REVIEWED.value),
    ) -> KnowledgeDocumentMutationResponse:
        service = _require_knowledge_document_service(active_knowledge_document_service)
        data = file.file.read()
        if len(data) > 100 * 1024 * 1024:
            raise ContractViolation(
                "knowledge document exceeds the 100 MiB upload limit"
            )
        owner, _is_admin = _tenant_owner_from_request(http_request)
        try:
            result = service.enqueue(
                KnowledgeDocumentUpload(
                    data=data,
                    filename=file.filename or "knowledge-document",
                    content_type=file.content_type or "application/octet-stream",
                    actor_id=actor_id,
                    owner=owner or "global",
                    document_id=document_id,
                    source_id=source_id,
                    title=title,
                    summary=summary,
                    tags=tuple(
                        item.strip().lower() for item in tags.split(",") if item.strip()
                    ),
                    source_type=KnowledgeSourceType(source_type),
                    trust_level=KnowledgeTrustLevel(trust_level),
                    metadata={"upload_channel": "web"},
                )
            )
            if knowledge_maintenance_daemon is not None:
                knowledge_maintenance_daemon.wake()
            return result
        except (FileNotFoundError, ValueError) as exc:
            raise ContractViolation(str(exc)) from exc

    @app.post(
        "/knowledge/documents:url", response_model=KnowledgeDocumentMutationResponse
    )
    def ingest_knowledge_url(
        request: KnowledgeUrlIngestRequest,
        http_request: Request,
    ) -> KnowledgeDocumentMutationResponse:
        service = _require_knowledge_document_service(active_knowledge_document_service)
        owner, _is_admin = _tenant_owner_from_request(http_request)
        try:
            fetched = KnowledgeConditionalHttpFetcher().fetch(
                request.url,
                timeout_seconds=request.timeout_seconds,
            )
            content, content_type, final_url = (
                fetched.data,
                fetched.content_type,
                fetched.final_url,
            )
            parsed_url = urlparse(final_url)
            filename = Path(parsed_url.path).name or "web-knowledge.html"
            if "." not in filename and "html" in content_type:
                filename += ".html"
            result = service.enqueue(
                KnowledgeDocumentUpload(
                    data=content,
                    filename=filename,
                    content_type=content_type,
                    actor_id=request.actor_id,
                    owner=owner or "global",
                    document_id=request.document_id,
                    source_id=request.source_id,
                    title=request.title or final_url,
                    tags=request.tags,
                    source_type=KnowledgeSourceType.WEB,
                    trust_level=KnowledgeTrustLevel.NETWORK_UNTRUSTED,
                    uri=final_url,
                    retrieved_at=datetime.now(timezone.utc),
                    ttl_seconds=request.ttl_seconds,
                    metadata={
                        "upload_channel": "url",
                        "requested_url": request.url,
                        "final_url": final_url,
                        "etag": fetched.etag,
                        "last_modified": fetched.last_modified,
                        "next_refresh_at": (
                            datetime.now(timezone.utc)
                            + timedelta(seconds=request.ttl_seconds)
                        ).isoformat(),
                        "stale_while_revalidate_seconds": max(
                            3600, min(request.ttl_seconds, 86400)
                        ),
                    },
                )
            )
            if knowledge_maintenance_daemon is not None:
                knowledge_maintenance_daemon.wake()
            return result
        except (httpx.HTTPError, FileNotFoundError, ValueError) as exc:
            raise ContractViolation(str(exc)) from exc

    @app.post(
        "/knowledge/documents/{document_id}:status",
        response_model=KnowledgeDocumentRecord,
    )
    def update_knowledge_document_status(
        document_id: str,
        request: KnowledgeDocumentStatusUpdateRequest,
    ) -> KnowledgeDocumentRecord:
        try:
            result = _require_knowledge_document_service(
                active_knowledge_document_service
            ).set_status(
                document_id,
                request,
                defer_reindex=True,
            )
        except (FileNotFoundError, ValueError) as exc:
            raise ContractViolation(str(exc)) from exc
        knowledge_reindex_pending.set()
        return result

    @app.post(
        "/knowledge/documents/{document_id}:rollback",
        response_model=KnowledgeDocumentMutationResponse,
    )
    def rollback_knowledge_document(
        document_id: str,
        request: KnowledgeDocumentRollbackRequest,
    ) -> KnowledgeDocumentMutationResponse:
        try:
            response = _require_knowledge_document_service(
                active_knowledge_document_service
            ).rollback(
                document_id,
                request,
                defer_reindex=True,
            )
        except (FileNotFoundError, ValueError) as exc:
            raise ContractViolation(str(exc)) from exc
        knowledge_reindex_pending.set()
        return response

    @app.post(
        "/knowledge/documents/{document_id}:retry",
        response_model=KnowledgeDocumentMutationResponse,
    )
    def retry_knowledge_document(
        document_id: str,
        version: int | None = None,
        actor_id: str = "operator",
    ) -> KnowledgeDocumentMutationResponse:
        try:
            response = _require_knowledge_document_service(
                active_knowledge_document_service
            ).retry(
                document_id,
                version=version,
                actor_id=actor_id,
            )
        except (FileNotFoundError, ValueError) as exc:
            raise ContractViolation(str(exc)) from exc
        if knowledge_maintenance_daemon is not None:
            knowledge_maintenance_daemon.wake()
        return response

    @app.post(
        "/knowledge/documents/{document_id}:reprocess",
        response_model=KnowledgeDocumentMutationResponse,
    )
    def reprocess_knowledge_document(
        document_id: str,
        request: KnowledgeDocumentReprocessRequest,
    ) -> KnowledgeDocumentMutationResponse:
        try:
            response = _require_knowledge_document_service(
                active_knowledge_document_service
            ).reprocess(document_id, request)
        except (FileNotFoundError, ValueError) as exc:
            raise ContractViolation(str(exc)) from exc
        if knowledge_maintenance_daemon is not None:
            knowledge_maintenance_daemon.wake()
        return response

    @app.delete(
        "/knowledge/documents/{document_id}/versions/{version}",
        response_model=KnowledgeDocumentVersionCleanupResponse,
    )
    def cleanup_failed_knowledge_document_version(
        document_id: str,
        version: int,
    ) -> KnowledgeDocumentVersionCleanupResponse:
        try:
            return _require_knowledge_document_service(
                active_knowledge_document_service
            ).cleanup_failed_version(
                document_id,
                version,
            )
        except FileNotFoundError as exc:
            raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc

    @app.delete(
        "/knowledge/documents/{document_id}",
        response_model=KnowledgeDocumentPurgeResponse,
    )
    def purge_knowledge_document(
        document_id: str,
        request: KnowledgeDocumentPurgeRequest,
    ) -> KnowledgeDocumentPurgeResponse:
        try:
            response = _require_knowledge_document_service(
                active_knowledge_document_service
            ).purge(
                document_id,
                request,
                defer_reindex=True,
            )
        except FileNotFoundError as exc:
            raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        knowledge_reindex_pending.set()
        knowledge_catalog_view_cache.invalidate()
        return response

    @app.post(
        "/knowledge/documents/{document_id}:refresh",
        response_model=KnowledgeDocumentRefreshResponse,
    )
    def refresh_knowledge_document(
        document_id: str,
    ) -> KnowledgeDocumentRefreshResponse:
        if active_knowledge_refresh_service is None:
            raise StarletteHTTPException(
                status_code=503,
                detail="Knowledge refresh requires SQL-backed document storage.",
            )
        try:
            outcome = active_knowledge_refresh_service.refresh_url_document(document_id)
            document = (
                _require_knowledge_document_service(active_knowledge_document_service)
                .detail(document_id)
                .document
            )
            return KnowledgeDocumentRefreshResponse(outcome=outcome, document=document)
        except FileNotFoundError as exc:
            raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc
        except (httpx.HTTPError, ValueError, RuntimeError) as exc:
            raise ContractViolation(str(exc)) from exc

    @app.post(
        "/knowledge/documents/{document_id}:refresh-control",
        response_model=KnowledgeDocumentRecord,
    )
    def control_knowledge_document_refresh(
        document_id: str,
        request: KnowledgeDocumentRefreshControlRequest,
    ) -> KnowledgeDocumentRecord:
        service = _require_knowledge_document_service(active_knowledge_document_service)
        try:
            service.document_store.touch_document_metadata(
                document_id,
                actor_id=request.actor_id,
                metadata={
                    "refresh_paused": request.paused,
                    "refresh_pause_reason": request.reason or "",
                    "refresh_pause_updated_at": datetime.now(timezone.utc).isoformat(),
                },
                event_type=(
                    "knowledge.document.refresh_paused"
                    if request.paused
                    else "knowledge.document.refresh_resumed"
                ),
            )
            return service.detail(document_id).document
        except FileNotFoundError as exc:
            raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc


def _register_knowledge_preview_and_maintenance_routes(
    app: Any,
    *,
    _tenant_owner_from_request: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_document_service: Any,
    active_knowledge_online_search_gateway: Any,
    active_knowledge_refresh_service: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_store: Any,
    active_agent_runtime_config_store: Any,
    knowledge_maintenance_daemon: Any,
    knowledge_reindex_pending: Any,
    knowledge_catalog_view_cache: Any,
) -> None:
    @app.get(
        "/knowledge/documents/{document_id}/preview",
        response_model=KnowledgeDocumentPreviewResponse,
    )
    def preview_knowledge_document(
        document_id: str,
        version: int | None = None,
    ) -> KnowledgeDocumentPreviewResponse:
        try:
            return _require_knowledge_document_service(
                active_knowledge_document_service
            ).preview(
                document_id,
                version=version,
            )
        except (FileNotFoundError, ValueError) as exc:
            raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/knowledge/documents/{document_id}/content")
    def download_knowledge_document(
        document_id: str,
        version: int | None = None,
    ) -> Response:
        try:
            record, content = _require_knowledge_document_service(
                active_knowledge_document_service
            ).raw_content(
                document_id,
                version=version,
            )
        except (FileNotFoundError, ValueError) as exc:
            raise StarletteHTTPException(status_code=404, detail=str(exc)) from exc
        filename = quote(Path(record.original_filename).name, safe="")
        return Response(
            content=content,
            media_type=record.content_type,
            headers={"Content-Disposition": f"attachment; filename*=UTF-8''{filename}"},
        )

    @app.post("/knowledge:search", response_model=KnowledgeSearchResponse)
    def search_knowledge(
        request: Request, query: KnowledgeQuery
    ) -> KnowledgeSearchResponse:
        owner, _is_admin = _tenant_owner_from_request(request)
        query = query.model_copy(update={"owner": owner or "global"})
        # Agent-originated searches honor the two agent-scoped retrieval
        # switches; interactive search keeps its own per-request behavior and
        # always allows rerank when the reranker backend is configured.
        if query.from_agent:
            runtime_config = active_agent_runtime_config_store.get_document()
            if not runtime_config.enable_agent_query_rewrite_default:
                query = query.model_copy(update={"rewrite_mode": "never"})
            skip_reranker = not runtime_config.enable_agent_reranker_default
        else:
            skip_reranker = False
        return active_knowledge_catalog_store.search(query, skip_reranker=skip_reranker)

    @app.post(
        "/knowledge/evaluations:run", response_model=KnowledgeRetrievalEvaluationRecord
    )
    def run_knowledge_retrieval_evaluation(
        request: KnowledgeRetrievalEvaluationRequest,
    ) -> KnowledgeRetrievalEvaluationRecord:
        if active_knowledge_sql_store is None:
            raise StarletteHTTPException(
                status_code=503,
                detail="Knowledge evaluation persistence requires SQL storage.",
            )
        record = evaluate_knowledge_retrieval(
            request, search=active_knowledge_catalog_store.search
        )
        return active_knowledge_sql_store.save_retrieval_evaluation(record)

    @app.get(
        "/knowledge/evaluations",
        response_model=KnowledgeRetrievalEvaluationListResponse,
    )
    def list_knowledge_retrieval_evaluations(
        limit: int = Query(default=50, ge=1, le=500),
    ) -> KnowledgeRetrievalEvaluationListResponse:
        if active_knowledge_sql_store is None:
            return KnowledgeRetrievalEvaluationListResponse()
        return KnowledgeRetrievalEvaluationListResponse(
            evaluations=active_knowledge_sql_store.list_retrieval_evaluations(
                limit=limit
            )
        )

    @app.post(
        "/engagements/{engagement_id}/knowledge/network-context:fetch",
        response_model=EngagementKnowledgeOnlineSearchResponse,
    )
    def fetch_engagement_knowledge_network_context(
        engagement_id: str,
        request: KnowledgeOnlineSearchRequest,
    ) -> EngagementKnowledgeOnlineSearchResponse:
        active_store.get_engagement(engagement_id)
        search = active_knowledge_online_search_gateway.search(request)
        imported_entries: tuple[KnowledgeCatalogEntry, ...] = ()
        if request.persist_results and search.results:
            imported_entries = tuple(
                _persist_network_context_results(
                    request=request,
                    search=search,
                    catalog_store=active_knowledge_catalog_store,
                    document_service=active_knowledge_document_service,
                )
            )
        event = emit_control_plane_event(
            active_store,
            engagement_id,
            event_type="knowledge.network_context_fetch_completed",
            actor=request.actor_id,
            payload={
                "schema_version": search.schema_version,
                "provider": search.provider,
                "query": search.query,
                "result_count": len(search.results),
                "imported_source_ids": [
                    entry.source.source_id for entry in imported_entries
                ],
                "result_urls": [result.url for result in search.results[:10]],
                "warnings": list(search.warnings),
                "ttl_seconds": request.ttl_seconds,
                "persist_results": request.persist_results,
                "status": request.status.value,
                "reason": request.reason,
            },
        )
        return EngagementKnowledgeOnlineSearchResponse(
            engagement_id=engagement_id,
            search=search,
            imported_entries=imported_entries,
            event=event,
            metrics={
                "result_count": len(search.results),
                "imported_count": len(imported_entries),
                "warning_count": len(search.warnings),
                "persist_results": request.persist_results,
            },
        )

    @app.post(
        "/knowledge/sources:upsert", response_model=KnowledgeCatalogMutationResponse
    )
    def upsert_knowledge_source(
        request: KnowledgeSourceUpsertRequest,
    ) -> KnowledgeCatalogMutationResponse:
        try:
            entry = active_knowledge_catalog_store.upsert_source(request)
        except ValueError as exc:
            raise ContractViolation(str(exc)) from exc
        return KnowledgeCatalogMutationResponse(entry=entry)

    @app.post(
        "/knowledge/sources/{source_id}:status",
        response_model=KnowledgeCatalogMutationResponse,
    )
    def update_knowledge_source_status(
        source_id: str,
        request: KnowledgeSourceStatusUpdateRequest,
    ) -> KnowledgeCatalogMutationResponse:
        try:
            entry = active_knowledge_catalog_store.update_source_status(
                source_id, request
            )
        except (FileNotFoundError, ValueError) as exc:
            raise ContractViolation(str(exc)) from exc
        return KnowledgeCatalogMutationResponse(entry=entry)

    @app.get(
        "/knowledge/sources/{source_id}/versions",
        response_model=KnowledgeSourceVersionListResponse,
    )
    def list_knowledge_source_versions(
        source_id: str,
    ) -> KnowledgeSourceVersionListResponse:
        return active_knowledge_catalog_store.list_source_versions(source_id)

    @app.post(
        "/knowledge/sources/{source_id}/versions:diff",
        response_model=KnowledgeSourceDiffResponse,
    )
    def diff_knowledge_source_versions(
        source_id: str,
        request: KnowledgeSourceDiffRequest,
    ) -> KnowledgeSourceDiffResponse:
        try:
            return active_knowledge_catalog_store.diff_source_versions(
                source_id, request
            )
        except (FileNotFoundError, ValueError) as exc:
            raise ContractViolation(str(exc)) from exc

    @app.post(
        "/knowledge/sources/{source_id}:rollback",
        response_model=KnowledgeCatalogMutationResponse,
    )
    def rollback_knowledge_source(
        source_id: str,
        request: KnowledgeSourceRollbackRequest,
    ) -> KnowledgeCatalogMutationResponse:
        try:
            entry = active_knowledge_catalog_store.rollback_source(source_id, request)
        except (FileNotFoundError, ValueError) as exc:
            raise ContractViolation(str(exc)) from exc
        return KnowledgeCatalogMutationResponse(entry=entry)

    @app.post("/knowledge:reindex", response_model=KnowledgeReindexResponse)
    def reindex_knowledge(
        request: KnowledgeReindexRequest, http_request: Request
    ) -> KnowledgeReindexResponse:
        owner, _is_admin = _tenant_owner_from_request(http_request)
        response = active_knowledge_catalog_store.reindex(owner=owner)
        if (
            active_knowledge_sql_store is not None
            and active_knowledge_document_service is not None
        ):
            run = next(
                (
                    item
                    for item in active_knowledge_sql_store.list_index_runs()
                    if item.index_id == response.index_id
                ),
                None,
            )
            if run is not None:
                try:
                    active_knowledge_document_service.reconcile_projection_status(
                        run,
                        actor_id=request.actor_id,
                        reason=request.reason,
                    )
                except ValueError:
                    # Partial replica failures remain visible in the reindex response.
                    pass
        return response

    @app.post(
        "/knowledge:reindex:schedule", response_model=KnowledgeReindexScheduledResponse
    )
    def schedule_knowledge_reindex(
        request: KnowledgeReindexRequest,
    ) -> KnowledgeReindexScheduledResponse:
        """Queue a replica rebuild and return immediately.

        The synchronous :reindex endpoint remains for scripts that need the
        authoritative replication result; Web buttons use this scheduled path
        so the request never blocks on embedding/BM25/Neo4j rebuilds.
        """

        knowledge_reindex_pending.set()
        return KnowledgeReindexScheduledResponse(
            scheduled=True,
            status="pending",
            reason=request.reason or "operator scheduled background reindex",
        )

    @app.post(
        "/knowledge/maintenance:run", response_model=KnowledgeMaintenanceRunResponse
    )
    def run_knowledge_maintenance() -> KnowledgeMaintenanceRunResponse:
        if active_knowledge_refresh_service is None:
            raise StarletteHTTPException(
                status_code=503,
                detail="Knowledge maintenance requires SQL-backed document storage.",
            )
        recovered = active_knowledge_refresh_service.ingestion.recover_pending_jobs()
        url_summary = active_knowledge_refresh_service.refresh_due_urls()
        directory_summary = active_knowledge_refresh_service.scan_local_directory()
        knowledge_catalog_view_cache.invalidate()
        return KnowledgeMaintenanceRunResponse(
            checked_count=url_summary.checked_count,
            updated_count=url_summary.updated_count,
            not_modified_count=url_summary.not_modified_count,
            failed_count=url_summary.failed_count + directory_summary.failed_count,
            directory_ingested_count=directory_summary.directory_ingested_count,
            directory_disabled_count=directory_summary.directory_disabled_count,
            recovered_job_count=len(recovered),
        )
