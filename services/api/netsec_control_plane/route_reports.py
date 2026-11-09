from __future__ import annotations

from typing import Any, Literal
from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
)
from .localization import normalize_response_language
from .report_lifecycle import (
    REPORT_LIFECYCLE_EVENT_TYPES,
    ReportDraftRequest,
    ReportLifecycleListResponse,
    ReportReviewRequest,
    lifecycle_report_payload,
    project_report_lifecycle,
)
from .reporting import (
    EngagementReportResponse,
)
from .report_currentness import with_report_currentness as _with_report_currentness
# NOTE: no names from the wildcard imports are used by this module.




def register_reports_routes(
    app: Any,
    *,
    _create_persisted_report_draft: Any,
    _report_lifecycle_projection: Any,
    _report_snapshot_by_id: Any,
    _transition_persisted_report: Any,
    active_store: Any,
    current_engagement_report: Any,
    current_mission_report: Any,
    conversations_view_cache: Any,
) -> None:
    @app.get("/engagements/{engagement_id}/reports", response_model=ReportLifecycleListResponse)
    def list_engagement_reports(
        engagement_id: str,
        language: str | None = Query(None),
        kind: Literal["results", "audit"] = Query("results"),
    ) -> ReportLifecycleListResponse:
        active_store.get_engagement(engagement_id)
        response_language = (
            normalize_response_language(language) if language is not None else ""
        )
        read_by_types = getattr(active_store, "list_events_by_types", None)
        events = (
            read_by_types(
                engagement_id,
                tuple(REPORT_LIFECYCLE_EVENT_TYPES),
            )
            if callable(read_by_types)
            else active_store.list_events(engagement_id)
        )
        projection = project_report_lifecycle(
            tuple(events),
            engagement_id=engagement_id,
            document_id="",
        )

        def _matches_requested_kind(revision: Any) -> bool:
            payload = lifecycle_report_payload(events, revision.report_id) or {}
            return str(payload.get("report_kind") or "") == kind

        def _matches_requested_language(revision: Any) -> bool:
            payload = lifecycle_report_payload(events, revision.report_id) or {}
            return (
                not response_language
                or str(payload.get("response_language") or "") == response_language
            )

        matching_kind = tuple(
            revision
            for revision in projection.revisions
            if _matches_requested_kind(revision)
        )
        # The live report endpoint falls back to the actual available
        # revision when no document exists in the requested UI language.  The
        # lifecycle list must use the same rule; otherwise switching the UI
        # language makes a real report disappear even though its actual
        # language, title and revision are still valid.
        requested_language = tuple(
            revision
            for revision in matching_kind
            if _matches_requested_language(revision)
        )
        revisions = requested_language or matching_kind
        active = tuple(
            revision for revision in revisions if revision.status not in {"superseded", "deleted"}
        )
        return ReportLifecycleListResponse(
            engagement_id=engagement_id,
            mission_id="",
            conversation_id="",
            revisions=revisions,
            latest=active[0] if active else (revisions[0] if revisions else None),
            latest_final=next(
                (revision for revision in revisions if revision.status == "final"),
                None,
            ),
        )
    @app.post("/engagements/{engagement_id}/reports:draft", response_model=EngagementReportResponse)
    def create_engagement_report_draft(
        engagement_id: str,
        request: ReportDraftRequest,
    ) -> EngagementReportResponse:
        live = current_engagement_report(
            engagement_id,
            response_language=request.response_language,
            report_kind=request.report_kind,
        )
        response = _create_persisted_report_draft(live, actor_id=request.actor_id, note=request.note)
        conversations_view_cache.invalidate()
        return response
    @app.get("/reports/{report_id}", response_model=EngagementReportResponse)
    def get_persisted_report(report_id: str) -> EngagementReportResponse:
        report = _report_snapshot_by_id(report_id, active_store=active_store)
        return _with_report_currentness(active_store, report)
    @app.post("/reports/{report_id}:submit", response_model=EngagementReportResponse)
    def submit_report_for_review(report_id: str, request: ReportReviewRequest) -> EngagementReportResponse:
        response = _transition_persisted_report(
            report_id,
            status="in_review",
            actor_id=request.actor_id,
            note=request.note,
        )
        conversations_view_cache.invalidate()
        return response
    @app.post("/reports/{report_id}:finalize", response_model=EngagementReportResponse)
    def finalize_report(report_id: str, request: ReportReviewRequest) -> EngagementReportResponse:
        response = _transition_persisted_report(
            report_id,
            status="final",
            actor_id=request.actor_id,
            note=request.note,
        )
        conversations_view_cache.invalidate()
        return response
    @app.post("/reports/{report_id}:reopen", response_model=EngagementReportResponse)
    def reopen_report(report_id: str, request: ReportReviewRequest) -> EngagementReportResponse:
        current = _report_snapshot_by_id(report_id, active_store=active_store)
        target = "draft" if current.lifecycle_status == "in_review" else "in_review" if current.lifecycle_status == "final" else None
        if target is None:
            raise ContractViolation("only an in-review or finalized report can be reopened")
        response = _transition_persisted_report(
            report_id,
            status=target,
            actor_id=request.actor_id,
            note=request.note or f"Reopened by operator from {current.lifecycle_status}.",
        )
        conversations_view_cache.invalidate()
        return response
    @app.post("/reports/{report_id}:delete", response_model=EngagementReportResponse)
    def delete_report_revision(report_id: str, request: ReportReviewRequest) -> EngagementReportResponse:
        response = _transition_persisted_report(
            report_id,
            status="deleted",
            actor_id=request.actor_id,
            note=request.note or "Deleted by operator.",
        )
        conversations_view_cache.invalidate()
        return response
