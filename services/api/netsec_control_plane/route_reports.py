from __future__ import annotations

from typing import Any, Literal
from fastapi import Query
from netsec_v2_contracts import (
    ContractViolation,
)
from .localization import normalize_response_language
from .report_lifecycle import (
    ReportDraftRequest,
    ReportLifecycleListResponse,
    ReportReviewRequest,
    report_document_id,
)
from .reporting import (
    EngagementReportResponse,
)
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
        language: str = Query("en-US"),
        kind: Literal["results", "audit"] = Query("results"),
    ) -> ReportLifecycleListResponse:
        active_store.get_engagement(engagement_id)
        response_language = normalize_response_language(language)
        return _report_lifecycle_projection(
            engagement_id=engagement_id,
            document_id=report_document_id(engagement_id, response_language=response_language, report_kind=kind),
            active_store=active_store,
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
        live = (
            current_mission_report(
                report.mission_id,
                conversation_id=report.conversation_id,
                response_language=report.response_language,
            )
            if report.mission_id
            else current_engagement_report(report.engagement_id, response_language=report.response_language)
        )
        return report.model_copy(update={"is_source_current": report.source_sha256 == live.source_sha256})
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
