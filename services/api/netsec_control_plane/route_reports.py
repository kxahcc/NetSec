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
# NOTE: no names from the wildcard imports are used by this module.


def _with_report_currentness(
    active_store: Any,
    report: EngagementReportResponse,
) -> EngagementReportResponse:
    """Read freshness from post-generation events, not a full report rebuild."""

    read_after = getattr(active_store, "list_events_after_created_at", None)
    currentness_events = (
        read_after(
            report.engagement_id,
            created_at=report.generated_at,
            limit=5000,
        )
        if callable(read_after)
        else (
            event
            for event in active_store.list_events(report.engagement_id)
            if event.created_at > report.generated_at
        )
    )
    is_current = True
    for event in currentness_events:
        event_type = str(event.event_type or "")
        if event_type.startswith(
            ("report.", "agent_runtime.report_", "agent_runtime.host_report_")
        ):
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        metadata = (
            payload.get("metadata")
            if isinstance(payload.get("metadata"), dict)
            else {}
        )
        if (
            str(payload.get("worker_kind") or "") == "report_writer"
            or str(metadata.get("worker_kind") or "") == "report_writer"
            or str(payload.get("task_id") or "").startswith("task.report.writer.")
        ):
            continue
        is_current = False
        break
    return report.model_copy(update={"is_source_current": is_current})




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

        def _matches_requested_report(revision: Any) -> bool:
            payload = lifecycle_report_payload(events, revision.report_id) or {}
            return (
                str(payload.get("report_kind") or "") == kind
                and (
                    not response_language
                    or str(payload.get("response_language") or "") == response_language
                )
            )

        revisions = tuple(
            revision
            for revision in projection.revisions
            if _matches_requested_report(revision)
        )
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
