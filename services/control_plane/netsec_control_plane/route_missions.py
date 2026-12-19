from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

import time

from typing import Any, Literal
from fastapi import Query, Request
from fastapi import Response
from fastapi.responses import PlainTextResponse
from netsec_knowledge_service import (
    KnowledgeStatus,
)
from netsec_v2_contracts import (
    ContractViolation,
)
from .localization import normalize_response_language
from .missions import (
    LIGHTWEIGHT_MISSION_EVENT_TYPES,
    MissionDetailResponse,
    MissionListResponse,
    build_lightweight_mission_list,
)
from .report_lifecycle import (
    REPORT_LIFECYCLE_EVENT_TYPES,
    ReportDraftRequest,
    ReportLifecycleListResponse,
    lifecycle_report_payload,
    mission_projection_from_project_report,
    project_report_lifecycle,
    report_document_id,
)
from .reporting import (
    EngagementReportResponse,
    readable_report_payload,
    markdown_report_filename,
)
from .report_currentness import with_report_currentness
from .report_export import (
    export_filename,
    findings_csv,
    findings_for_level,
    markdown_export,
    missing_narrative_notice,
)
from .report_pdf import ReportPdfUnavailable, pdf_for_report
from .app_helpers import (
    _engagement_skill_selection,
    _mission_conversation_graph_run_id,
    _mission_conversation_id,
    _mission_knowledge_selection,
    engagement_fanout_map,
    time_list_projection,
)
from .app_models import (
    EngagementSkillSelectionRequest,
    EngagementSkillSelectionResponse,
    MissionKnowledgeSelectionRequest,
    MissionKnowledgeSelectionResponse,
)




def register_missions_routes(
    app: Any,
    *,
    _create_persisted_report_draft: Any,
    _load_mission_report_scopes: Any,
    _report_lifecycle_projection: Any,
    _resolve_report_view: Any,
    _tenant_owner_from_request: Any,
    _visible_mission_list: Any,
    active_knowledge_registry: Any,
    active_store: Any,
    current_mission_projection: Any,
    current_mission_report: Any,
    locate_mission: Any,
    missions_view_cache: Any,
    update_engagement_skill_selection: Any,
) -> None:
    def _project_mission_fallback(
        *,
        engagement_id: str,
        mission_id: str,
        selected_conversation_id: str,
        response_language: str,
        report_kind: Literal["results", "audit"],
    ) -> ReportLifecycleListResponse:
        read_by_types = getattr(active_store, "list_events_by_types", None)
        events = (
            read_by_types(
                engagement_id,
                tuple(REPORT_LIFECYCLE_EVENT_TYPES),
            )
            if callable(read_by_types)
            else active_store.list_events(engagement_id)
        )
        project = project_report_lifecycle(
            events,
            engagement_id=engagement_id,
            document_id=report_document_id(
                engagement_id,
                response_language=response_language,
                report_kind=report_kind,
            ),
        )
        return mission_projection_from_project_report(
            project,
            mission_id=mission_id,
            conversation_id=selected_conversation_id,
        )

    def _mission_report_response(
        *,
        engagement_id: str,
        mission_id: str,
        selected_conversation_id: str,
        response_language: str,
        report_kind: Literal["results", "audit"],
        view: Literal["live", "latest", "final"],
    ) -> EngagementReportResponse:
        document_id = report_document_id(
            engagement_id,
            mission_id,
            selected_conversation_id,
            response_language,
            report_kind=report_kind,
        )
        if view != "live":
            read_by_types = getattr(active_store, "list_events_by_types", None)
            events = (
                read_by_types(
                    engagement_id,
                    tuple(REPORT_LIFECYCLE_EVENT_TYPES),
                )
                if callable(read_by_types)
                else active_store.list_events(engagement_id)
            )
            projection_reports = project_report_lifecycle(
                events,
                engagement_id=engagement_id,
                mission_id=mission_id,
                conversation_id=selected_conversation_id,
                document_id=document_id,
            )
            selected = projection_reports.latest_final if view == "final" else projection_reports.latest
            if selected is None:
                fallback = _project_mission_fallback(
                    engagement_id=engagement_id,
                    mission_id=mission_id,
                    selected_conversation_id=selected_conversation_id,
                    response_language=response_language,
                    report_kind=report_kind,
                )
                selected = fallback.latest_final if view == "final" else fallback.latest
            if selected is not None:
                payload = lifecycle_report_payload(events, selected.report_id)
                if payload is not None:
                    report = EngagementReportResponse.model_validate(readable_report_payload(payload))
                    return with_report_currentness(
                        active_store,
                        report,
                        lifecycle_events=events,
                    )
        live = current_mission_report(
            mission_id,
            engagement_id=engagement_id,
            conversation_id=selected_conversation_id,
            response_language=response_language,
            report_kind=report_kind,
        )
        return _resolve_report_view(live, view=view)

    @app.get("/missions", response_model=MissionListResponse)
    def list_missions(request: Request, lightweight: bool = Query(default=False)) -> MissionListResponse:
        owner, _is_admin = _tenant_owner_from_request(request)
        # Fixed-key TTL cache, mirroring /engagements.  A mutation-versioned
        # key turned every active run into a full rebuild of every historical
        # Engagement projection (seconds of event-ledger replay per poll), and
        # the Web console polls this route every few seconds.  Product
        # mutations still invalidate the cache explicitly; the remainder is
        # bounded by the cache's own max age.
        cache_key = f"missions:{owner or 'system'}:{'lightweight' if lightweight else 'full'}"
        def _build_mission_list() -> MissionListResponse:
            projection_started = time.monotonic()
            records = active_store.list_engagements(owner_user_id=owner)
            events_by_engagement: dict[str, tuple[Any, ...]] = {}
            if lightweight:
                lightweight_events = (
                    *active_store.list_events_by_types_globally(
                        LIGHTWEIGHT_MISSION_EVENT_TYPES
                    ),
                    *active_store.list_latest_events_by_type_globally(
                        "agent_framework.graph_run"
                    ),
                )
                for event in lightweight_events:
                    events_by_engagement.setdefault(event.engagement_id, ())
                    events_by_engagement[event.engagement_id] = (
                        *events_by_engagement[event.engagement_id],
                        event,
                    )
                host_runs_by_engagement: dict[str, tuple[Any, ...]] = {}
                for host_run in active_store.list_host_runs_globally():
                    host_runs_by_engagement.setdefault(host_run.engagement_id, ())
                    host_runs_by_engagement[host_run.engagement_id] = (
                        *host_runs_by_engagement[host_run.engagement_id],
                        host_run,
                    )

            def _visible_missions(record: Any) -> tuple[Any, ...]:
                if lightweight:
                    return build_lightweight_mission_list(
                        engagement=record,
                        host_runs=host_runs_by_engagement.get(record.engagement_id, ()),
                        events=events_by_engagement.get(record.engagement_id, ()),
                    )
                return _visible_mission_list(record.engagement_id)

            if lightweight:
                missions = tuple(
                    mission
                    for record in records
                    for mission in _visible_missions(record)
                )
            else:
                per_engagement = engagement_fanout_map(_visible_missions, records)
                missions = tuple(mission for group in per_engagement for mission in group)
            result = MissionListResponse(
                missions=tuple(sorted(missions, key=lambda item: (item.updated_at, item.created_at), reverse=True))
            )
            time_list_projection(
                "missions",
                projection_started,
                detail=f"engagements={len(records)} missions={len(result.missions)}",
            )
            return result

        # Same reading as /engagements: ~16s across 27 projects, polled by the console.
        return missions_view_cache.serve(cache_key, _build_mission_list)
    @app.get("/engagements/{engagement_id}/missions", response_model=MissionListResponse)
    def list_engagement_missions(engagement_id: str) -> MissionListResponse:
        def _visible_mission_list_for_engagement():
            projection = current_mission_projection(engagement_id)
            archived_conversation_ids = {
                conversation.conversation_id
                for conversation in projection.conversations
                if conversation.archived
            }
            return tuple(
                mission
                for mission in projection.missions
                if str(mission.primary_conversation_id or "") not in archived_conversation_ids
            )

        return MissionListResponse(missions=_visible_mission_list_for_engagement())
    @app.get(
        "/engagements/{engagement_id}/missions/{mission_id}",
        response_model=MissionDetailResponse,
    )
    def get_engagement_mission(engagement_id: str, mission_id: str) -> MissionDetailResponse:
        """Read a Mission from its known Engagement without a global scan.

        The Web client already carries both identifiers. Keeping this scoped
        route avoids rebuilding every historical Engagement projection merely
        to resolve a Mission id.
        """
        projection = current_mission_projection(engagement_id)
        mission = next((item for item in projection.missions if item.mission_id == mission_id), None)
        if mission is None:
            raise ValueError(f"unknown mission {mission_id} in engagement {engagement_id}")
        return MissionDetailResponse(
            mission=mission,
            conversations=tuple(item for item in projection.conversations if item.mission_id == mission_id),
            graph_runs=tuple(item for item in projection.graph_runs if item.mission_id == mission_id),
            action_requests=tuple(item for item in projection.action_requests if item.mission_id == mission_id),
        )
    @app.get("/missions/{mission_id}", response_model=MissionDetailResponse)
    def get_mission(mission_id: str) -> MissionDetailResponse:
        _engagement_id, mission, projection = locate_mission(mission_id)
        return MissionDetailResponse(
            mission=mission,
            conversations=tuple(item for item in projection.conversations if item.mission_id == mission_id),
            graph_runs=tuple(item for item in projection.graph_runs if item.mission_id == mission_id),
            action_requests=tuple(item for item in projection.action_requests if item.mission_id == mission_id),
        )
    @app.get("/missions/{mission_id}/conversations")
    def list_mission_conversations(mission_id: str) -> dict[str, object]:
        _engagement_id, _mission, projection = locate_mission(mission_id)
        return {
            "mission_id": mission_id,
            "conversations": [
                item.model_dump(mode="json") for item in projection.conversations if item.mission_id == mission_id
            ],
        }
    @app.get("/missions/{mission_id}/report", response_model=EngagementReportResponse)
    def get_mission_report(
        mission_id: str,
        language: str = Query("en-US"),
        conversation_id: str = Query(default="", max_length=180),
        kind: Literal["results", "audit"] = Query("results"),
        view: Literal["live", "latest", "final"] = Query("live"),
    ) -> EngagementReportResponse:
        response_language = normalize_response_language(language)
        cached_scope = _load_mission_report_scopes().get(mission_id)
        if cached_scope and cached_scope.get("engagement_id") and cached_scope.get("conversation_id"):
            engagement_id = cached_scope["engagement_id"]
            selected_conversation_id = cached_scope["conversation_id"]
            mission = None
            projection = None
        else:
            engagement_id, mission, projection = locate_mission(mission_id)
            selected_conversation_id = _mission_conversation_id(
                mission=mission,
                projection=projection,
                requested_conversation_id=conversation_id,
            )
        return _mission_report_response(
            engagement_id=engagement_id,
            mission_id=mission_id,
            selected_conversation_id=selected_conversation_id,
            response_language=response_language,
            report_kind=kind,
            view=view,
        )
    @app.get(
        "/engagements/{engagement_id}/missions/{mission_id}/report",
        response_model=EngagementReportResponse,
    )
    def get_engagement_mission_report(
        engagement_id: str,
        mission_id: str,
        language: str = Query("en-US"),
        conversation_id: str = Query(default="", max_length=180),
        kind: Literal["results", "audit"] = Query("results"),
        view: Literal["live", "latest", "final"] = Query("live"),
    ) -> EngagementReportResponse:
        active_store.get_engagement(engagement_id)
        projection = current_mission_projection(engagement_id)
        mission = next((item for item in projection.missions if item.mission_id == mission_id), None)
        if mission is None:
            raise ValueError(f"unknown mission {mission_id} in engagement {engagement_id}")
        selected_conversation_id = _mission_conversation_id(
            mission=mission,
            projection=projection,
            requested_conversation_id=conversation_id,
        )
        return _mission_report_response(
            engagement_id=engagement_id,
            mission_id=mission_id,
            selected_conversation_id=selected_conversation_id,
            response_language=normalize_response_language(language),
            report_kind=kind,
            view=view,
        )
    @app.get("/missions/{mission_id}/report.csv", response_class=PlainTextResponse)
    def download_mission_report_findings(
        mission_id: str,
        language: str = Query("en-US"),
        conversation_id: str = Query(default="", max_length=180),
        kind: Literal["results", "audit"] = Query("results"),
        view: Literal["live", "latest", "final"] = Query("latest"),
        level: Literal["confirmed", "candidate", "all"] = Query("confirmed"),
    ) -> PlainTextResponse:
        """Download the mission-scope confirmed findings as CSV."""

        engagement_id, mission, projection = locate_mission(mission_id)
        selected_conversation_id = _mission_conversation_id(
            mission=mission,
            projection=projection,
            requested_conversation_id=conversation_id,
        )
        report = _mission_report_response(
            engagement_id=engagement_id,
            mission_id=mission_id,
            selected_conversation_id=selected_conversation_id,
            response_language=normalize_response_language(language),
            report_kind=kind,
            view=view,
        )
        rows_report = report
        source = "snapshot" if report.sections else "live"
        return PlainTextResponse(
            findings_csv(rows_report, level=level),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{export_filename(report, extension="csv", level=level)}"',
                "X-NetSec-Report-Id": report.report_id,
                "X-NetSec-Report-Lifecycle": report.lifecycle_status,
                "X-NetSec-Report-Revision": str(report.revision),
                "X-NetSec-Findings-Level": level,
                "X-NetSec-Findings-Rows": str(len(findings_for_level(rows_report, level))),
                "X-NetSec-Export-Source": source,
            },
        )
    @app.get("/missions/{mission_id}/report.pdf")
    def download_mission_report_pdf(
        mission_id: str,
        language: str = Query("en-US"),
        conversation_id: str = Query(default="", max_length=180),
        kind: Literal["results", "audit"] = Query("results"),
        view: Literal["live", "latest", "final"] = Query("latest"),
    ) -> Response:
        """Server-rendered PDF of the mission-scope report."""

        engagement_id, mission, projection = locate_mission(mission_id)
        selected_conversation_id = _mission_conversation_id(
            mission=mission,
            projection=projection,
            requested_conversation_id=conversation_id,
        )
        report = _mission_report_response(
            engagement_id=engagement_id,
            mission_id=mission_id,
            selected_conversation_id=selected_conversation_id,
            response_language=normalize_response_language(language),
            report_kind=kind,
            view=view,
        )
        # No model body means no deliverable; the notice says so instead of assembling one
        #
        body = markdown_export(report, fallback=missing_narrative_notice(report, language=language))
        try:
            payload = pdf_for_report(
                report,
                body_markdown=body,
                language=language,
                scope_label=report.report_level,
            )
        except ReportPdfUnavailable as exc:
            raise ContractViolation(str(exc)) from exc
        except Exception as exc:  # noqa: BLE001 - the renderer is an external process
            raise ContractViolation(f"PDF rendering failed: {exc}") from exc
        return Response(
            content=payload,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{export_filename(report, extension="pdf")}"',
                "X-NetSec-Report-Id": report.report_id,
                "X-NetSec-Report-Lifecycle": report.lifecycle_status,
                "X-NetSec-Report-Revision": str(report.revision),
                "X-NetSec-Report-Pdf-Bytes": str(len(payload)),
            },
        )
    @app.get("/missions/{mission_id}/reports", response_model=ReportLifecycleListResponse)
    def list_mission_reports(
        mission_id: str,
        conversation_id: str = Query(default="", max_length=180),
        language: str = Query("en-US"),
        kind: Literal["results", "audit"] = Query("results"),
    ) -> ReportLifecycleListResponse:
        cached_scope = _load_mission_report_scopes().get(mission_id)
        if cached_scope and cached_scope.get("engagement_id") and cached_scope.get("conversation_id"):
            engagement_id = cached_scope["engagement_id"]
            selected_conversation_id = cached_scope["conversation_id"]
        else:
            engagement_id, mission, projection = locate_mission(mission_id)
            selected_conversation_id = _mission_conversation_id(
                mission=mission,
                projection=projection,
                requested_conversation_id=conversation_id,
            )
        lifecycle = _report_lifecycle_projection(
            engagement_id=engagement_id,
            mission_id=mission_id,
            conversation_id=selected_conversation_id,
            document_id=report_document_id(
                engagement_id,
                mission_id,
                selected_conversation_id,
                normalize_response_language(language),
                report_kind=kind,
            ),
            active_store=active_store,
        )
        if lifecycle.revisions:
            return lifecycle
        fallback = _project_mission_fallback(
            engagement_id=engagement_id,
            mission_id=mission_id,
            selected_conversation_id=selected_conversation_id,
            response_language=normalize_response_language(language),
            report_kind=kind,
        )
        return fallback if fallback.revisions else lifecycle
    @app.get(
        "/engagements/{engagement_id}/missions/{mission_id}/reports",
        response_model=ReportLifecycleListResponse,
    )
    def list_engagement_mission_reports(
        engagement_id: str,
        mission_id: str,
        conversation_id: str = Query(default="", max_length=180),
        language: str = Query("en-US"),
        kind: Literal["results", "audit"] = Query("results"),
    ) -> ReportLifecycleListResponse:
        active_store.get_engagement(engagement_id)
        projection = current_mission_projection(engagement_id)
        mission = next((item for item in projection.missions if item.mission_id == mission_id), None)
        if mission is None:
            raise ValueError(f"unknown mission {mission_id} in engagement {engagement_id}")
        selected_conversation_id = _mission_conversation_id(
            mission=mission,
            projection=projection,
            requested_conversation_id=conversation_id,
        )
        lifecycle = _report_lifecycle_projection(
            engagement_id=engagement_id,
            mission_id=mission_id,
            conversation_id=selected_conversation_id,
            document_id=report_document_id(
                engagement_id,
                mission_id,
                selected_conversation_id,
                normalize_response_language(language),
                report_kind=kind,
            ),
            active_store=active_store,
        )
        if lifecycle.revisions:
            return lifecycle
        fallback = _project_mission_fallback(
            engagement_id=engagement_id,
            mission_id=mission_id,
            selected_conversation_id=selected_conversation_id,
            response_language=normalize_response_language(language),
            report_kind=kind,
        )
        return fallback if fallback.revisions else lifecycle
    @app.post("/missions/{mission_id}/reports:draft", response_model=EngagementReportResponse)
    def create_mission_report_draft(
        mission_id: str,
        request: ReportDraftRequest,
    ) -> EngagementReportResponse:
        live = current_mission_report(
            mission_id,
            conversation_id=request.conversation_id,
            response_language=request.response_language,
            report_kind=request.report_kind,
        )
        return _create_persisted_report_draft(live, actor_id=request.actor_id, note=request.note)
    @app.get("/missions/{mission_id}/report.md", response_class=PlainTextResponse)
    def download_mission_report_markdown(
        mission_id: str,
        language: str = Query("en-US"),
        conversation_id: str = Query(default="", max_length=180),
        kind: Literal["results", "audit"] = Query("results"),
        view: Literal["live", "latest", "final"] = Query("latest"),
        allow_unfinalized: bool = Query(False),
    ) -> PlainTextResponse:
        """Download the mission-scope report markdown.

        Same contract as the engagement route: ``latest`` by default (which is
        the persisted revision when one exists and the live report otherwise).
        A report whose body the model has not written yet downloads as the
        notice that says so, never as a platform-assembled document.
        """

        effective_view = "latest" if allow_unfinalized else view
        engagement_id, mission, projection = locate_mission(mission_id)
        selected_conversation_id = _mission_conversation_id(
            mission=mission,
            projection=projection,
            requested_conversation_id=conversation_id,
        )
        report = _mission_report_response(
            engagement_id=engagement_id,
            mission_id=mission_id,
            selected_conversation_id=selected_conversation_id,
            response_language=normalize_response_language(language),
            report_kind=kind,
            view=effective_view,
        )
        markdown = markdown_export(report, fallback=missing_narrative_notice(report, language=language))
        if not markdown.strip():
            raise ContractViolation("report markdown export is empty: no report content is available yet")
        return PlainTextResponse(
            markdown,
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{markdown_report_filename(report)}"',
                "X-NetSec-Report-Id": report.report_id,
                "X-NetSec-Report-Source-Sha256": report.source_sha256,
                "X-NetSec-Report-Markdown-Sha256": report.markdown_sha256,
                "X-NetSec-Report-Lifecycle": report.lifecycle_status,
                "X-NetSec-Report-Revision": str(report.revision),
            },
        )
    @app.get("/missions/{mission_id}/skills:selection", response_model=EngagementSkillSelectionResponse)
    def get_mission_skill_selection(
        mission_id: str,
        conversation_id: str = Query(default="", max_length=180),
    ) -> EngagementSkillSelectionResponse:
        engagement_id, mission, projection = locate_mission(mission_id)
        selected_conversation_id = _mission_conversation_id(
            mission=mission,
            projection=projection,
            requested_conversation_id=conversation_id,
        )
        skill_refs, event = _engagement_skill_selection(
            active_store.list_events(engagement_id),
            mission_id=mission_id,
            conversation_id=selected_conversation_id,
        )
        return EngagementSkillSelectionResponse(
            engagement_id=engagement_id,
            mission_id=mission_id,
            conversation_id=selected_conversation_id,
            skill_refs=skill_refs,
            event=event,
        )
    @app.put("/missions/{mission_id}/skills:selection", response_model=EngagementSkillSelectionResponse)
    def update_mission_skill_selection(
        mission_id: str,
        request: EngagementSkillSelectionRequest,
    ) -> EngagementSkillSelectionResponse:
        engagement_id, mission, projection = locate_mission(mission_id)
        conversation_id = _mission_conversation_id(
            mission=mission,
            projection=projection,
            requested_conversation_id=request.conversation_id,
        )
        scoped_request = request.model_copy(
            update={
                "mission_id": mission_id,
                "conversation_id": conversation_id,
            }
        )
        return update_engagement_skill_selection(engagement_id, scoped_request)
    @app.get("/missions/{mission_id}/knowledge:selection", response_model=MissionKnowledgeSelectionResponse)
    def get_mission_knowledge_selection(
        mission_id: str,
        conversation_id: str = Query(default="", max_length=180),
    ) -> MissionKnowledgeSelectionResponse:
        engagement_id, mission, projection = locate_mission(mission_id)
        selected_conversation_id = _mission_conversation_id(
            mission=mission,
            projection=projection,
            requested_conversation_id=conversation_id,
        )
        refs, event = _mission_knowledge_selection(
            active_store.list_events(engagement_id),
            mission_id=mission_id,
            conversation_id=selected_conversation_id,
        )
        return MissionKnowledgeSelectionResponse(
            engagement_id=engagement_id,
            mission_id=mission_id,
            conversation_id=selected_conversation_id,
            knowledge_refs=refs,
            event=event,
        )
    @app.put("/missions/{mission_id}/knowledge:selection", response_model=MissionKnowledgeSelectionResponse)
    def update_mission_knowledge_selection(
        mission_id: str,
        request: MissionKnowledgeSelectionRequest,
    ) -> MissionKnowledgeSelectionResponse:
        engagement_id, mission, projection = locate_mission(mission_id)
        conversation_id = _mission_conversation_id(
            mission=mission,
            projection=projection,
            requested_conversation_id=request.conversation_id,
        )
        selected = tuple(dict.fromkeys(ref.strip().lower() for ref in request.knowledge_refs if ref.strip()))
        invalid: list[str] = []
        for source_id in selected:
            try:
                source, _chunks = active_knowledge_registry.find_source(
                    source_id,
                    statuses=(KnowledgeStatus.ACTIVE,),
                )
            except FileNotFoundError:
                invalid.append(source_id)
                continue
            if source.ttl_state() == "expired":
                invalid.append(source_id)
        if invalid:
            raise ContractViolation(
                "Only active, non-expired Knowledge sources can be attached to a Mission: " + ", ".join(invalid)
            )
        graph_run_id = _mission_conversation_graph_run_id(
            mission=mission,
            projection=projection,
            conversation_id=conversation_id,
        )
        event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_context.knowledge_selected",
            actor=request.actor_id,
            mission_id=mission_id,
            conversation_id=conversation_id,
            graph_run_id=graph_run_id,
            payload={
                "schema_version": "netsec.mission_knowledge_selection/1",
                "mission_id": mission_id,
                "conversation_id": conversation_id,
                "knowledge_refs": list(selected),
                "reason": request.reason,
            },
        )
        return MissionKnowledgeSelectionResponse(
            engagement_id=engagement_id,
            mission_id=mission_id,
            conversation_id=conversation_id,
            knowledge_refs=selected,
            event=event,
        )
