from __future__ import annotations
from .event_emitter import emit_control_plane_event

from urllib.parse import quote
from fastapi import Query
from netsec_skill_service import SkillStatus
from netsec_skill_service import (
    active_skill_user_id,
    SkillEvaluationListResponse,
    SkillEvaluationRequest,
    SkillEvaluationResponse,
    SkillExportResponse,
    SkillDiffRequest,
    SkillDiffResponse,
    SkillImportRequest,
    SkillPerformanceSummary,
    SkillABComparison,
    SkillRollbackRequest,
    SkillStatusUpdateRequest,
    SkillVersionListResponse,
)
from netsec_v2_contracts import (
    ActionRequest,
    ActionRequestStatus,
    ContractViolation,
)
from .mission_identity import (
    graph_run_id_for,
    runtime_conversation_id,
    stage1_mission_id,
)
from .missions import (
    ActionRequestDecisionRequest,
)

from typing import Any
from .app_helpers import (
    _engagement_skill_selection,
    _mission_conversation_graph_run_id,
    _mission_conversation_id,
    _recommend_skills_with_llm,
    _skill_draft_summary,
    _skill_name_from_ref,
    _skill_path_under,
    _skill_resource_summaries,
    _skill_resource_summary,
    _skill_summary,
)
from .app_models import (
    EngagementSkillSelectionRequest,
    EngagementSkillSelectionResponse,
    SkillAvailabilityRequest,
    SkillAvailabilityResponse,
    SkillDetailResponse,
    SkillDraftDistillationRequest,
    SkillDraftDistillationResponse,
    SkillDraftListResponse,
    SkillDraftReviewRequest,
    SkillLifecycleMutationResponse,
    SkillListResponse,
    SkillPluginCreateRequest,
    SkillPluginCreateResponse,
    SkillRecommendationRequest,
    SkillRecommendationResponse,
    SkillResourceContentResponse,
    SkillSearchResponse,
)


def select_engagement_skills(
    engagement_id: str,
    request: EngagementSkillSelectionRequest,
    *,
    active_store: Any,
    active_skill_registry: Any,
    current_mission_projection: Any,
) -> EngagementSkillSelectionResponse:
    active_store.get_engagement(engagement_id)
    mission_id = request.mission_id or stage1_mission_id(engagement_id)
    conversation_id = request.conversation_id or runtime_conversation_id(
        engagement_id, "supervisor"
    )
    approved_names = {
        skill.name for skill in active_skill_registry.list_skills()
    }
    selected = tuple(
        dict.fromkeys(ref.strip() for ref in request.skill_refs if ref.strip())
    )
    unknown = tuple(ref for ref in selected if ref not in approved_names)
    if unknown:
        raise ContractViolation(
            "Only approved Skills can be attached to an engagement: "
            + ", ".join(unknown)
        )
    projection = current_mission_projection(engagement_id)
    mission = next(
        (item for item in projection.missions if item.mission_id == mission_id),
        None,
    )
    if mission is None and mission_id != stage1_mission_id(engagement_id):
        raise ContractViolation(
            f"unknown Mission {mission_id} for engagement {engagement_id}"
        )
    if mission is not None:
        conversation_id = _mission_conversation_id(
            mission=mission,
            projection=projection,
            requested_conversation_id=conversation_id,
        )
        graph_run_id = _mission_conversation_graph_run_id(
            mission=mission,
            projection=projection,
            conversation_id=conversation_id,
        )
    else:
        # Direct/legacy engagements may not carry a Stage-1 Mission yet. The
        # selection event remains the durable attachment until one exists.
        conversation_id = request.conversation_id or runtime_conversation_id(
            engagement_id, "supervisor"
        )
        graph_run_id = graph_run_id_for(conversation_id, "")
    event = emit_control_plane_event(
        active_store,
        engagement_id,
        event_type="agent_context.skills_selected",
        actor=request.actor_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
        graph_run_id=graph_run_id,
        payload={
            "schema_version": "netsec.mission_skill_selection/1",
            "mission_id": mission_id,
            "conversation_id": conversation_id,
            "skill_refs": list(selected),
            "loaded_skill_refs": list(selected),
            "reason": request.reason,
        },
    )
    return EngagementSkillSelectionResponse(
        engagement_id=engagement_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
        skill_refs=selected,
        event=event,
    )



def register_skills_routes(
    app: Any,
    *,
    _distill_skill_draft_from_web_assessment: Any,
    _ensure_skill_publication_action_request: Any,
    active_model_config_store: Any,
    active_skill_draft_store: Any,
    active_skill_learning_store: Any,
    active_skill_lifecycle_store: Any,
    active_skill_registry: Any,
    active_store: Any,
    current_mission_projection: Any,
    decide_action_request: Any,
) -> None:
    _skills_list_cache = {}

    def _invalidate_skills_list_cache() -> None:
        _skills_list_cache.clear()

    def _skill_enabled(registry: Any, skill_name: str) -> bool:
        try:
            return bool(registry.is_enabled(skill_name))
        except (FileNotFoundError, OSError, ValueError):
            return False

    @app.get("/skills", response_model=SkillListResponse)
    def list_skills(include_non_production: bool = False) -> SkillListResponse:
        """The skill catalog, cached for one minute.

        Measured 2026-10-25: the skill registry scan takes 4 seconds on every
        page mount. Skills change rarely, so a short TTL keeps the page
        responsive without hiding a new skill for more than a minute.
        """
        import time as _time

        cache_key = (include_non_production, active_skill_user_id())
        now = _time.monotonic()
        cached = _skills_list_cache.get(cache_key)
        if cached and now - cached[1] < 60.0:
            return cached[0]

        statuses = tuple(SkillStatus) if include_non_production else (SkillStatus.APPROVED,)
        skills = active_skill_registry.list_skills(statuses=statuses, include_disabled=True)
        if not include_non_production:
            curated = tuple(
                skill
                for skill in skills
                if skill.kind.value == "experience"
                or skill.metadata.get("upstream") == "cyberstrike"
                or not _skill_path_under(skill, "cyberstrike")
            )
            result = SkillListResponse(
                skills=tuple(
                    _skill_summary(skill, enabled=active_skill_registry.is_enabled(skill.name))
                    for skill in curated
                ),
                total_skills=active_skill_registry.library_total(),
            )
        else:
            result = SkillListResponse(
                skills=tuple(
                    _skill_summary(skill, enabled=active_skill_registry.is_enabled(skill.name))
                    for skill in skills
                ),
                total_skills=active_skill_registry.library_total(),
            )
        _skills_list_cache[cache_key] = (result, now)
        return result
    @app.get("/skills:search", response_model=SkillSearchResponse)
    def search_skills(
        q: str = Query(default="", min_length=1, max_length=200),
        limit: int = Query(default=30, ge=1, le=100),
    ) -> SkillSearchResponse:
        query = q.strip()
        if not query:
            return SkillSearchResponse(query=query, total=0, skills=())
        ranked = active_skill_registry.search(query, max_results=limit)
        return SkillSearchResponse(
            query=query,
            total=len(ranked),
            skills=tuple(
                _skill_summary(skill, enabled=active_skill_registry.is_enabled(skill.name))
                for skill, _score, _reasons in ranked
            ),
        )
    @app.post("/skills", response_model=SkillPluginCreateResponse)
    def create_skill_plugin(request: SkillPluginCreateRequest) -> SkillPluginCreateResponse:
        try:
            skill, path = active_skill_registry.create_plugin(
                name=request.name,
                description=request.description,
                body=request.body,
                replace_existing=request.replace_existing,
            )
        except (FileExistsError, OSError, TypeError, ValueError) as exc:
            raise ContractViolation(str(exc)) from exc
        active_skill_registry.set_enabled(skill.name, True)
        _invalidate_skills_list_cache()
        return SkillPluginCreateResponse(
            skill=_skill_summary(skill, enabled=True),
            path=str(path),
        )
    @app.get("/skills/{skill_name}/detail", response_model=SkillDetailResponse)
    def get_skill_detail(skill_name: str) -> SkillDetailResponse:
        try:
            skill = active_skill_registry.get_skill(skill_name, include_disabled=True)
            enabled = active_skill_registry.is_enabled(skill.name)
        except FileNotFoundError:
            try:
                skill = active_skill_draft_store.get_draft(skill_name)
            except FileNotFoundError as exc:
                raise ContractViolation(str(exc)) from exc
            enabled = False
        return SkillDetailResponse(
            skill=_skill_summary(skill, enabled=enabled),
            body=skill.body,
            resource_uri=f"netsec://skills/{quote(skill.name, safe='')}",
            resources=_skill_resource_summaries(active_skill_registry, skill.name),
            metadata=dict(skill.metadata),
        )
    @app.get(
        "/skills/{skill_name}/resources/{resource_path:path}",
        response_model=SkillResourceContentResponse,
    )
    def get_skill_resource(skill_name: str, resource_path: str) -> SkillResourceContentResponse:
        try:
            metadata, content = active_skill_registry.read_resource(skill_name, resource_path, allow_disabled=True)
        except (FileNotFoundError, OSError, UnicodeError, ValueError) as exc:
            raise ContractViolation(str(exc)) from exc
        summary = _skill_resource_summary(skill_name, metadata)
        return SkillResourceContentResponse(
            skill_name=skill_name,
            resource=summary,
            content=content,
            truncated=bool(metadata.get("truncated")),
        )
    @app.put("/skills/{skill_name}:availability", response_model=SkillAvailabilityResponse)
    def update_skill_availability(
        skill_name: str,
        request: SkillAvailabilityRequest,
    ) -> SkillAvailabilityResponse:
        try:
            skill = active_skill_registry.set_enabled(skill_name, request.enabled)
        except FileNotFoundError as exc:
            raise ContractViolation(str(exc)) from exc
        if not request.enabled:
            for engagement in active_store.list_engagements():
                events = active_store.list_events(engagement.engagement_id)
                selection_scopes: dict[tuple[str, str], str] = {
                    (
                        stage1_mission_id(engagement.engagement_id),
                        runtime_conversation_id(engagement.engagement_id, "supervisor"),
                    ): graph_run_id_for(
                        runtime_conversation_id(engagement.engagement_id, "supervisor")
                    )
                }
                # A Runtime Conversation is not the source of truth for a
                # persisted selection. Directly-created Engagements and
                # transient branches may not have a projected Conversation yet,
                # so derive every selection scope from the durable event
                # ledger as well.
                for event in events:
                    if event.event_type != "agent_context.skills_selected":
                        continue
                    mission_id = str(event.mission_id or "")
                    conversation_id = str(event.conversation_id or "")
                    if not mission_id or not conversation_id:
                        continue
                    selection_scopes[(mission_id, conversation_id)] = (
                        str(event.graph_run_id or "")
                        or graph_run_id_for(conversation_id)
                    )
                for (mission_id, conversation_id), graph_run_id in selection_scopes.items():
                    selected, _event = _engagement_skill_selection(
                        events,
                        mission_id=mission_id,
                        conversation_id=conversation_id,
                    )
                    remaining = tuple(
                        item for item in selected if _skill_name_from_ref(item) != skill.name
                    )
                    if remaining == selected:
                        continue
                    emit_control_plane_event(active_store,
                        engagement.engagement_id,
                        event_type="agent_context.skills_selected",
                        actor=request.actor_id,
                        mission_id=mission_id,
                        conversation_id=conversation_id,
                        graph_run_id=graph_run_id,
                        payload={
                            "schema_version": "netsec.mission_skill_selection/1",
                            "mission_id": mission_id,
                            "conversation_id": conversation_id,
                            "skill_refs": list(remaining),
                            "loaded_skill_refs": list(remaining),
                            "reason": f"Skill {skill.name} was disabled globally.",
                        },
                    )
        return SkillAvailabilityResponse(
            skill=_skill_summary(skill, enabled=request.enabled),
        )
    @app.post("/skills:recommend", response_model=SkillRecommendationResponse)
    def recommend_skills(request: SkillRecommendationRequest) -> SkillRecommendationResponse:
        return _recommend_skills_with_llm(
            request,
            skill_registry=active_skill_registry,
            model_config_store=active_model_config_store,
            environ=active_model_config_store.effective_environment(),
        )
    @app.get(
        "/engagements/{engagement_id}/skills:selection",
        response_model=EngagementSkillSelectionResponse,
    )
    def get_engagement_skill_selection(engagement_id: str) -> EngagementSkillSelectionResponse:
        active_store.get_engagement(engagement_id)
        mission_id = stage1_mission_id(engagement_id)
        conversation_id = runtime_conversation_id(engagement_id, "supervisor")
        skill_refs, event = _engagement_skill_selection(
            active_store.list_events(engagement_id),
            mission_id=mission_id,
            conversation_id=conversation_id,
        )
        visible_skill_refs = tuple(
            ref
            for ref in skill_refs
            if _skill_enabled(active_skill_registry, _skill_name_from_ref(ref))
        )
        return EngagementSkillSelectionResponse(
            engagement_id=engagement_id,
            mission_id=mission_id,
            conversation_id=conversation_id,
            skill_refs=visible_skill_refs,
            event=event if visible_skill_refs == skill_refs else None,
        )
    @app.put(
        "/engagements/{engagement_id}/skills:selection",
        response_model=EngagementSkillSelectionResponse,
    )
    def update_engagement_skill_selection(
        engagement_id: str,
        request: EngagementSkillSelectionRequest,
    ) -> EngagementSkillSelectionResponse:
        return select_engagement_skills(
            engagement_id,
            request,
            active_store=active_store,
            active_skill_registry=active_skill_registry,
            current_mission_projection=current_mission_projection,
        )
    @app.get("/skills/drafts", response_model=SkillDraftListResponse)
    def list_skill_drafts() -> SkillDraftListResponse:
        return SkillDraftListResponse(
            drafts=tuple(_skill_draft_summary(record) for record in active_skill_draft_store.list_draft_records())
        )
    @app.post(
        "/engagements/{engagement_id}/skills/drafts/{skill_name}:request-publication",
        response_model=ActionRequest,
    )
    def request_skill_publication_review(
        engagement_id: str,
        skill_name: str,
        actor_id: str = Query(default="operator", min_length=1, max_length=120),
    ) -> ActionRequest:
        active_store.get_engagement(engagement_id)
        try:
            return _ensure_skill_publication_action_request(
                engagement_id,
                skill_name,
                actor_id=actor_id,
            )
        except FileNotFoundError as exc:
            raise ContractViolation(str(exc)) from exc
    @app.post("/skills/drafts/{skill_name}:review")
    def review_skill_draft(
        skill_name: str,
        request: SkillDraftReviewRequest,
    ) -> dict[str, object]:
        """Review a draft from the Skills product page without changing task focus.

        Distillation creates a durable Skill publication ActionRequest on the
        source Mission.  The global Skills page resolves that immutable gate
        from the draft identity, preserving the original conversation and
        graph lineage even when the operator is currently viewing another
        task.
        """

        try:
            record = active_skill_draft_store.get_draft_record(skill_name)
        except FileNotFoundError as exc:
            raise ContractViolation(str(exc)) from exc

        publication_action: ActionRequest | None = None
        source_engagement_id = ""
        for engagement in active_store.list_engagements():
            projection = current_mission_projection(engagement.engagement_id)
            publication_action = next(
                (
                    item
                    for item in projection.action_requests
                    if item.gate_type == "skill_publication"
                    and item.status in {
                        ActionRequestStatus.PROPOSED,
                        ActionRequestStatus.WAITING_USER,
                        ActionRequestStatus.FAILED,
                    }
                    and str(item.resume_payload.get("skill_name") or "") == record.skill.name
                    and str(item.resume_payload.get("skill_version") or "") == record.skill.version
                ),
                None,
            )
            if publication_action is not None:
                source_engagement_id = engagement.engagement_id
                break

        if publication_action is None:
            source_ref = str(record.skill.source_run_id or "").strip()
            for engagement in active_store.list_engagements():
                events = active_store.list_events(engagement.engagement_id)
                host_runs = active_store.list_host_runs(engagement.engagement_id)
                if (
                    engagement.engagement_id == source_ref
                    or any(run.run_id == source_ref or run.graph_run_id == source_ref for run in host_runs)
                    or any(
                        event.run_id == source_ref or event.graph_run_id == source_ref
                        for event in events
                    )
                ):
                    source_engagement_id = engagement.engagement_id
                    break
            if not source_engagement_id:
                raise ContractViolation(
                    f"Skill draft {record.skill.name} has no durable source Mission publication gate"
                )
            publication_action = _ensure_skill_publication_action_request(
                source_engagement_id,
                record.skill.name,
                actor_id=request.actor_id,
                source_run_id=source_ref,
            )

        return decide_action_request(
            publication_action.action_request_id,
            ActionRequestDecisionRequest(
                decision=request.decision,
                actor_id=request.actor_id,
                reason=request.notes
                or (
                    "Operator approved the experience Skill from Skill management."
                    if request.decision == "approve"
                    else "Operator rejected the experience Skill from Skill management."
                ),
                resume_payload={},
            ),
        )
    @app.post("/engagements/{engagement_id}/skills:draft", response_model=SkillDraftDistillationResponse)
    def distill_skill_draft(
        engagement_id: str,
        request: SkillDraftDistillationRequest,
    ) -> SkillDraftDistillationResponse:
        return _distill_skill_draft_from_web_assessment(
            engagement_id,
            actor_id=request.actor_id,
            name=request.name,
            title=request.title,
            source_run_id=request.source_run_id,
            success_level=request.success_level,
            include_host_runs=request.include_host_runs,
            event_type_prefix="skill.draft",
        )
    @app.post("/skills:import", response_model=SkillLifecycleMutationResponse)
    def import_skill(request: SkillImportRequest) -> SkillLifecycleMutationResponse:
        try:
            skill, path = active_skill_lifecycle_store.import_skill(request)
        except (ValueError, FileNotFoundError) as exc:
            raise ContractViolation(str(exc)) from exc
        return SkillLifecycleMutationResponse(skill=skill, path=str(path))
    @app.get("/skills/{skill_name}:export", response_model=SkillExportResponse)
    def export_skill(skill_name: str) -> SkillExportResponse:
        try:
            return active_skill_lifecycle_store.export_skill(skill_name)
        except FileNotFoundError as exc:
            raise ContractViolation(str(exc)) from exc
    @app.get("/skills/{skill_name}/versions", response_model=SkillVersionListResponse)
    def list_skill_versions(skill_name: str) -> SkillVersionListResponse:
        return active_skill_lifecycle_store.list_skill_versions(skill_name)
    @app.post("/skills/{skill_name}/versions:diff", response_model=SkillDiffResponse)
    def diff_skill_versions(skill_name: str, request: SkillDiffRequest) -> SkillDiffResponse:
        try:
            return active_skill_lifecycle_store.diff_skill_versions(skill_name, request)
        except (FileNotFoundError, ValueError) as exc:
            raise ContractViolation(str(exc)) from exc
    @app.post("/skills/{skill_name}:rollback", response_model=SkillLifecycleMutationResponse)
    def rollback_skill(skill_name: str, request: SkillRollbackRequest) -> SkillLifecycleMutationResponse:
        try:
            skill, path = active_skill_lifecycle_store.rollback_skill(skill_name, request)
        except (FileNotFoundError, ValueError) as exc:
            raise ContractViolation(str(exc)) from exc
        return SkillLifecycleMutationResponse(skill=skill, path=str(path))
    @app.post("/skills/{skill_name}:status", response_model=SkillLifecycleMutationResponse)
    def update_skill_status(
        skill_name: str,
        request: SkillStatusUpdateRequest,
    ) -> SkillLifecycleMutationResponse:
        try:
            skill, path = active_skill_lifecycle_store.update_status(skill_name, request)
        except (ValueError, FileNotFoundError) as exc:
            raise ContractViolation(str(exc)) from exc
        return SkillLifecycleMutationResponse(skill=skill, path=str(path))
    @app.post("/skills/{skill_name}:evaluate", response_model=SkillEvaluationResponse)
    def evaluate_skill(
        skill_name: str,
        request: SkillEvaluationRequest,
    ) -> SkillEvaluationResponse:
        try:
            return active_skill_lifecycle_store.evaluate_skill(skill_name, request)
        except FileNotFoundError as exc:
            raise ContractViolation(str(exc)) from exc
    @app.get("/skills/evaluations", response_model=SkillEvaluationListResponse)
    def list_skill_evaluations(skill_name: str | None = None) -> SkillEvaluationListResponse:
        return SkillEvaluationListResponse(
            evaluations=active_skill_lifecycle_store.list_evaluations(skill_name=skill_name)
        )
    @app.get("/skills/{skill_name}/performance", response_model=SkillPerformanceSummary)
    def skill_performance(skill_name: str, version: str | None = None) -> SkillPerformanceSummary:
        return active_skill_learning_store.summarize(skill_name, version)
    @app.get("/skills/{skill_name}/performance:compare", response_model=SkillABComparison)
    def compare_skill_performance(
        skill_name: str,
        left_version: str = Query(min_length=1, max_length=80),
        right_version: str = Query(min_length=1, max_length=80),
    ) -> SkillABComparison:
        return active_skill_learning_store.compare(skill_name, left_version, right_version)
