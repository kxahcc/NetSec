from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from netsec_v2_contracts import (
    AgentActionCandidateStatus,
    ContractViolation,
)
from netsec_web_intel_agent import (
    LocalWebSurfaceCommandRunner,
    WebSurfaceArtifactStore,
    WebSurfaceProbeWorker,
)
from .agent_actions import (
    collect_agent_action_candidates,
)

from typing import Any
from .app_helpers import (
    _actionable_agent_action_candidates,
    _append_web_repair_action_candidates,
    _build_agent_action_retry_preview,
    _build_agent_context_response,
    _decide_agent_action_candidate,
    _record_web_surface_probe_assessment,
    _successful_web_surface_asset_ids,
)
from .app_models import (
    AgentActionCandidateListResponse,
    AgentActionCandidateMutationResponse,
    AgentActionDecisionRequest,
    AgentActionRetryPreviewResponse,
    AgentActionRetryRequest,
    AgentActionRetryResponse,
    AgentContextRequest,
)



def register_engagement_agent_actions_routes(
    app: Any,
    *,
    _distill_skill_draft_from_web_assessment: Any,
    active_knowledge_catalog_store: Any,
    active_knowledge_embedding_provider: Any,
    active_knowledge_registry: Any,
    active_knowledge_sql_store: Any,
    active_mcp_connector_store: Any,
    active_model_config_store: Any,
    active_settings: Any,
    active_skill_registry: Any,
    active_store: Any,
    current_engagement_agent_runtime: Any,
) -> None:
    @app.get("/engagements/{engagement_id}/agent-actions", response_model=AgentActionCandidateListResponse)
    def list_agent_action_candidates(engagement_id: str) -> AgentActionCandidateListResponse:
        active_store.get_engagement(engagement_id)
        candidates = _actionable_agent_action_candidates(
            engagement_id,
            collect_agent_action_candidates(active_store.list_events(engagement_id)),
            host_runs=active_store.list_host_runs(engagement_id),
            runtime_snapshot_builder=current_engagement_agent_runtime,
        )
        return AgentActionCandidateListResponse(
            engagement_id=engagement_id,
            candidates=candidates,
            metrics={
                "total": len(candidates),
                "awaiting_user": sum(
                    1 for candidate in candidates if candidate.status is AgentActionCandidateStatus.AWAITING_USER
                ),
                "ready_for_retry": sum(
                    1 for candidate in candidates if candidate.status is AgentActionCandidateStatus.READY_FOR_RETRY
                ),
                "auto_retry_eligible": sum(1 for candidate in candidates if candidate.auto_retry_eligible),
                "rejected": sum(1 for candidate in candidates if candidate.status is AgentActionCandidateStatus.REJECTED),
                "completed": sum(1 for candidate in candidates if candidate.status is AgentActionCandidateStatus.COMPLETED),
            },
        )
    @app.post(
        "/engagements/{engagement_id}/agent-actions/{action_id}:approve",
        response_model=AgentActionCandidateMutationResponse,
    )
    def approve_agent_action_candidate(
        engagement_id: str,
        action_id: str,
        request: AgentActionDecisionRequest,
    ) -> AgentActionCandidateMutationResponse:
        candidate, event = _decide_agent_action_candidate(
            store=active_store,
            engagement_id=engagement_id,
            action_id=action_id,
            decision="approve",
            actor_id=request.actor_id,
            reason=request.reason,
        )
        return AgentActionCandidateMutationResponse(engagement_id=engagement_id, candidate=candidate, event=event)
    @app.post(
        "/engagements/{engagement_id}/agent-actions/{action_id}:reject",
        response_model=AgentActionCandidateMutationResponse,
    )
    def reject_agent_action_candidate(
        engagement_id: str,
        action_id: str,
        request: AgentActionDecisionRequest,
    ) -> AgentActionCandidateMutationResponse:
        candidate, event = _decide_agent_action_candidate(
            store=active_store,
            engagement_id=engagement_id,
            action_id=action_id,
            decision="reject",
            actor_id=request.actor_id,
            reason=request.reason,
        )
        return AgentActionCandidateMutationResponse(engagement_id=engagement_id, candidate=candidate, event=event)
    @app.post(
        "/engagements/{engagement_id}/agent-actions/{action_id}:complete",
        response_model=AgentActionCandidateMutationResponse,
    )
    def complete_agent_action_candidate(
        engagement_id: str,
        action_id: str,
        request: AgentActionDecisionRequest,
    ) -> AgentActionCandidateMutationResponse:
        candidate, event = _decide_agent_action_candidate(
            store=active_store,
            engagement_id=engagement_id,
            action_id=action_id,
            decision="complete",
            actor_id=request.actor_id,
            reason=request.reason,
        )
        return AgentActionCandidateMutationResponse(engagement_id=engagement_id, candidate=candidate, event=event)
    @app.get(
        "/engagements/{engagement_id}/agent-actions/{action_id}/retry-preview",
        response_model=AgentActionRetryPreviewResponse,
    )
    def preview_agent_action_retry(engagement_id: str, action_id: str) -> AgentActionRetryPreviewResponse:
        return _build_agent_action_retry_preview(active_store, engagement_id, action_id)
    @app.post(
        "/engagements/{engagement_id}/agent-actions/{action_id}:retry",
        response_model=AgentActionRetryResponse,
    )
    def execute_agent_action_retry(
        engagement_id: str,
        action_id: str,
        request: AgentActionRetryRequest,
    ) -> AgentActionRetryResponse:
        preview = _build_agent_action_retry_preview(active_store, engagement_id, action_id)
        if not preview.ready:
            raise ContractViolation("retry preview is not ready: " + "; ".join(preview.blockers))
        execution_profile = preview.profile.model_copy(update={"dry_run": False})
        assets = tuple(active_store.get_asset(engagement_id, asset_id) for asset_id in preview.asset_ids)
        agent_context = _build_agent_context_response(
            engagement_id,
            AgentContextRequest(
                agent_role="web_asset_intelligence",
                asset_ids=preview.asset_ids,
                explicit_goal=f"Execute operator-approved safe retry for Agent Action {action_id}",
                include_untrusted_knowledge=True,
                include_expired_knowledge=False,
            ),
            store=active_store,
            model_config_store=active_model_config_store,
            skill_registry=active_skill_registry,
            knowledge_registry=active_knowledge_registry,
            knowledge_sql_store=active_knowledge_sql_store,
            knowledge_embedding_provider=active_knowledge_embedding_provider,
            knowledge_catalog_store=active_knowledge_catalog_store,
            tools_path=active_settings.tools_path,
            mcp_servers_path=active_mcp_connector_store.catalog_path(),
        )
        probe_run = WebSurfaceProbeWorker(
            runner=LocalWebSurfaceCommandRunner(),
            artifact_store=WebSurfaceArtifactStore(),
        ).run(
            assets,
            profile=execution_profile,
            agent_context=agent_context.model_dump(mode="json"),
        )
        assessed_asset_ids = _successful_web_surface_asset_ids(probe_run)
        assessment, assessment_event = _record_web_surface_probe_assessment(
            store=active_store,
            engagement_id=engagement_id,
            requested_asset_ids=preview.asset_ids,
            assessed_asset_ids=assessed_asset_ids,
            probe_run=probe_run,
            agent_context=agent_context,
            actor=request.actor_id,
            extra_payload={
                "source": "agent_action_retry",
                "action_id": action_id,
                "source_plan_id": preview.candidate.source_plan_id,
                "retry_preview_ready": preview.ready,
            },
        )
        _append_web_repair_action_candidates(
            store=active_store,
            engagement_id=engagement_id,
            actor="agent_retry_planner",
            probe_run=probe_run,
        )
        retry_event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_action.retry_executed",
            actor=request.actor_id,
            run_id=probe_run.run_id,
            payload={
                "schema_version": "netsec.agent_action_retry/1",
                "action_id": action_id,
                "source_plan_id": preview.candidate.source_plan_id,
                "probe_run_id": probe_run.run_id,
                "outcome": "succeeded" if not probe_run.command_failures else "degraded",
                "assessed_asset_ids": list(assessed_asset_ids),
                "planned_command_count": len(probe_run.planned_commands),
                "command_result_count": len(probe_run.command_results),
                "command_failure_count": len(probe_run.command_failures),
                "evidence_ref_count": len(probe_run.evidence_refs),
                "repair_plan": probe_run.repair_plan.model_dump(mode="json") if probe_run.repair_plan else None,
                "reason": request.reason,
            },
        )
        completed_candidate, completion_event = _decide_agent_action_candidate(
            store=active_store,
            engagement_id=engagement_id,
            action_id=action_id,
            decision="complete",
            actor_id=request.actor_id,
            reason=request.reason or f"Safe retry executed with outcome {retry_event.payload['outcome']}.",
        )
        if probe_run.evidence_refs:
            try:
                _distill_skill_draft_from_web_assessment(
                    engagement_id,
                    actor_id="skill_auto_distiller",
                    name=None,
                    title=None,
                    source_run_id=probe_run.run_id,
                    success_level="l3_candidate" if probe_run.candidate_findings else "stage1_candidate",
                    include_host_runs=False,
                    event_type_prefix="skill.auto_draft",
                )
            except ContractViolation:
                pass
        return AgentActionRetryResponse(
            engagement_id=engagement_id,
            action_id=action_id,
            candidate=completed_candidate,
            preview=preview,
            run=probe_run,
            web_surface=assessment.web_surface,
            relations=assessment.relations,
            assessment_event=assessment_event,
            retry_event=retry_event,
            completion_event=completion_event,
        )
