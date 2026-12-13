from __future__ import annotations

import hashlib
import threading
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Callable, Literal, Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field


from netsec_agent_framework import (
    AgentGraphCheckpointRecord,
    AgentGraphNodeRunRecord,
    AgentGraphRunRequest,
    AgentGraphRunResponse,
    AgentGraphRuntimeConfig,
    AgentGraphServiceCall,
    AgentGraphServiceResult,
    NetSecGraphExecutionRuntime,
    NetSecAgentGlobalState,
    build_service_node_handlers,
)
from netsec_v2_contracts import (
    ActionRequest,
    ActionRequestStatus,
    AgentEvent,
    ApprovalDecision,
    Asset,
    AssetType,
    AssetStatus,
    HostRunRecord,
    HostRunStatus,
)



from .conversation_memory import (
    ConversationMemoryQuery,
    build_conversation_memory_snapshot,
)
from .coverage_guidance import coverage_gap_guidance
from .event_emitter import emit_control_plane_event
from .status_digest import build_status_digest
from .mission_identity import (
    graph_run_id_for,
    graph_thread_id_for,
    runtime_conversation_id,
    stable_product_id,
    stage1_mission_id,
)
from .agent_runtime import (
    AgentRuntimeTask,
    AgentRuntimeTaskCreateRequest,
    task_from_create_request,
)
from .stage2_readiness import stage2_ready_assets, stage2_web_coverage_missing_assets
from .agent_framework_obligation_runtime import (
    HOST_LANE_ENTRY_GAP_EVENT as HOST_LANE_ENTRY_GAP_EVENT,
    MISSION_HANDOFF_EVENT as MISSION_HANDOFF_EVENT,
    OBLIGATION_VERDICT_REPEATED_EVENT as OBLIGATION_VERDICT_REPEATED_EVENT,
    _HOST_ONLY_ASSET_ID_PREFIXES as _HOST_ONLY_ASSET_ID_PREFIXES,
    _MAX_VERDICT_ATTEMPTS_PER_OBLIGATION as _MAX_VERDICT_ATTEMPTS_PER_OBLIGATION,
    _VERDICT_STATUSES as _VERDICT_STATUSES,
    _append_stage1_summary_event as _append_stage1_summary_event,
    _close_handed_off_obligations as _close_handed_off_obligations,
    _ensure_host_lane_run as _ensure_host_lane_run,
    _experiments_for_obligation as _experiments_for_obligation,
    _handed_off_hosts as _handed_off_hosts,
    _is_host_only_asset_id as _is_host_only_asset_id,
    _obligation_close_gate as _obligation_close_gate,
    _obligation_event_created_at as _obligation_event_created_at,
    _obligation_event_payload as _obligation_event_payload,
    _obligation_event_type as _obligation_event_type,
    _obligation_id_from_claim_id as _obligation_id_from_claim_id,
    _obligation_progress_refresher as _obligation_progress_refresher,
    _previous_verdict_for_obligation as _previous_verdict_for_obligation,
    _propose_hypotheses_once as _propose_hypotheses_once,
    _prove_obligation_by_experiment as _prove_obligation_by_experiment,
    _record_host_lane_gap as _record_host_lane_gap,
    _record_obligation_verdict as _record_obligation_verdict,
    _session_for_obligation_unit as _session_for_obligation_unit,
    _stage1_completion as _stage1_completion,
    _stage1_next_action_code as _stage1_next_action_code,
    _stage1_prioritized_selection as _stage1_prioritized_selection,
    _stage2_declared_selection as _stage2_declared_selection,
    _stage2_eligible_asset_ids as _stage2_eligible_asset_ids,
    _stage2_eligible_selection as _stage2_eligible_selection,
    _state_mission_id as _state_mission_id,
    _string_list as _string_list,
    _verdict_answer as _verdict_answer,
    _verdict_attempts_by_obligation as _verdict_attempts_by_obligation,
    _verdict_from_model as _verdict_from_model,
    _verify_batch_obligations as _verify_batch_obligations,
    _verify_one_obligation as _verify_one_obligation,
    _with_obligation_close_gate as _with_obligation_close_gate,
    _with_obligation_roles as _with_obligation_roles,
    _within_deep_test_quota as _within_deep_test_quota,
)
from .agent_framework_asset_resolution import (
    _asset_host as _asset_host,
    _auto_resolve_candidate_assets as _auto_resolve_candidate_assets,
    _host_in_scope as _host_in_scope,
    _host_of as _host_of,
    _obligation_hosts as _obligation_hosts,
    _relation_rows_from_store_events as _relation_rows_from_store_events,
    _scope_domain_roots as _scope_domain_roots,
    _service_host as _service_host,
    _stage2_batch_selection as _stage2_batch_selection,
)
from .agent_framework_read_model import (
    EngagementAgentGraphRunHistoryRecord as EngagementAgentGraphRunHistoryRecord,
    EngagementAgentGraphRunHistoryResponse as EngagementAgentGraphRunHistoryResponse,
    _all_evidence_refs as _all_evidence_refs,
    _autonomy_mode_for_risk as _autonomy_mode_for_risk,
    _dedupe_tuple as _dedupe_tuple,
    _derive_blockers as _derive_blockers,
    _derive_current_node_and_phase as _derive_current_node_and_phase,
    _derive_current_node_and_phase_raw as _derive_current_node_and_phase_raw,
    _dict as _dict,
    _dicts as _dicts,
    _durable_selected_target_ids as _durable_selected_target_ids,
    _event_digest as _event_digest,
    _extract_knowledge_refs as _extract_knowledge_refs,
    _extract_skill_refs as _extract_skill_refs,
    _freeze_mission_coverage_once as _freeze_mission_coverage_once,
    _history_record_from_event as _history_record_from_event,
    _intake_start_phase as _intake_start_phase,
    _latest_operator_intake_plan_payload as _latest_operator_intake_plan_payload,
    _latest_selected_target_ids as _latest_selected_target_ids,
    _metrics as _metrics,
    _model_dump as _model_dump,
    _next_action_code as _next_action_code,
    _operator_intake_route_payload as _operator_intake_route_payload,
    _operator_intent as _operator_intent,
    _sha256 as _sha256,
    _skill_name_from_ref as _skill_name_from_ref,
    _source_hash as _source_hash,
    _source_ids_from_knowledge_hits as _source_ids_from_knowledge_hits,
    _stage1_discovery_attempted as _stage1_discovery_attempted,
    _stage1_discovery_generation_status as _stage1_discovery_generation_status,
    _strings as _strings,
    _tool_manifest_hashes as _tool_manifest_hashes,
    _warnings as _warnings,
    _web_surface_summary as _web_surface_summary,
    build_engagement_agent_graph_run_history as build_engagement_agent_graph_run_history,
    build_engagement_agent_graph_run_history_from_store as build_engagement_agent_graph_run_history_from_store,
    graph_worker_generation_status as graph_worker_generation_status,
    web_assessment_id as web_assessment_id,
)
from .agent_framework_task_projection import (
    _EVAL_MAX_ROUNDS as _EVAL_MAX_ROUNDS,
    _EVAL_ROUTING_NODES as _EVAL_ROUTING_NODES,
    _NODE_MODEL_HINTS as _NODE_MODEL_HINTS,
    _STAGE1_TARGET_NOTE_IDS as _STAGE1_TARGET_NOTE_IDS,
    _RuntimeTaskSpec as _RuntimeTaskSpec,
    _eval_retry_spec_for_node as _eval_retry_spec_for_node,
    _evidence_judge_input_refs as _evidence_judge_input_refs,
    _host_run_evidence_lifecycle as _host_run_evidence_lifecycle,
    _host_run_requires_explicit_runtime_start as _host_run_requires_explicit_runtime_start,
    _latest_eval_report as _latest_eval_report,
    _single_host_run_id as _single_host_run_id,
    _skill_distillation_input_refs as _skill_distillation_input_refs,
    _stage1_target_batch_note as _stage1_target_batch_note,
    _task_specs_for_graph_node as _task_specs_for_graph_node,
    _web_surface_target_asset_ids as _web_surface_target_asset_ids,
    _web_target_batch as _web_target_batch,
)
from .store import ControlPlaneStore, EngagementRecord, WebAssessmentRecord

#: Worker kinds that decide *which class applies to which input unit*.  They get
#: the coverage-gap guidance on their task metadata so the applicability
# judgement is asked for where the decision is actually taken (review 03
# §4.10).  The Host run agent receives the same guidance through its own
#: host-stage guidance block.
_COVERAGE_DECIDING_WORKER_KINDS = frozenset(
    {"web_surface", "safe_validation", "attack_correlator"}
)


# G64: node-level model hints so planning/judging use the strong route and
# fast discovery/probing uses the fast route. The hint rides in task metadata
# and is resolved by the worker against the role profile's primary/fallback
# routes (or an explicit provider/model override).


class EngagementAgentFrameworkStateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.engagement_agent_framework_state/1"] = (
        "netsec.engagement_agent_framework_state/1"
    )
    engagement_id: str
    global_state: NetSecAgentGlobalState
    source_event_ids: tuple[str, ...] = Field(default_factory=tuple)
    source_sha256: str
    metrics: dict[str, int | float | str | bool] = Field(default_factory=dict)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    derived_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EngagementAgentGraphRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    explicit_goal: str = Field(default="", max_length=1200)
    max_nodes: int = Field(default=12, ge=1, le=100)
    require_langgraph: bool = False
    approved_interrupt_ids: tuple[str, ...] = Field(default_factory=tuple)
    mission_id: str = Field(default="", max_length=180)
    conversation_id: str = Field(default="", max_length=180)
    graph_run_id: str = Field(default="", max_length=180)
    graph_thread_id: str = Field(default="", max_length=180)
    parent_mission_id: str = Field(default="", max_length=180)
    resume_from_checkpoint_id: str = Field(default="", max_length=180)
    fork_from_checkpoint_id: str = Field(default="", max_length=180)
    source_thread_id: str = Field(default="", max_length=180)
    source_checkpoint_namespace: str = Field(default="", max_length=240)
    resume_payload: dict[str, Any] = Field(default_factory=dict)
    materialize_fork_only: bool = False
    branch_id: str = Field(default="", max_length=180)
    reason: str = Field(
        default="operator requested engagement-backed Agent graph dry-run",
        max_length=800,
    )
    handler_mode: Literal["binding", "production_plan"] = "production_plan"


class EngagementAgentGraphRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.engagement_agent_graph_run/1"] = (
        "netsec.engagement_agent_graph_run/1"
    )
    engagement_id: str
    state: EngagementAgentFrameworkStateResponse
    graph_run: AgentGraphRunResponse
    event: AgentEvent


def build_engagement_agent_framework_state(
    *,
    engagement: EngagementRecord,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    events: tuple[AgentEvent, ...],
    approvals: tuple[ApprovalDecision, ...],
    explicit_goal: str = "",
    branch_id: str = "",
    mission_id: str = "",
    conversation_id: str = "",
    graph_run_id: str = "",
    graph_thread_id: str = "",
    parent_mission_id: str = "",
    embedding_provider: Any | None = None,
    model_routing_enabled: bool = False,
) -> EngagementAgentFrameworkStateResponse:
    candidate_asset_ids = tuple(
        asset.asset_id for asset in assets if asset.status is AssetStatus.CANDIDATE
    )
    approved_asset_ids = tuple(
        asset.asset_id for asset in assets if asset.status is AssetStatus.APPROVED
    )
    approved_assets = tuple(
        asset for asset in assets if asset.status is AssetStatus.APPROVED
    )
    stage2_ready = stage2_ready_assets(approved_assets, assessment)
    web_coverage_missing = stage2_web_coverage_missing_assets(
        approved_assets, assessment
    )
    selected_target_ids = _latest_selected_target_ids(approvals, events)
    evidence_refs = _all_evidence_refs(assessment, events)
    skill_refs = _extract_skill_refs(events, host_runs)
    knowledge_refs = _extract_knowledge_refs(events, assessment)
    latest_intake_plan = _latest_operator_intake_plan_payload(events)
    latest_intake_route = _operator_intake_route_payload(latest_intake_plan)
    resolved_mission_id = mission_id or stage1_mission_id(engagement.engagement_id)
    resolved_conversation_id = conversation_id or runtime_conversation_id(
        engagement.engagement_id,
        "supervisor",
    )
    resolved_graph_run_id = graph_run_id or graph_run_id_for(
        resolved_conversation_id, branch_id
    )
    resolved_graph_thread_id = graph_thread_id or graph_thread_id_for(
        resolved_conversation_id
    )
    memory = build_conversation_memory_snapshot(
        engagement_id=engagement.engagement_id,
        events=events,
        query=ConversationMemoryQuery(
            agent_role="supervisor",
            mission_id=resolved_mission_id,
            conversation_id=resolved_conversation_id,
            graph_run_id=resolved_graph_run_id,
            max_items=48,
            max_memory_tokens=6000,
            include_deferred=False,
        ),
        embedding_provider=embedding_provider,
    )
    current_node, current_phase = _derive_current_node_and_phase(
        candidate_asset_ids=candidate_asset_ids,
        approved_asset_ids=approved_asset_ids,
        approved_unmeasured_ids=tuple(
            asset.asset_id
            for asset in approved_assets
            if asset.asset_type
            in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
            and asset.asset_id not in set(assessment.asset_ids if assessment else ())
        ),
        stage2_ready_asset_ids=tuple(asset.asset_id for asset in stage2_ready),
        selected_target_ids=selected_target_ids,
        assessment=assessment,
        host_runs=host_runs,
        evidence_refs=evidence_refs,
        events=events,
    )
    blockers = _derive_blockers(
        assets=assets,
        approved_asset_ids=approved_asset_ids,
        assessment=assessment,
        selected_target_ids=selected_target_ids,
        host_runs=host_runs,
    )
    metrics = _metrics(
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        events=events,
        approvals=approvals,
        evidence_refs=evidence_refs,
        skill_refs=skill_refs,
        knowledge_refs=knowledge_refs,
        memory_item_count=len(memory.items),
        retained_memory_item_count=len(memory.retained_items),
    )
    warnings = _warnings(
        engagement=engagement,
        assessment=assessment,
        host_runs=host_runs,
        skill_refs=skill_refs,
        knowledge_refs=knowledge_refs,
        memory_cache_key=memory.cache.cache_key,
    )
    state = NetSecAgentGlobalState(
        engagement_id=engagement.engagement_id,
        mission_id=resolved_mission_id,
        conversation_id=resolved_conversation_id,
        graph_run_id=resolved_graph_run_id,
        parent_mission_id=parent_mission_id,
        graph_thread_id=resolved_graph_thread_id,
        branch_id=branch_id,
        current_node=current_node,
        current_phase=current_phase,
        autonomy_mode=_autonomy_mode_for_risk(
            str(engagement.scope_snapshot.risk_mode.value)
        ),
        operator_intent=_operator_intent(explicit_goal, events, engagement),
        scope_snapshot_id=engagement.scope_snapshot.snapshot_id,
        candidate_asset_ids=candidate_asset_ids,
        approved_asset_ids=approved_asset_ids,
        web_assessment_id=web_assessment_id(assessment),
        selected_target_ids=selected_target_ids,
        host_run_ids=tuple(run.run_id for run in host_runs),
        evidence_refs=tuple(ref.evidence_id for ref in evidence_refs),
        knowledge_refs=knowledge_refs,
        skill_refs=skill_refs,
        loaded_skill_names=tuple(_skill_name_from_ref(ref) for ref in skill_refs),
        tool_manifest_hashes=_tool_manifest_hashes(events, host_runs),
        conversation_memory_refs=tuple(
            item.memory_id for item in memory.retained_items
        ),
        context_cache_key=memory.cache.cache_key,
        blockers=blockers,
        next_action=_next_action_code(current_node, blockers, assessment, host_runs),
        metrics=metrics,
        metadata={
            "source": "control_plane_event_sourced_bridge",
            "obligation_summary": _obligation_summary(events),
            "obligation_summary_source": {
                "publisher": "framework_state_builder",
                "events": len(events),
            },
            "model_routing_enabled": bool(model_routing_enabled),
            "model_next_proposal": "",
            "mission_id": resolved_mission_id,
            "conversation_id": resolved_conversation_id,
            "graph_run_id": resolved_graph_run_id,
            "graph_thread_id": resolved_graph_thread_id,
            "scope_allowed_roots": list(engagement.scope_snapshot.allowed_roots),
            "risk_mode": engagement.scope_snapshot.risk_mode.value,
            "active_quotas": engagement.scope_snapshot.quotas.model_dump(mode="json"),
            "web_surface": _web_surface_summary(
                assessment.web_surface if assessment else None
            ),
            "host_run_status_counts": dict(
                Counter(run.status.value for run in host_runs)
            ),
            "candidate_finding_ids": [
                finding.finding_id
                for finding in (assessment.candidate_findings if assessment else ())
            ],
            "stage2_ready_asset_ids": [asset.asset_id for asset in stage2_ready],
            "web_coverage_missing_asset_ids": [
                asset.asset_id for asset in web_coverage_missing
            ],
            "operator_intake_start_phase": str(
                latest_intake_plan.get("start_phase") or ""
            )
            if latest_intake_plan
            else "",
            "operator_intake_router_backend": str(
                latest_intake_route.get("router_backend") or ""
            )
            if latest_intake_route
            else "",
            "operator_intake_route": latest_intake_route,
            "conversation_memory_cache": memory.cache.model_dump(mode="json"),
            "state_source_sha256": _source_hash(
                engagement=engagement,
                assets=assets,
                assessment=assessment,
                host_runs=host_runs,
                events=events,
                approvals=approvals,
                explicit_goal=explicit_goal,
                branch_id=branch_id,
            ),
        },
    )
    source_sha256 = str(state.metadata["state_source_sha256"])
    return EngagementAgentFrameworkStateResponse(
        engagement_id=engagement.engagement_id,
        global_state=state,
        source_event_ids=tuple(event.event_id for event in events),
        source_sha256=source_sha256,
        metrics=metrics,
        warnings=warnings,
    )


def build_engagement_agent_framework_state_from_store(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    explicit_goal: str = "",
    branch_id: str = "",
    mission_id: str = "",
    conversation_id: str = "",
    graph_run_id: str = "",
    graph_thread_id: str = "",
    parent_mission_id: str = "",
    embedding_provider: Any | None = None,
    model_routing_enabled: bool = False,
) -> EngagementAgentFrameworkStateResponse:
    return build_engagement_agent_framework_state(
        engagement=store.get_engagement(engagement_id),
        assets=store.list_assets(engagement_id),
        assessment=store.get_web_assessment(engagement_id),
        host_runs=store.list_host_runs(engagement_id),
        events=store.list_events(engagement_id),
        approvals=store.list_approvals(engagement_id),
        explicit_goal=explicit_goal,
        branch_id=branch_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
        graph_run_id=graph_run_id,
        graph_thread_id=graph_thread_id,
        parent_mission_id=parent_mission_id,
        embedding_provider=embedding_provider,
        model_routing_enabled=model_routing_enabled,
    )


def run_engagement_agent_graph_dry_run(
    store: ControlPlaneStore,
    engagement_id: str,
    request: EngagementAgentGraphRunRequest,
    *,
    checkpoint_uri: str = "",
    model_routing_enabled: bool = False,
) -> EngagementAgentGraphRunResponse:
    state = build_engagement_agent_framework_state_from_store(
        store,
        engagement_id,
        explicit_goal=request.explicit_goal,
        branch_id=request.branch_id,
        mission_id=request.mission_id,
        conversation_id=request.conversation_id,
        graph_run_id=request.graph_run_id,
        graph_thread_id=request.graph_thread_id,
        parent_mission_id=request.parent_mission_id,
        model_routing_enabled=model_routing_enabled,
    )
    graph_runtime = NetSecGraphExecutionRuntime(
        config=AgentGraphRuntimeConfig(
            runtime_id=f"engagement:{engagement_id}:global",
            mode="dry_run",
            require_langgraph=request.require_langgraph,
            thread_id=(
                request.source_thread_id
                if request.resume_from_checkpoint_id and request.source_thread_id
                else request.graph_thread_id or state.global_state.graph_thread_id
            ),
            branch_id=request.branch_id or state.global_state.branch_id,
            checkpoint_uri=checkpoint_uri,
            event_sink="control_plane.agent_framework.graph_run",
            metadata={
                "engagement_id": engagement_id,
                "actor": request.actor_id,
                "handler_mode": request.handler_mode,
            },
        ),
        node_handlers=build_service_node_handlers(
            _engagement_graph_service_caller(state)
        ),
    )
    graph_run = graph_runtime.run(
        AgentGraphRunRequest(
            initial_state=state.global_state,
            max_nodes=request.max_nodes,
            require_langgraph=request.require_langgraph,
            approved_interrupt_ids=request.approved_interrupt_ids,
            resume_from_checkpoint_id=request.resume_from_checkpoint_id,
            fork_from_checkpoint_id=request.fork_from_checkpoint_id,
            source_thread_id=request.source_thread_id,
            source_checkpoint_namespace=request.source_checkpoint_namespace,
            resume_payload=request.resume_payload,
            materialize_fork_only=request.materialize_fork_only,
            dry_run=True,
            reason=request.reason,
        ),
    )
    event = append_engagement_agent_graph_run_event(
        store,
        engagement_id,
        graph_run=graph_run,
        state=state,
        actor=request.actor_id,
        reason=request.reason,
    )
    append_graph_interrupt_action_requests(
        store,
        engagement_id,
        graph_run=graph_run,
        actor="agent_runtime",
    )
    return EngagementAgentGraphRunResponse(
        engagement_id=engagement_id,
        state=state,
        graph_run=graph_run,
        event=event,
    )






































def _stage2_selection_routes(
    store: ControlPlaneStore,
    engagement_id: str,
    asset_ids: tuple[str, ...],
    *,
    source: str,
) -> tuple[dict[str, str], ...]:
    """The shared builder; ``stage2_selection`` owns the lane table and the row shape."""

    from .stage2_selection import selection_routes  # noqa: PLC0415 - one shared builder

    return selection_routes(store, engagement_id, asset_ids, source=source)


def _approve_stage2_target_selection(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    state: Any,
    actor: str,
    reason: str,
    host_handoff_fn: Callable[[tuple[str, ...], str, str], tuple[str, ...]] | None,
) -> dict[str, Any]:
    """Approve one target selection: choose the targets *and* open the Host lane.

    The gate's own options are ``prepare_host_runs`` / ``return_to_web_assessment``
    (``state.py``), so choosing the targets and preparing the lane are one action.  They
    were implemented as two halves in two places: the interrupt-level auto-approval only
    called ``select_targets``, while the "prepare" half lived in the ActionRequest
    approval handler -- and open mode never builds that ActionRequest, because it
    approves the interrupt directly.  Measured on the fifth acceptance run: the targets
    were chosen at 11:55:30, the first Host run appeared at 13:04:54, and nothing in
    between named a reason.

    Both halves live here, and both callers (the interrupt-level auto-approval and the
    operator-approved path) go through it, so the two halves cannot drift again.
    """

    selected, source = _stage2_eligible_selection(store, engagement_id, state)
    if not selected:
        return {
            "selected_asset_ids": [],
            "host_run_ids": [],
            "selection_source": source,
            "gap": "stage2_no_eligible_targets",
        }
    already_selected = bool(
        _latest_selected_target_ids((), store.list_events(engagement_id))
    )
    if not already_selected:
        try:
            store.select_targets(
                engagement_id,
                selected,
                actor_id=actor,
                reason=reason,
                routes=_stage2_selection_routes(
                    store, engagement_id, selected, source=source
                ),
            )
        except Exception as error:  # noqa: BLE001 - the gap is what the caller records
            return {
                "selected_asset_ids": list(selected),
                "host_run_ids": [],
                "selection_source": source,
                "gap": f"stage2_target_selection_failed:{type(error).__name__}",
            }
    run_ids, failure = _ensure_host_lane_run(
        store=store,
        engagement_id=engagement_id,
        state=state,
        actor=actor,
        reason=reason,
        handoff_fn=host_handoff_fn,
    )
    return {
        "selected_asset_ids": list(selected),
        "host_run_ids": list(run_ids),
        "selection_source": source,
        "gap": failure,
    }


def _auto_resume_open_mode_gates(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    request: EngagementAgentGraphRunRequest,
    graph_runtime: Any,
    graph_run: AgentGraphRunResponse,
    host_handoff_fn: Callable[[tuple[str, ...], str, str], tuple[str, ...]]
    | None = None,
) -> tuple[AgentGraphRunResponse, tuple[dict[str, Any], ...]]:
    """Autonomously approve Human Gates for open_mode engagements.

    Mature product semantics: ``manual_review`` (and safer modes) park the
    graph at every interrupt so the operator decides; ``open_mode`` is the
    explicit "fully open" mode and lets the graph continue through decision
    gates with an audited ``approve`` decision, resuming the durable LangGraph
    checkpoint instead of re-running from the start.

    Only the first (non-resume) production run is eligible; an explicit
    operator resume is never overridden.
    """

    if (
        request.handler_mode != "production_plan"
        or request.resume_from_checkpoint_id
        or graph_run.status != "interrupted"
        or not graph_run.pending_interrupts
    ):
        return graph_run, ()
    try:
        engagement = store.get_engagement(engagement_id)
        risk_mode = str(engagement.scope_snapshot.risk_mode.value)
    except Exception:
        return graph_run, ()
    if risk_mode != "open_mode":
        return graph_run, ()

    merged_node_runs: list[AgentGraphNodeRunRecord] = list(graph_run.node_runs)
    merged_checkpoints: list[AgentGraphCheckpointRecord] = list(graph_run.checkpoints)
    merged_notes: list[str] = list(graph_run.notes)
    approvals: list[dict[str, Any]] = []
    current = graph_run
    # A resume may hit a second gate in the same run; approve a bounded chain.
    for _round in range(3):
        if current.status != "interrupted" or not current.pending_interrupts:
            break
        checkpoint = current.checkpoints[-1] if current.checkpoints else None
        if checkpoint is None or not checkpoint.checkpoint_id:
            break
        interrupt_ids = tuple(item.interrupt_id for item in current.pending_interrupts)
        if "select_stage2_targets" in interrupt_ids:
            # The gate declares three decisions -- prepare the Host lane, go back to the
            # Web assessment, or pause -- and open mode may only take the first one.  It
            # used to take it unconditionally, so a gate with nothing ready was approved
            # into an empty selection and the record then read as "the operator chose
            # these targets".  Approving is now conditional on there being something to
            # prepare: with no ready target the gate stays parked and the reason is
            # recorded, which is the honest form of the option this path cannot take.
            ready, selection_source = _stage2_eligible_selection(
                store, engagement_id, current.final_state
            )
            if not ready:
                _record_host_lane_gap(
                    store=store,
                    engagement_id=engagement_id,
                    actor="runtime_dispatcher",
                    token="stage2_no_eligible_targets",
                    reason=(
                        "the target-selection gate was not auto-approved: the only reading "
                        f"that decides eligibility ({selection_source}) names no target"
                    ),
                )
                break
        resume_request = request.model_copy(
            update={
                "resume_from_checkpoint_id": checkpoint.checkpoint_id,
                "source_thread_id": checkpoint.graph_thread_id,
                "approved_interrupt_ids": tuple(
                    dict.fromkeys((*request.approved_interrupt_ids, *interrupt_ids))
                ),
                "resume_payload": {
                    "decision": "approve",
                    "approved_interrupt_ids": list(interrupt_ids),
                },
                "reason": f"{request.reason or 'open_mode graph run'}; autonomous gate approval",
            }
        )
        try:
            resumed = graph_runtime.run(
                AgentGraphRunRequest(
                    initial_state=current.final_state,
                    max_nodes=request.max_nodes,
                    require_langgraph=True,
                    approved_interrupt_ids=resume_request.approved_interrupt_ids,
                    resume_from_checkpoint_id=resume_request.resume_from_checkpoint_id,
                    fork_from_checkpoint_id=request.fork_from_checkpoint_id,
                    source_thread_id=resume_request.source_thread_id,
                    source_checkpoint_namespace=resume_request.source_checkpoint_namespace,
                    resume_payload=resume_request.resume_payload,
                    materialize_fork_only=request.materialize_fork_only,
                    dry_run=False,
                    reason=resume_request.reason,
                )
            )
        except Exception:
            break
        approval_entry = {
            "interrupt_ids": interrupt_ids,
            "node_id": checkpoint.node_id,
            "checkpoint_id": checkpoint.checkpoint_id,
        }
        if "select_stage2_targets" in interrupt_ids:
            # The gate's own action is "choose the targets *and* open the Host lane"
            # (``prepare_host_runs`` / ``return_to_web_assessment`` in ``state.py``).
            # Both halves now run in one place, and the record says what happened:
            # see ``_approve_stage2_target_selection`` for what splitting them cost.
            approval_entry["stage2_target_selection"] = (
                _approve_stage2_target_selection(
                    store=store,
                    engagement_id=engagement_id,
                    state=resumed.final_state,
                    actor="runtime_dispatcher",
                    reason="open_mode autonomous Stage 2 target selection",
                    host_handoff_fn=host_handoff_fn,
                )
            )
        approvals.append(approval_entry)
        merged_node_runs.extend(resumed.node_runs)
        merged_checkpoints.extend(resumed.checkpoints)
        merged_notes.append(
            f"open_mode auto-approved {len(interrupt_ids)} gate(s) at {checkpoint.node_id} "
            f"(checkpoint {checkpoint.checkpoint_id})."
        )
        current = resumed
    if not approvals:
        return graph_run, ()
    return (
        current.model_copy(
            update={
                "node_runs": tuple(merged_node_runs),
                "checkpoints": tuple(merged_checkpoints),
                "notes": tuple(dict.fromkeys(merged_notes)),
            }
        ),
        tuple(approvals),
    )


def _engagement_parked_on_operator_gate(
    store: ControlPlaneStore,
    engagement_id: str,
    request: "EngagementAgentGraphRunRequest",
) -> str:
    """Reason string when a non-resuming ``graph:run`` must execute zero nodes.

    A run that ended ``interrupted`` with pending interrupts is waiting for the
    operator.  Re-entering the graph from that checkpoint replays the
    pre-interrupt node (measured on a real run: ``stage1_summary`` ->
    ``target_selection`` repeated 23 times in 22 minutes).  The Host stage
    already applies the same rule via ``_host_stage_run_entrypoint``; this is
    the product-graph equivalent, and it is gate-agnostic rather than special
    cased per node.

    Explicit resume/fork/approval calls are exempt: that is the operator
    answering the gate.
    """

    if (
        request.resume_from_checkpoint_id
        or request.fork_from_checkpoint_id
        or request.approved_interrupt_ids
        or request.resume_payload
        or request.materialize_fork_only
    ):
        return ""
    try:
        history = build_engagement_agent_graph_run_history(
            engagement_id=engagement_id,
            events=tuple(store.list_recent_events(engagement_id, limit=200)),
            limit=5,
        )
    except Exception:  # noqa: BLE001 - the guard must never block the caller
        return ""
    latest = history.latest_run
    if (
        latest is None
        or str(latest.status) != "interrupted"
        or not latest.pending_interrupt_ids
    ):
        return ""
    pending = ",".join(str(item) for item in list(latest.pending_interrupt_ids)[:3])
    return f"pending_interrupts:{pending}"


def run_engagement_agent_graph(
    store: ControlPlaneStore,
    engagement_id: str,
    request: EngagementAgentGraphRunRequest,
    *,
    checkpoint_uri: str = "",
    passive_discovery_bootstrap: Callable[[], None] | None = None,
    web_surface_bootstrap: Callable[[], None] | None = None,
    host_handoff_fn: Callable[[tuple[str, ...], str, str], tuple[str, ...]]
    | None = None,
    model_routing_enabled: bool = False,
    obligation_selector_fn: Callable[[Sequence[Any]], Any] | None = None,
    hypothesis_proposer_fn: Callable[[Mapping[str, Any]], Any] | None = None,
    obligation_experiment_fn: Callable[[Mapping[str, Any]], Any] | None = None,
    obligation_verdict_fn: (
        Callable[[Mapping[str, Any], Sequence[Mapping[str, Any]]], Any] | None
    ) = None,
    browser_session_store: Any = None,
    skill_registry: Any = None,
    knowledge_registry: Any = None,
) -> EngagementAgentGraphRunResponse:
    """Run one graph generation for an engagement."""
    if request.handler_mode == "production_plan":
        _auto_resolve_candidate_assets(store, engagement_id, actor=request.actor_id)
    state = build_engagement_agent_framework_state_from_store(
        store,
        engagement_id,
        explicit_goal=request.explicit_goal,
        branch_id=request.branch_id,
        mission_id=request.mission_id,
        conversation_id=request.conversation_id,
        graph_run_id=request.graph_run_id,
        graph_thread_id=request.graph_thread_id,
        parent_mission_id=request.parent_mission_id,
        model_routing_enabled=model_routing_enabled,
    )
    if request.handler_mode == "production_plan":
        caller = _engagement_graph_production_service_caller(
            store=store,
            engagement_id=engagement_id,
            state=state,
            actor=request.actor_id,
            reason=request.reason,
            passive_discovery_bootstrap=passive_discovery_bootstrap,
            web_surface_bootstrap=web_surface_bootstrap,
            host_handoff_fn=host_handoff_fn,
        )
        caller = _with_obligation_close_gate(
            caller,
            store=store,
            engagement_id=engagement_id,
        )
        caller = _with_obligation_roles(
            caller,
            store=store,
            engagement_id=engagement_id,
            model_hook=obligation_selector_fn,
            hypothesis_hook=hypothesis_proposer_fn,
            experiment_hook=obligation_experiment_fn,
            verdict_hook=obligation_verdict_fn,
            session_store=browser_session_store,
            skill_registry=skill_registry,
            knowledge_registry=knowledge_registry,
            handoff_fn=host_handoff_fn,
            actor=request.actor_id,
            reason=request.reason,
        )
        handler_dry_run = False
    else:
        caller = _engagement_graph_service_caller(state)
        handler_dry_run = True
    graph_runtime = NetSecGraphExecutionRuntime(
        config=AgentGraphRuntimeConfig(
            runtime_id=f"engagement:{engagement_id}:global",
            mode=(
                "production_runtime"
                if request.handler_mode == "production_plan"
                else "dry_run"
            ),
            require_langgraph=True,
            thread_id=(
                request.source_thread_id
                if request.resume_from_checkpoint_id and request.source_thread_id
                else request.graph_thread_id or state.global_state.graph_thread_id
            ),
            branch_id=request.branch_id or state.global_state.branch_id,
            checkpoint_uri=checkpoint_uri,
            require_durable_checkpoint=True,
            event_sink="control_plane.agent_framework.graph_run",
            metadata={
                "engagement_id": engagement_id,
                "actor": request.actor_id,
                "handler_mode": request.handler_mode,
                "execution_owner": "agent_worker"
                if request.handler_mode == "production_plan"
                else "dry_run",
            },
        ),
        node_handlers=build_service_node_handlers(
            caller,
            dry_run=handler_dry_run,
            progress_refresher=_obligation_progress_refresher(
                store=store,
                engagement_id=engagement_id,
            ),
        ),
    )
    graph_run_request = AgentGraphRunRequest(
        initial_state=state.global_state,
        max_nodes=request.max_nodes,
        require_langgraph=True,
        approved_interrupt_ids=request.approved_interrupt_ids,
        resume_from_checkpoint_id=request.resume_from_checkpoint_id,
        fork_from_checkpoint_id=request.fork_from_checkpoint_id,
        source_thread_id=request.source_thread_id,
        source_checkpoint_namespace=request.source_checkpoint_namespace,
        resume_payload=request.resume_payload,
        materialize_fork_only=request.materialize_fork_only,
        dry_run=False,
        reason=request.reason
        or "operator requested engagement-backed Agent graph production run",
    )
    parked_reason = (
        _engagement_parked_on_operator_gate(store, engagement_id, request)
        if request.handler_mode == "production_plan"
        else ""
    )
    worker_wait_reason = ""
    if request.handler_mode == "production_plan" and not parked_reason:
        worker_wait_reason = _graph_worker_generation_wait_reason(store, engagement_id)
    if parked_reason:
        # Do not re-enter a graph that is waiting for the operator: it would
        # replay the pre-interrupt node on every poll.
        graph_run = graph_runtime.parked_run(graph_run_request, reason=parked_reason)
    elif worker_wait_reason:
        # A graph service node materializes Runtime work; the worker, not a
        # second graph advance, owns the facts for that node until it reports.
        # Bootstrap events may request another advance while the worker is
        # still running; execute zero nodes rather than selecting Stage 2 from
        # a half-complete Stage 1 snapshot.
        graph_run = graph_runtime.parked_run(
            graph_run_request,
            reason=worker_wait_reason,
            status="waiting_worker",
        )
    else:
        graph_run = graph_runtime.run(graph_run_request)
    graph_run, auto_approvals = _auto_resume_open_mode_gates(
        store=store,
        engagement_id=engagement_id,
        request=request,
        graph_runtime=graph_runtime,
        graph_run=graph_run,
        host_handoff_fn=host_handoff_fn,
    )
    for approval in auto_approvals:
        target_selection = approval.get("stage2_target_selection")
        target_selection_gap = (
            str(target_selection.get("gap") or "")
            if isinstance(target_selection, Mapping)
            else ""
        )
        emit_control_plane_event(
            store,
            engagement_id,
            event_type="agent_framework.gate_auto_approved",
            actor="runtime_dispatcher",
            mission_id=state.global_state.mission_id
            or stage1_mission_id(engagement_id),
            conversation_id=state.global_state.conversation_id
            or runtime_conversation_id(engagement_id, "supervisor"),
            graph_run_id=state.global_state.graph_run_id
            or graph_run_id_for(runtime_conversation_id(engagement_id, "supervisor")),
            payload={
                "schema_version": "netsec.agent_framework_gate_approval/1",
                "decision": "approve"
                if not target_selection_gap
                else "approve_with_gap",
                "reason": (
                    "open_mode autonomous gate approval"
                    if not target_selection_gap
                    else f"gate approved but target selection did not start: {target_selection_gap}"
                ),
                "interrupt_ids": list(approval["interrupt_ids"]),
                "node_id": approval["node_id"],
                "checkpoint_id": approval["checkpoint_id"],
                "actor_id": "runtime_dispatcher",
                **(
                    {"stage2_target_selection": dict(target_selection)}
                    if isinstance(target_selection, Mapping)
                    else {}
                ),
            },
        )
    event = append_engagement_agent_graph_run_event(
        store,
        engagement_id,
        graph_run=graph_run,
        state=state,
        actor=request.actor_id,
        reason=request.reason,
        event_type="agent_framework.graph_run",
        handler_mode=request.handler_mode,
    )
    append_graph_interrupt_action_requests(
        store,
        engagement_id,
        graph_run=graph_run,
        actor="agent_runtime",
    )
    return EngagementAgentGraphRunResponse(
        engagement_id=engagement_id,
        state=state,
        graph_run=graph_run,
        event=event,
    )




def _obligation_summary(events: Sequence[Any]) -> dict[str, Any]:
    """The obligation reading a graph run starts from.

    Derived from the same events everything else reads.  An empty mapping means "no
    reading", which the obligation graph reports out loud instead of treating as
    "nothing to do" -- a run that closes on a missing reading looks finished while
    nothing was worked.
    """

    try:
        from .obligation_runtime import obligation_summary_from_events

        return obligation_summary_from_events(events)
    except Exception:  # noqa: BLE001 - the graph names the missing reading itself
        return {}










#: The four terminal states a verdict may take -- the obligation ledger's own names.

#: One mission handed its targets to the next lane.  The mapping ledger reads this to close
#: the units it enumerated but never fetched -- see ``_close_handed_off_obligations``.

#: A lane entry that could not start, with the token that says why.  Written by
#: ``_ensure_host_lane_run`` on every failing path, because the token it returns is not
#: enough: a caller that returns early records no event, and a reader then sees targets
#: chosen with no run and no reason.




#: How many verdict attempts one obligation may collect before the platform records the
#: gap as its terminal state.  This is a *backstop*, not a fixed number of retries: the
#: model decides whether another attempt is worth it (the ``missing`` list travels back
#: to it), and this only stops a loop that cannot leave -- an obligation that keeps
#: coming back unaccepted must still end as a named, honest state.

#: A verify pass that reached the answer the obligation already had.  It is recorded as
#: its own event rather than a second verdict row: the reader must not see one decision
#: written twice (an r23 run collected 47 verdicts on one obligation that way), but the
#: attempt was still spent and the budget has to see it.
































def _engagement_graph_service_caller(
    state: EngagementAgentFrameworkStateResponse,
):
    """Return a compact Control Plane-backed service caller for graph nodes.

    This caller binds compiled LangGraph execution to real Engagement facts
    without giving the framework package direct access to the Control Plane
    store. It is still dry-run: it summarizes current assets, assessments,
    handoffs, evidence, Knowledge and Skills, and prepares the same state
    lanes that production service handlers will update after real worker runs.
    """

    source_metrics = dict(state.metrics)
    source_warnings = tuple(state.warnings)

    def caller(
        call: AgentGraphServiceCall, global_state: NetSecAgentGlobalState
    ) -> AgentGraphServiceResult:
        metrics: dict[str, int | float | str | bool] = {
            "service_handler_source_asset_count": source_metrics.get("asset_count", 0),
            "service_handler_source_event_count": source_metrics.get("event_count", 0),
            "service_handler_warning_count": len(source_warnings),
        }
        audit_payload: dict[str, Any] = {
            "source_sha256": state.source_sha256,
            "netsec_service": call.netsec_service,
            "warnings": list(source_warnings[:6]),
        }
        if call.node_id == "operator_intake":
            return AgentGraphServiceResult(
                node_id=call.node_id,
                metrics={**metrics, "operator_intake_bound": True},
                notes=(
                    "Operator intent and scope snapshot were derived from Control Plane event stream.",
                ),
                audit_payload=audit_payload,
            )
        if call.node_id == "scope_confirmation":
            status = "completed" if global_state.scope_snapshot_id else "blocked"
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status=status,
                blockers=() if status == "completed" else ("scope_snapshot_missing",),
                metrics={
                    **metrics,
                    "candidate_asset_count": len(global_state.candidate_asset_ids),
                    "approved_asset_count": len(global_state.approved_asset_ids),
                },
                notes=(
                    "ScopePolicySnapshot and asset approval facts are bound to this graph run.",
                ),
                audit_payload=audit_payload,
            )
        if call.node_id == "web_asset_discovery":
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="completed" if global_state.approved_asset_ids else "deferred",
                active_worker_ids=(
                    "passive_recon",
                    "asset_normalization",
                    "ownership_boundary",
                ),
                knowledge_refs=global_state.knowledge_refs,
                metrics={
                    **metrics,
                    "approved_asset_count": len(global_state.approved_asset_ids),
                    "candidate_asset_count": len(global_state.candidate_asset_ids),
                },
                notes=(
                    "Web Asset worker service boundary is bound; real discovery remains explicit worker execution.",
                ),
                audit_payload=audit_payload,
            )
        if call.node_id == "enumerate":
            assessment_ready = bool(global_state.web_assessment_id)
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="completed" if assessment_ready else "deferred",
                active_worker_ids=(
                    "web_surface_assessment",
                    "technology_waf",
                    "safe_validation",
                ),
                evidence_refs=global_state.evidence_refs,
                knowledge_refs=global_state.knowledge_refs,
                skill_refs=global_state.skill_refs,
                metrics={
                    **metrics,
                    "web_assessment_bound": assessment_ready,
                    "candidate_finding_count": int(
                        source_metrics.get("candidate_finding_count") or 0
                    ),
                    "web_service_observation_count": int(
                        source_metrics.get("web_service_observation_count") or 0
                    ),
                },
                notes=(
                    "Web assessment package, safe-validation candidates and evidence refs are bound when present.",
                ),
                audit_payload={
                    **audit_payload,
                    "web_surface": global_state.metadata.get("web_surface", {}),
                    "candidate_finding_ids": global_state.metadata.get(
                        "candidate_finding_ids", []
                    ),
                },
            )
        if call.node_id == "decide":
            needs_handoff = bool(
                global_state.selected_target_ids and not global_state.host_run_ids
            )
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="deferred" if needs_handoff else "completed",
                blockers=("host_runs_not_prepared_for_selected_targets",)
                if needs_handoff
                else (),
                metrics={
                    **metrics,
                    "selected_target_count": len(global_state.selected_target_ids),
                    "host_run_count": len(global_state.host_run_ids),
                },
                notes=(
                    "Stage 2 handoff gate is bound to selected targets and isolated Host runs.",
                ),
                audit_payload=audit_payload,
            )
        if call.node_id == "prove":
            host_run_count = len(global_state.host_run_ids)
            running_host_run_count = int(
                source_metrics.get("running_host_run_count") or 0
            )
            terminal_host_run_count = int(
                source_metrics.get("terminal_host_run_count") or 0
            )
            host_runs_terminal = bool(
                host_run_count > 0
                and running_host_run_count == 0
                and terminal_host_run_count >= host_run_count
            )
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="completed" if host_runs_terminal else "deferred",
                blockers=()
                if host_runs_terminal
                else ("host_runs_still_running_or_incomplete",),
                active_worker_ids=("host_pentest",),
                evidence_refs=global_state.evidence_refs,
                knowledge_refs=global_state.knowledge_refs,
                skill_refs=global_state.skill_refs,
                metrics={
                    **metrics,
                    "host_run_count": len(global_state.host_run_ids),
                    "running_host_run_count": running_host_run_count,
                    "terminal_host_run_count": terminal_host_run_count,
                },
                notes=(
                    "Host Pentest stage is bound as V2 Stage 2; real actions remain Host runtime responsibility.",
                ),
                audit_payload={
                    **audit_payload,
                    "tool_manifest_hashes": list(global_state.tool_manifest_hashes),
                },
            )
        if call.node_id == "verify":
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="completed" if global_state.evidence_refs else "deferred",
                evidence_refs=global_state.evidence_refs,
                metrics={
                    **metrics,
                    "evidence_ref_count": len(global_state.evidence_refs),
                },
                notes=(
                    "Evidence Judge service boundary is bound to strict evidence refs, not raw banner claims.",
                ),
                audit_payload=audit_payload,
            )
        if call.node_id == "skill_distiller":
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="completed" if global_state.evidence_refs else "deferred",
                skill_refs=global_state.skill_refs,
                metrics={
                    **metrics,
                    "skill_ref_count": len(global_state.skill_refs),
                    "skill_distillation_candidate_count": 1
                    if global_state.evidence_refs
                    else 0,
                },
                notes=(
                    "Skill Distiller boundary is bound; draft publication remains separate Human Gate workflow.",
                ),
                audit_payload=audit_payload,
            )
        return AgentGraphServiceResult(
            node_id=call.node_id,
            metrics={
                **metrics,
                "final_blocker_count": len(global_state.blockers),
                "final_evidence_ref_count": len(global_state.evidence_refs),
            },
            notes=(
                "Report and recovery service boundary summarized graph facts for UI and audit.",
            ),
            audit_payload=audit_payload,
        )

    return caller


def _engagement_graph_production_service_caller(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    state: EngagementAgentFrameworkStateResponse,
    actor: str,
    reason: str,
    passive_discovery_bootstrap: Callable[[], None] | None = None,
    web_surface_bootstrap: Callable[[], None] | None = None,
    host_handoff_fn: Callable[[tuple[str, ...], str, str], tuple[str, ...]]
    | None = None,
):
    """Return a LangGraph production-plan caller that materializes Runtime tasks.

    The caller is deliberately service-boundary oriented: LangGraph coordinates
    node intent and durable state, while Web/Knowledge/Skill/Evidence/Host
    workers perform concrete execution after leasing tasks from Agent Runtime.
    This avoids both toy dry-runs and unsafe graph-side scanner execution.
    """

    source_metrics = dict(state.metrics)
    source_warnings = tuple(state.warnings)
    discovery_bootstrap_started: list[bool] = [False]
    web_surface_bootstrap_started: list[bool] = [False]

    def caller(
        call: AgentGraphServiceCall, global_state: NetSecAgentGlobalState
    ) -> AgentGraphServiceResult:
        effective_global_state = global_state
        handoff_host_run_ids: tuple[str, ...] = ()
        handoff_failure: str = ""
        specs = _task_specs_for_graph_node(
            call, global_state, store=store, source_metrics=source_metrics
        )
        created_task_ids: list[str] = []
        reused_task_ids: list[str] = []
        task_records: list[dict[str, Any]] = []
        task_events: list[AgentEvent] = []
        for spec in specs:
            task, task_event, created = _ensure_graph_runtime_task(
                store,
                engagement_id,
                call=call,
                global_state=global_state,
                spec=spec,
                actor=actor,
                reason=reason,
            )
            if created:
                created_task_ids.append(task.task_id)
                if task_event is not None:
                    task_events.append(task_event)
            else:
                reused_task_ids.append(task.task_id)
            task_records.append(
                {
                    "task_id": task.task_id,
                    "agent_role": task.agent_role,
                    "worker_kind": task.worker_kind,
                    "status": task.status,
                    "target_asset_ids": list(task.target_asset_ids),
                    "host_run_id": task.host_run_id,
                    "dedupe_key": task.metadata.get("graph_service_dedupe_key", ""),
                }
            )

        if (
            call.node_id == "web_asset_discovery"
            and passive_discovery_bootstrap is not None
        ):
            if not discovery_bootstrap_started[0] and global_state.scope_snapshot_id:
                discovery_bootstrap_started[0] = True
                try:
                    passive_discovery_bootstrap()
                except Exception:  # noqa: BLE001 - bootstrap is a best-effort safety net.
                    pass
        if call.node_id == "enumerate" and web_surface_bootstrap is not None:
            if not web_surface_bootstrap_started[0]:
                web_surface_bootstrap_started[0] = True
                try:
                    web_surface_bootstrap()
                except Exception:  # noqa: BLE001 - bootstrap is a best-effort safety net.
                    pass

        if call.node_id == "decide" and host_handoff_fn is not None:
            effective_selected = _durable_selected_target_ids(global_state, store)
            if not effective_selected:
                # open_mode autonomous fallback: when no operator/gate decision
                # selected Stage 2 targets yet, select the stage2-eligible assets
                # (preferring stage2_ready metadata, then approved assets) so the
                # deterministic Host handoff is not skipped and Stage 2 does not
                # collapse straight into report_recovery.
                effective_selected, selection_source = _stage2_eligible_selection(
                    store,
                    engagement_id,
                    effective_global_state,
                )
                if effective_selected:
                    try:
                        store.select_targets(
                            engagement_id,
                            effective_selected,
                            actor_id=actor,
                            reason=(
                                "open_mode Stage 2 target selection "
                                f"({selection_source or 'unknown'})"
                            ),
                            routes=_stage2_selection_routes(
                                store,
                                engagement_id,
                                effective_selected,
                                source=selection_source or "unknown_selection_source",
                            ),
                        )
                    except Exception:  # noqa: BLE001 - surface via handoff_failure below
                        effective_selected = ()
            existing_host_runs = tuple(store.list_host_runs(engagement_id))
            if effective_selected and not existing_host_runs:
                # One lane-entry helper for both the methodology graph and the
                # obligation graph: "the run for this target exists, and only once".
                handoff_host_run_ids, lane_failure = _ensure_host_lane_run(
                    store=store,
                    engagement_id=engagement_id,
                    state=global_state,
                    actor=actor,
                    reason=reason,
                    handoff_fn=host_handoff_fn,
                )
                if lane_failure:
                    handoff_failure = lane_failure
                if handoff_host_run_ids:
                    effective_global_state = global_state.model_copy(
                        update={
                            "selected_target_ids": tuple(effective_selected),
                            "host_run_ids": tuple(handoff_host_run_ids),
                        }
                    )

        if call.node_id == "asset_review":
            # Candidate rows discovered during this same graph run are not
            # visible to the pre-run auto-approval; resolve them now so the
            # open_mode/auto-approve path does not leave a transient review gate
            # that the UI surfaces as "candidate pending".
            _auto_resolve_candidate_assets(store, engagement_id, actor=actor)
        fresh_assets = tuple(store.list_assets(engagement_id))
        fresh_host_runs = tuple(store.list_host_runs(engagement_id))
        if handoff_failure:
            service_status = "failed"
            blockers = (f"stage2_handoff_failed:{handoff_failure[:240]}",)
        else:
            service_status, blockers = _production_service_status(
                call,
                effective_global_state,
                approved_assets=tuple(
                    asset
                    for asset in fresh_assets
                    if asset.status is AssetStatus.APPROVED
                ),
                candidate_asset_ids=tuple(
                    asset.asset_id
                    for asset in fresh_assets
                    if asset.status is AssetStatus.CANDIDATE
                ),
                web_assessment=store.get_web_assessment(engagement_id),
                host_runs=fresh_host_runs,
                specs=tuple(specs),
                task_records=tuple(task_records),
            )
        stage1_completion_status = ""
        stage1_next_action = ""
        if call.node_id == "stage1_summary" and service_status == "completed":
            stage1_completion_status, stage1_detail = _stage1_completion(global_state)
            stage1_next_action = _stage1_next_action_code(stage1_completion_status)
            _append_stage1_summary_event(
                store,
                engagement_id,
                global_state=global_state,
                status=stage1_completion_status,
                next_action=stage1_next_action,
                actor=actor,
            )
        service_event = emit_control_plane_event(
            store,
            engagement_id,
            event_type="agent_framework.service_handler_executed",
            actor=actor,
            run_id=_single_host_run_id(global_state.host_run_ids),
            mission_id=global_state.mission_id or None,
            conversation_id=global_state.conversation_id or None,
            graph_run_id=global_state.graph_run_id or None,
            payload={
                "schema_version": "netsec.agent_framework_service_handler/1",
                "handler_mode": "production_plan",
                "reason": reason,
                "node_id": call.node_id,
                "title": call.title,
                "agent_role": call.agent_role,
                "netsec_service": call.netsec_service,
                "status": service_status,
                "created_task_ids": created_task_ids,
                "reused_task_ids": reused_task_ids,
                "task_records": task_records,
                "task_event_ids": [event.event_id for event in task_events],
                "evidence_refs": list(global_state.evidence_refs),
                "knowledge_refs": list(global_state.knowledge_refs),
                "skill_refs": list(global_state.skill_refs),
                "host_run_ids": list(effective_global_state.host_run_ids),
                "blockers": list(blockers),
                "source_sha256": state.source_sha256,
                "context_cache_key": global_state.context_cache_key,
                "state_summary": call.state_summary,
            },
        )
        metrics: dict[str, int | float | str | bool] = {
            "service_handler_source_asset_count": source_metrics.get("asset_count", 0),
            "service_handler_source_event_count": source_metrics.get("event_count", 0),
            "service_handler_warning_count": len(source_warnings),
            "service_handler_created_task_count": len(created_task_ids),
            "service_handler_reused_task_count": len(reused_task_ids),
            "service_handler_materialized_task_count": len(task_records),
        }
        if stage1_completion_status:
            metrics["stage1_completion_status"] = stage1_completion_status
        state_patch: dict[str, Any] = (
            {"next_action": stage1_next_action} if stage1_next_action else {}
        )
        # The router reads `state["metrics"]["stage1_completion_status"]`
        # (`langgraph_backend._route_after_stage1_summary`), and the handler
        # result's `metrics` field is not merged into the graph state by the
        # runner -- measured live: the field stayed `None` on every poll while
        # this handler kept computing it, so the Stage 1 -> Stage 2 handoff never
        # fired.  Put it in the patch, which the framework does apply (the same
        # patch already carries `next_action` / `host_run_ids`).
        state_patch["metrics"] = {**dict(global_state.metrics or {}), **metrics}
        if handoff_host_run_ids:
            state_patch["selected_target_ids"] = list(
                effective_global_state.selected_target_ids
            )
            state_patch["host_run_ids"] = list(handoff_host_run_ids)
        return AgentGraphServiceResult(
            node_id=call.node_id,
            status=service_status,
            evidence_refs=global_state.evidence_refs,
            knowledge_refs=global_state.knowledge_refs,
            skill_refs=global_state.skill_refs,
            active_worker_ids=tuple(record["task_id"] for record in task_records),
            blockers=blockers,
            state_patch=state_patch,
            metrics=metrics,
            notes=_production_service_notes(
                call,
                created_task_ids=tuple(created_task_ids),
                reused_task_ids=tuple(reused_task_ids),
            ),
            audit_payload={
                "handler_mode": "production_plan",
                "service_event_id": service_event.event_id,
                "created_task_ids": created_task_ids,
                "reused_task_ids": reused_task_ids,
                "worker_kinds": [record["worker_kind"] for record in task_records],
                "task_statuses": {
                    record["task_id"]: record["status"] for record in task_records
                },
            },
        )

    return caller


# G61/G62: a conclusion node whose latest EvalReport is not accepted is
# re-materialized (same worker) instead of advancing, bounded by this budget.


def _ensure_graph_runtime_task(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    call: AgentGraphServiceCall,
    global_state: NetSecAgentGlobalState,
    spec: _RuntimeTaskSpec,
    actor: str,
    reason: str,
) -> tuple[AgentRuntimeTask, AgentEvent | None, bool]:
    # Graph advances can run concurrently (embedded daemon idle-advance and
    # worker-completion driven resumes).  Check-then-create without a lock
    # materialized duplicate web_surface/technology_waf tasks with the same
    # dedupe key, doubling or tripling Stage 1 token burn.  All graph handlers
    # execute inside the control-plane process, so a process lock is enough.
    with _GRAPH_TASK_CREATION_LOCK:
        return _ensure_graph_runtime_task_locked(
            store,
            engagement_id,
            call=call,
            global_state=global_state,
            spec=spec,
            actor=actor,
            reason=reason,
        )


def _ensure_graph_runtime_task_locked(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    call: AgentGraphServiceCall,
    global_state: NetSecAgentGlobalState,
    spec: _RuntimeTaskSpec,
    actor: str,
    reason: str,
) -> tuple[AgentRuntimeTask, AgentEvent | None, bool]:
    dedupe_key = _graph_runtime_task_dedupe_key(call, global_state, spec)
    events = store.list_events(engagement_id)
    existing = _existing_graph_runtime_task(events, dedupe_key)
    if existing is not None:
        return existing, None, False
    metadata = {
        **(spec.metadata or {}),
        "source": "agent_framework_service_handler",
        "handler_mode": "production_plan",
        "execution_owner": "agent_worker",
        "graph_node_id": call.node_id,
        "graph_node_title": call.title,
        "netsec_service": call.netsec_service,
        "graph_service_dedupe_key": dedupe_key,
        "graph_service_fact_fingerprint": _graph_service_fact_fingerprint(global_state),
        "context_cache_key": global_state.context_cache_key,
        "operator_intent_hash": hashlib.sha256(
            global_state.operator_intent.encode("utf-8")
        ).hexdigest(),
        "reason": reason,
    }
    if str(spec.worker_kind or "") in _COVERAGE_DECIDING_WORKER_KINDS:
        # Stage 1 owns the input units (its probes record them) and is where
        # "this input can carry this class" is decided.  Without the ask, the
        # model is never told that whole classes still have no claim, so
        # applicability judging only ever happened in the Host stage -- and a
        # Stage-1-only run reported "nobody judged any unit" forever
        # (2026-09-16 r12s: model-authored units=0/46, unreviewed=46).
        gaps = coverage_gap_guidance(events)
        if gaps:
            # the same six-item digest the Host run agent gets, from the same
            # source (the recorded events), so a Stage-1 turn sees its own situation
            # instead of assembling it from five places.
            metadata["stage_guidance"] = {
                "feedback": "",
                "workbench": {"coverage_gaps": gaps},
                "status_digest": build_status_digest(events),
            }
    task = task_from_create_request(
        engagement_id=engagement_id,
        current_phase=global_state.current_phase or call.node_id,
        request=AgentRuntimeTaskCreateRequest(
            agent_role=spec.agent_role,  # type: ignore[arg-type]
            title=spec.title,
            objective=spec.objective,
            phase=global_state.current_phase or call.node_id,
            worker_kind=spec.worker_kind,  # type: ignore[arg-type]
            target_asset_ids=spec.target_asset_ids,
            host_run_id=spec.host_run_id,
            context_fingerprint=global_state.context_cache_key,
            priority=spec.priority,
            actor_id=actor,
            metadata=metadata,
        ),
    )
    timestamp = datetime.now(timezone.utc)
    task = task.model_copy(
        update={
            "status": spec.status,
            "next_action": spec.next_action or "claim_task_and_return_facts",
            "blockers": spec.blockers,
            "evidence_refs": tuple(global_state.evidence_refs)
            if spec.worker_kind in {"evidence_judge", "skill_distiller", "host_pentest"}
            else (),
            "updated_at": timestamp,
            "metadata": metadata,
        }
    )
    event = emit_control_plane_event(
        store,
        engagement_id,
        event_type="agent_runtime.task_created",
        actor=actor,
        run_id=spec.host_run_id,
        mission_id=task.mission_id or None,
        conversation_id=task.conversation_id or task.session_id or None,
        graph_run_id=task.graph_run_id or None,
        payload={
            "schema_version": "netsec.agent_runtime_task_created/1",
            "task": task.model_dump(mode="json"),
            "source": "agent_framework_service_handler",
            "handler_mode": "production_plan",
            "graph_node_id": call.node_id,
            "worker_kind": spec.worker_kind,
            "dedupe_key": dedupe_key,
            "reason": reason,
            "session_id": task.session_id,
        },
    )
    return task, event, True


def _existing_graph_runtime_task(
    events: tuple[AgentEvent, ...], dedupe_key: str
) -> AgentRuntimeTask | None:
    created_task: AgentRuntimeTask | None = None
    created_index = -1
    for index in range(len(events) - 1, -1, -1):
        event = events[index]
        if event.event_type != "agent_runtime.task_created":
            continue
        task_payload = _dict(event.payload.get("task"))
        metadata = _dict(task_payload.get("metadata"))
        if str(metadata.get("graph_service_dedupe_key") or "") != dedupe_key:
            continue
        try:
            created_task = AgentRuntimeTask.model_validate(task_payload)
            created_index = index
            break
        except Exception:
            continue
    if created_task is None:
        return None

    # Runtime tasks are event-sourced. Reusing only the task_created payload
    # makes a completed Worker look permanently ready to the Supervisor and
    # prevents the graph from advancing to the next Stage 1 generation.
    status = str(created_task.status)
    for event in events[created_index + 1 :]:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("task_id") or "") != created_task.task_id:
            continue
        if event.event_type == "agent_runtime.task_leased":
            status = "running"
        elif event.event_type == "agent_runtime.task_updated":
            update = _dict(payload.get("update"))
            if update.get("status") is not None:
                status = str(update.get("status") or status)
        elif (
            event.event_type == "agent_runtime.task_released"
            and payload.get("status") is not None
        ):
            status = str(payload.get("status") or status)
    return created_task.model_copy(update={"status": status})


def _graph_runtime_task_dedupe_key(
    call: AgentGraphServiceCall,
    global_state: NetSecAgentGlobalState,
    spec: _RuntimeTaskSpec,
) -> str:
    return _sha256(
        {
            "engagement_id": global_state.engagement_id,
            "branch_id": global_state.branch_id,
            "node_id": call.node_id,
            "worker_kind": spec.worker_kind,
            "agent_role": spec.agent_role,
            "target_asset_ids": list(spec.target_asset_ids),
            "host_run_id": spec.host_run_id,
            "scope_snapshot_id": global_state.scope_snapshot_id,
            "generation_inputs": _graph_runtime_task_generation_inputs(
                global_state, spec
            ),
        }
    )


def _graph_runtime_task_generation_inputs(
    global_state: NetSecAgentGlobalState,
    spec: _RuntimeTaskSpec,
) -> dict[str, object]:
    """Return only facts that legitimately create a new executable generation.

    Knowledge, Skill and Evidence refs grow as sibling workers complete. Using
    the entire mutable graph state in every task's identity caused the daemon
    to recreate already materialized Stage 1 work after each worker result.
    Evidence-consuming terminal nodes remain versioned by their evidence set;
    discovery and assessment nodes are keyed by their stable scope/targets.
    """

    inputs: dict[str, object] = {}
    if spec.worker_kind in {"evidence_judge", "skill_distiller", "report_generation"}:
        inputs["evidence_refs"] = list(global_state.evidence_refs)
    # skill_refs grow every time a skill_loader worker completes, so keying
    # skill_loader identity on them made the daemon re-materialize the whole
    # Stage 1 generation on every graph pass (24+ duplicate workers per run).
    # The load decision is stable per assessment; explicit skill additions
    # should be signaled as a new intent instead of leaking into the key.
    if spec.worker_kind == "skill_loader":
        inputs["web_assessment_id"] = global_state.web_assessment_id
    if spec.worker_kind == "safe_validation":
        inputs["web_assessment_id"] = global_state.web_assessment_id
    return inputs


def _graph_service_fact_fingerprint(global_state: NetSecAgentGlobalState) -> str:
    return _sha256(
        {
            "scope_snapshot_id": global_state.scope_snapshot_id,
            "candidate_asset_ids": list(global_state.candidate_asset_ids),
            "approved_asset_ids": list(global_state.approved_asset_ids),
            "web_assessment_id": global_state.web_assessment_id,
            "selected_target_ids": list(global_state.selected_target_ids),
            "host_run_ids": list(global_state.host_run_ids),
            "evidence_refs": list(global_state.evidence_refs),
            "knowledge_refs": list(global_state.knowledge_refs),
            "skill_refs": list(global_state.skill_refs),
            "tool_manifest_hashes": list(global_state.tool_manifest_hashes),
        }
    )


def _prioritized_web_target_ids(
    web_target_ids: tuple[str, ...],
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    cap: int = 24,
) -> tuple[str, ...]:
    """Return a bounded, attention-prioritized subset for LLM Web workers.

    Kept for callers that only need the batch; a caller that hands the batch to a model should
    use :func:`_web_target_batch` instead, because a batch without its remainder leaves the model
    unable to tell "these are the approved Web targets" from "these are the ones the platform
    chose to show me" (measured 2026-09-20).
    """

    kept, _omitted = _web_target_batch(web_target_ids, store, engagement_id, cap=cap)
    return kept


#: How many omitted target ids a batch note names before it switches to a count.


def _runtime_generation_status(
    task_records: tuple[dict[str, Any], ...],
) -> tuple[Literal["completed", "deferred", "blocked", "failed"], tuple[str, ...]]:
    if not task_records:
        return "completed", ()
    statuses = {
        str(record.get("task_id") or ""): str(record.get("status") or "ready")
        .strip()
        .lower()
        for record in task_records
    }
    failed = tuple(
        task_id
        for task_id, status in statuses.items()
        if status in {"failed", "cancelled", "blocked"}
    )
    if failed:
        return "failed", tuple(f"stage1_worker_failed:{task_id}" for task_id in failed)
    if any(status != "completed" for status in statuses.values()):
        return "deferred", ()
    return "completed", ()


def _generation_has_active_tasks(task_records: tuple[dict[str, Any], ...]) -> bool:
    """Return True when any generation task can still be claimed or is running."""

    active_statuses = {"ready", "running", "leased", "claimed", "queued", "started"}
    return any(
        str(record.get("status") or "").strip().lower() in active_statuses
        for record in task_records
    )












def _production_service_status(
    call: AgentGraphServiceCall,
    global_state: NetSecAgentGlobalState,
    *,
    approved_assets: tuple[Asset, ...] = (),
    candidate_asset_ids: tuple[str, ...] | None = None,
    web_assessment: WebAssessmentRecord | None = None,
    host_runs: tuple[HostRunRecord, ...] = (),
    specs: tuple[_RuntimeTaskSpec, ...],
    task_records: tuple[dict[str, Any], ...],
) -> tuple[Literal["completed", "deferred", "blocked", "failed"], tuple[str, ...]]:
    fresh_candidate_asset_ids = (
        tuple(global_state.candidate_asset_ids)
        if candidate_asset_ids is None
        else tuple(candidate_asset_ids)
    )
    fresh_approved_asset_count = len(approved_assets)
    if call.node_id == "scope_confirmation" and not global_state.scope_snapshot_id:
        return "blocked", ("scope_snapshot_missing",)
    if call.node_id == "web_asset_discovery" and not task_records:
        return (
            "completed"
            if (fresh_candidate_asset_ids or fresh_approved_asset_count)
            else "deferred"
        ), ()
    if call.node_id == "web_asset_discovery":
        status, failures = _runtime_generation_status(task_records)
        if status != "completed" and not _generation_has_active_tasks(task_records):
            # The deterministic passive-discovery bootstrap already ingested
            # candidate assets; a terminal-but-failed LLM generation must not
            # stall the pipeline behind enrichment that already happened.
            if fresh_candidate_asset_ids or fresh_approved_asset_count:
                return "completed", ()
        return status, failures
    if call.node_id == "asset_review":
        return ("completed" if not fresh_candidate_asset_ids else "deferred"), ()
    if call.node_id == "enumerate" and not task_records:
        if not global_state.web_assessment_id:
            return "deferred", ()
        assessed_ids = (
            set(web_assessment.asset_ids) if web_assessment is not None else set()
        )
        unmeasured_asset_ids = tuple(
            asset.asset_id
            for asset in approved_assets
            if asset.asset_type
            in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
            and asset.asset_id not in assessed_ids
        )
        return ("completed" if not unmeasured_asset_ids else "deferred"), ()
    if call.node_id == "enumerate":
        # Knowledge retrieval, skill loading and attack correlation are
        # best-effort context enrichment for the Web generation.  After their
        # own retry budget is exhausted they must not keep the node deferred
        # forever: the Web worker still has forced skills and its own
        # observations.  Only the actual assessment lanes gate completion.
        gating_records = tuple(
            record
            for record in task_records
            if record.get("worker_kind")
            not in {"knowledge_retriever", "skill_loader", "attack_correlator"}
        )
        status, failures = _runtime_generation_status(gating_records)
        if global_state.web_assessment_id:
            # An active LLM generation still owns the node; never complete
            # past running workers just because deterministic coverage exists.
            if _generation_has_active_tasks(gating_records):
                return (
                    status if status in {"failed", "blocked"} else "deferred"
                ), failures
            # A deterministic probe may already have recorded a target-bound
            # assessment (the safety net behind this node).  The node is only
            # complete when every approved Web/domain asset has been measured
            # (successful coverage or a recorded no-response attempt); assets
            # that were never attempted keep the node active so the
            # deterministic bootstrap keeps making progress.  Terminal-but-
            # failed LLM workers no longer force completion on their own.
            assessed_ids = (
                set(web_assessment.asset_ids) if web_assessment is not None else set()
            )
            # `attempted` only means the probe started; it must not count as
            # measured.  Counting it here let the graph advance to
            # target_selection before the assessment landed, silently dropping
            # every URL from the Web branch handoff.
            unmeasured_asset_ids = tuple(
                asset.asset_id
                for asset in approved_assets
                if asset.asset_type
                in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
                and asset.asset_id not in assessed_ids
            )
            if not unmeasured_asset_ids:
                return "completed", ()
            # No LLM generation is running and coverage is still incomplete;
            # stay on this node and let the deterministic bootstrap converge it.
            return "deferred", ()
        return status, failures
    if call.node_id == "stage1_summary":
        # The attack-correlator generation is an enrichment lane, not a
        # Stage 1 completion gate: the operator summary must be produced as
        # soon as Web coverage and safe validation are finished.  Worker
        # failures remain visible in the summary payload and audit trail.
        return "completed", ()
    if call.node_id == "decide":
        if global_state.selected_target_ids and not global_state.host_run_ids:
            # A terminal host_handoff failure must surface as a blocked/failed
            # node instead of a forever-deferred one.  The operator can retry
            # the handoff task from the task center once the cause is fixed.
            handoff_records = tuple(
                record
                for record in task_records
                if record.get("worker_kind") == "host_handoff"
            )
            if any(
                str(record.get("status") or "").strip().lower()
                in {"failed", "blocked", "cancelled"}
                for record in handoff_records
            ):
                failed_ids = tuple(
                    str(record.get("task_id") or "")
                    for record in handoff_records
                    if str(record.get("status") or "").strip().lower()
                    in {"failed", "blocked", "cancelled"}
                )
                return "failed", tuple(
                    f"stage2_handoff_failed:{task_id}" for task_id in failed_ids
                )
            return "deferred", ("host_runs_not_prepared_for_selected_targets",)
        return "completed", ()
    if call.node_id == "prove":
        if any(spec.blockers for spec in specs):
            return "deferred", tuple(
                blocker for spec in specs for blocker in spec.blockers
            )
        host_run_count = len(global_state.host_run_ids)
        running_host_run_count = sum(
            1
            for run in host_runs
            if run.status
            in {HostRunStatus.PREPARED, HostRunStatus.QUEUED, HostRunStatus.RUNNING}
        )
        terminal_host_run_count = sum(
            1
            for run in host_runs
            if run.status
            in {
                HostRunStatus.SUCCEEDED,
                HostRunStatus.BUDGET_EXHAUSTED,
                HostRunStatus.FAILED,
                HostRunStatus.CANCELLED,
            }
        )
        host_runs_terminal = bool(
            host_run_count > 0
            and running_host_run_count == 0
            and terminal_host_run_count >= host_run_count
        )
        return ("completed" if host_runs_terminal else "deferred"), ()
    if call.node_id == "verify":
        return ("completed" if specs else "deferred"), ()
    if call.node_id == "skill_distiller":
        return ("completed" if specs else "deferred"), ()
    return "completed", ()


def _production_service_notes(
    call: AgentGraphServiceCall,
    *,
    created_task_ids: tuple[str, ...],
    reused_task_ids: tuple[str, ...],
) -> tuple[str, ...]:
    if created_task_ids:
        return (
            f"Production service handler materialized {len(created_task_ids)} Runtime task(s) for {call.node_id}.",
            "Workers own tool execution; LangGraph owns durable orchestration, checkpoints and Human-in-the-Loop state.",
        )
    if reused_task_ids:
        return (
            f"Production service handler reused {len(reused_task_ids)} existing Runtime task(s) for {call.node_id}.",
            "No duplicate task was created because the graph-service fact fingerprint is unchanged.",
        )
    return (
        f"Production service handler recorded {call.node_id} without materializing a new Runtime task.",
    )


def _graph_run_runtime_trace(graph_run: AgentGraphRunResponse) -> dict[str, Any]:
    trace = graph_run.final_state.metadata.get("graph_runtime_trace")
    if isinstance(trace, dict):
        return dict(trace)
    return {
        "runtime_id": str(graph_run.final_state.metadata.get("graph_runtime_id") or ""),
        "mode": str(graph_run.final_state.metadata.get("graph_runtime_mode") or ""),
        "checkpoint_backend": str(
            graph_run.final_state.metadata.get("graph_runtime_checkpoint_backend") or ""
        ),
        "checkpointer_active": bool(
            graph_run.final_state.metadata.get(
                "graph_runtime_checkpointer_active", False
            )
        ),
        "checkpointer_type": str(
            graph_run.final_state.metadata.get("graph_runtime_checkpointer_type") or ""
        ),
        "effective_thread_id": graph_run.final_state.graph_thread_id,
        "effective_branch_id": graph_run.final_state.branch_id,
        "parent_branch_id": graph_run.final_state.parent_branch_id,
        "requested_resume_from_checkpoint_id": str(
            graph_run.final_state.metadata.get(
                "graph_runtime_requested_resume_from_checkpoint_id"
            )
            or graph_run.final_state.metadata.get("requested_resume_from_checkpoint_id")
            or ""
        ),
        "requested_fork_from_checkpoint_id": str(
            graph_run.final_state.metadata.get(
                "graph_runtime_requested_fork_from_checkpoint_id"
            )
            or graph_run.final_state.metadata.get("requested_fork_from_checkpoint_id")
            or ""
        ),
        "checkpoint_count": len(graph_run.checkpoints),
        "checkpoint_ids": [
            checkpoint.checkpoint_id for checkpoint in graph_run.checkpoints
        ],
        "last_checkpoint_id": graph_run.checkpoints[-1].checkpoint_id
        if graph_run.checkpoints
        else "",
        "pending_interrupt_ids": [
            interrupt.interrupt_id for interrupt in graph_run.pending_interrupts
        ],
    }


def append_graph_interrupt_action_requests(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    graph_run: AgentGraphRunResponse,
    actor: str,
) -> tuple[AgentEvent, ...]:
    """Persist LangGraph interrupt() values as the single Human Gate model."""

    if not graph_run.pending_interrupts:
        return ()
    state = graph_run.final_state
    if not (state.mission_id and state.conversation_id and state.graph_run_id):
        return ()
    # `interrupt()` checkpoints before the wrapped node can return its
    # authoritative Control Plane patch. A previous Human Gate may therefore
    # have approved assets in the store while the resumed checkpoint still
    # carries the older empty lane. Rebuild only the mutable fact lane at the
    # moment this new gate is persisted, while preserving graph lineage from
    # the durable state.
    authoritative_state = build_engagement_agent_framework_state_from_store(
        store,
        engagement_id,
        branch_id=state.branch_id,
        mission_id=state.mission_id,
        conversation_id=state.conversation_id,
        graph_run_id=state.graph_run_id,
        graph_thread_id=state.graph_thread_id,
        parent_mission_id=state.parent_mission_id,
    ).global_state
    checkpoint_id = (
        graph_run.checkpoints[-1].checkpoint_id if graph_run.checkpoints else ""
    )
    existing_ids = {
        str((event.payload.get("action_request") or {}).get("action_request_id") or "")
        for event in store.list_events(engagement_id)
        if event.event_type == "action_request.created"
        and isinstance(event.payload.get("action_request"), dict)
    }
    existing_interrupts = {
        (
            str((event.payload.get("action_request") or {}).get("graph_run_id") or ""),
            str(
                (
                    (event.payload.get("action_request") or {}).get("resume_payload")
                    or {}
                ).get("interrupt_id")
                or ""
            ),
        )
        for event in store.list_events(engagement_id)
        if event.event_type == "action_request.created"
        and isinstance(event.payload.get("action_request"), dict)
        and isinstance(
            (event.payload.get("action_request") or {}).get("resume_payload"), dict
        )
    }
    host_run_id = state.host_run_ids[0] if len(state.host_run_ids) == 1 else None
    created: list[AgentEvent] = []
    for pending in graph_run.pending_interrupts:
        if (
            pending.interrupt_id == "select_stage2_targets"
            and not authoritative_state.web_assessment_id
            and not _engagement_has_direct_host_assets(store, engagement_id)
        ):
            # No Web assessment exists and there are no explicit IP/service
            # targets: a Host selection gate must never appear over an
            # unassessed asset set, even if a stale checkpoint still marks
            # assets eligible.  Discovery/assessment must run first.
            continue
        if pending.interrupt_id == "select_stage2_targets" and (
            _graph_runtime_nodes_have_unfinished_tasks(
                store.list_events(engagement_id),
                node_ids=frozenset({"web_asset_discovery", "enumerate"}),
            )
            or _engagement_has_probing_web_assets(store, engagement_id)
        ):
            # LangGraph may reach the target-selection checkpoint immediately
            # after materializing Stage 1 Runtime work.  The checkpoint is
            # durable, but it is not yet a user decision: showing it before
            # discovery/assessment workers finish lets the operator hand off
            # a partial asset snapshot.  The embedded/external scheduler will
            # re-run the authoritative graph once the whole worker generation
            # is complete, at which point the Gate is persisted with the final
            # eligible target set.
            continue
        action_request_id = stable_product_id(
            "action_request",
            state.graph_run_id,
            checkpoint_id,
            pending.interrupt_id,
        )
        if action_request_id in existing_ids:
            continue
        if (state.graph_run_id, pending.interrupt_id) in existing_interrupts:
            continue
        resume_payload: dict[str, Any] = {
            "interrupt_id": pending.interrupt_id,
            "node_id": pending.node_id,
            "decision_options": list(pending.decision_options),
            "state_refs": list(pending.state_refs),
            "checkpoint_id": checkpoint_id,
            "source_thread_id": state.graph_thread_id,
            "source_checkpoint_namespace": "",
        }
        # Persist the exact fact set presented by interrupt().  Decisions are
        # then applied to these immutable IDs before the checkpoint resumes;
        # the Control Plane never guesses from a newer Engagement snapshot.
        if pending.interrupt_id == "approve_assets":
            resume_payload.update(
                {
                    "candidate_asset_ids": list(
                        authoritative_state.candidate_asset_ids
                    ),
                    "approved_asset_ids": list(authoritative_state.approved_asset_ids),
                }
            )
        elif pending.interrupt_id == "select_stage2_targets":
            ready_ids = tuple(
                str(item)
                for item in (
                    authoritative_state.metadata.get("stage2_ready_asset_ids") or ()
                )
                if str(item)
            )
            if not ready_ids:
                # Never present a Host selection gate over an empty eligible
                # set: a stale Stage-1 state must recover through re-discovery
                # instead of asking the operator to confirm nothing.
                continue
            resume_payload.update(
                {
                    "eligible_asset_ids": list(ready_ids),
                    "approved_asset_ids": list(authoritative_state.approved_asset_ids),
                    "web_assessment_id": authoritative_state.web_assessment_id,
                    "prepare_host_runs": True,
                }
            )
        elif pending.interrupt_id == "publish_skill":
            resume_payload.update(
                {
                    "skill_refs": list(state.skill_refs),
                    "evidence_refs": list(state.evidence_refs),
                }
            )
        request = ActionRequest(
            action_request_id=action_request_id,
            engagement_id=engagement_id,
            mission_id=state.mission_id,
            conversation_id=state.conversation_id,
            graph_run_id=state.graph_run_id,
            host_run_id=host_run_id,
            gate_type=pending.gate_type,
            risk="high" if pending.gate_type == "high_risk_action" else "operator_gate",
            title=_interrupt_title(pending.gate_type),
            proposed_action=pending.reason,
            status=ActionRequestStatus.WAITING_USER,
            resume_payload=resume_payload,
        )
        created.append(
            emit_control_plane_event(
                store,
                engagement_id,
                event_type="action_request.created",
                actor=actor,
                run_id=host_run_id,
                mission_id=state.mission_id,
                conversation_id=state.conversation_id,
                graph_run_id=state.graph_run_id,
                payload={
                    "schema_version": "netsec.action_request_event/1",
                    "action_request": request.model_dump(mode="json"),
                    "checkpoint_id": checkpoint_id,
                    "graph_thread_id": state.graph_thread_id,
                },
            )
        )
    return tuple(created)


def _graph_runtime_nodes_have_unfinished_tasks(
    events: tuple[AgentEvent, ...],
    *,
    node_ids: frozenset[str],
) -> bool:
    """Project the completion barrier for graph-materialized Runtime tasks.

    This intentionally consumes the same append-only task events used by the
    runtime read model, while keeping the Agent Framework bridge independent
    of the Control Plane application's closure-owned snapshot builder.
    """

    statuses: dict[str, str] = {}
    tracked_ids: set[str] = set()
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "agent_runtime.task_created":
            task = payload.get("task") if isinstance(payload.get("task"), dict) else {}
            metadata = (
                task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
            )
            task_id = str(task.get("task_id") or "").strip()
            if (
                task_id
                and str(metadata.get("source") or "")
                == "agent_framework_service_handler"
                and str(metadata.get("graph_node_id") or "") in node_ids
            ):
                tracked_ids.add(task_id)
                statuses[task_id] = str(task.get("status") or "ready").strip().lower()
            continue
        task_id = str(payload.get("task_id") or "").strip()
        if not task_id or task_id not in tracked_ids:
            continue
        if event.event_type == "agent_runtime.task_updated":
            update = (
                payload.get("update") if isinstance(payload.get("update"), dict) else {}
            )
            if update.get("status") is not None:
                statuses[task_id] = str(update.get("status") or "").strip().lower()
        elif (
            event.event_type == "agent_runtime.task_released"
            and payload.get("status") is not None
        ):
            statuses[task_id] = str(payload.get("status") or "").strip().lower()
    # A task is only a successful barrier completion when it reached a clean
    # terminal state. deferred/blocked/failed still require retry or operator
    # repair and must not allow Stage 2 target selection over partial Stage 1
    # coverage.
    terminal_statuses = {"completed", "cancelled"}
    return any(status not in terminal_statuses for status in statuses.values())


def _graph_worker_generation_wait_reason(
    store: ControlPlaneStore,
    engagement_id: str,
) -> str:
    """Whether Runtime still has claimable/running graph-materialized work.

    The task event stream is the shared projection used by both graph entry and
    worker dispatch.  Only completed/cancelled release the graph generation.  A
    failed, blocked or deferred worker is a pause, not authorization to advance:
    r62 showed a failed Stage 1 provider call being followed by Stage 2 handoff.
    A retry/resume successor supersedes the failed source and releases the graph
    only after that successor completes.
    """

    statuses: dict[str, str] = {}
    successor_sources: dict[str, str] = {}
    for event in store.list_events(engagement_id):
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "agent_runtime.task_created":
            task = payload.get("task") if isinstance(payload.get("task"), dict) else {}
            metadata = (
                task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
            )
            task_id = str(task.get("task_id") or "").strip()
            if (
                not task_id
                or str(metadata.get("source") or "")
                != "agent_framework_service_handler"
            ):
                continue
            task_status = str(task.get("status") or "ready").strip().lower()
            statuses[task_id] = task_status
            source_task_id = str(task.get("source_task_id") or "").strip()
            branch_mode = str(metadata.get("branch_mode") or "").strip().lower()
            if source_task_id and branch_mode in {"retry", "resume"}:
                successor_sources[task_id] = source_task_id
            continue
        task_id = str(payload.get("task_id") or "").strip()
        if not task_id or task_id not in statuses:
            continue
        if event.event_type == "agent_runtime.task_updated":
            update = (
                payload.get("update") if isinstance(payload.get("update"), dict) else {}
            )
            if update.get("status") is not None:
                statuses[task_id] = str(update.get("status") or "").strip().lower()
        elif (
            event.event_type == "agent_runtime.task_released"
            and payload.get("status") is not None
        ):
            statuses[task_id] = str(payload.get("status") or "").strip().lower()
    active = {
        "ready",
        "running",
        "leased",
        "claimed",
        "queued",
        "started",
        "deferred",
        "blocked",
        "failed",
    }
    superseded: set[str] = set()
    for successor_id, status in statuses.items():
        if status != "completed":
            continue
        source_task_id = successor_sources.get(successor_id)
        seen: set[str] = set()
        while source_task_id and source_task_id not in seen:
            seen.add(source_task_id)
            superseded.add(source_task_id)
            source_task_id = successor_sources.get(source_task_id)
    return (
        "runtime_worker_generation_active"
        if any(
            status in active and task_id not in superseded
            for task_id, status in statuses.items()
        )
        else ""
    )


def _engagement_has_probing_web_assets(
    store: ControlPlaneStore, engagement_id: str
) -> bool:
    """Return True while the deterministic Web probe is still covering assets."""

    try:
        assets = store.list_assets(engagement_id)
    except Exception:  # noqa: BLE001 - gate projection is best-effort.
        return False
    return any(str(asset.web_coverage or "") == "probing" for asset in assets)


def _engagement_has_direct_host_assets(
    store: ControlPlaneStore, engagement_id: str
) -> bool:
    """Return True when approved IP/service assets can enter Stage 2 directly."""

    try:
        assets = store.list_assets(engagement_id)
    except Exception:  # noqa: BLE001 - gate projection is best-effort.
        return False
    return any(
        asset.status is AssetStatus.APPROVED
        and asset.asset_type in {AssetType.IP, AssetType.SERVICE}
        for asset in assets
    )


def _interrupt_title(gate_type: str) -> str:
    return {
        "scope_confirmation": "Confirm scope",
        "asset_approval": "Approve discovered assets",
        "target_selection": "Confirm Host targets",
        "high_risk_action": "Review high-risk action",
        "evidence_claim_review": "Review evidence claim",
        "skill_publication": "Review Skill publication",
        "resume_or_fork": "Resume or fork checkpoint",
    }.get(gate_type, "Review Agent action")


def append_engagement_agent_graph_run_event(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    graph_run: AgentGraphRunResponse,
    state: EngagementAgentFrameworkStateResponse,
    actor: str,
    reason: str,
    event_type: str = "agent_framework.graph_dry_run",
    handler_mode: Literal["binding", "production_plan"] | None = None,
) -> AgentEvent:
    runtime_trace = _graph_run_runtime_trace(graph_run)
    event = emit_control_plane_event(
        store,
        engagement_id,
        event_type=event_type,
        actor=actor,
        mission_id=graph_run.final_state.mission_id or None,
        conversation_id=graph_run.final_state.conversation_id or None,
        graph_run_id=graph_run.final_state.graph_run_id or None,
        payload={
            "schema_version": "netsec.agent_framework_graph_run_event/1",
            "handler_mode": handler_mode
            or ("production_plan" if not graph_run.dry_run else "binding"),
            "reason": reason,
            "run_id": graph_run.run_id,
            "backend": graph_run.backend,
            "status": graph_run.status,
            "dry_run": graph_run.dry_run,
            "graph_runtime_id": str(
                graph_run.final_state.metadata.get("graph_runtime_id") or ""
            ),
            "graph_runtime_mode": str(
                graph_run.final_state.metadata.get("graph_runtime_mode") or ""
            ),
            "graph_runtime_thread_id": str(
                graph_run.final_state.metadata.get("graph_runtime_thread_id") or ""
            ),
            "graph_runtime_branch_id": str(
                graph_run.final_state.metadata.get("graph_runtime_branch_id") or ""
            ),
            "graph_runtime_effective_thread_id": str(
                graph_run.final_state.metadata.get("graph_runtime_effective_thread_id")
                or graph_run.final_state.graph_thread_id
            ),
            "graph_runtime_effective_branch_id": str(
                graph_run.final_state.metadata.get("graph_runtime_effective_branch_id")
                or graph_run.final_state.branch_id
            ),
            "graph_runtime_parent_branch_id": graph_run.final_state.parent_branch_id,
            "graph_runtime_event_sink": str(
                graph_run.final_state.metadata.get("graph_runtime_event_sink") or ""
            ),
            "graph_runtime_checkpoint_backend": str(
                graph_run.final_state.metadata.get("graph_runtime_checkpoint_backend")
                or ""
            ),
            "graph_runtime_checkpointer_active": bool(
                graph_run.final_state.metadata.get(
                    "graph_runtime_checkpointer_active", False
                )
            ),
            "graph_runtime_checkpointer_type": str(
                graph_run.final_state.metadata.get("graph_runtime_checkpointer_type")
                or ""
            ),
            "graph_runtime_requested_resume_from_checkpoint_id": str(
                graph_run.final_state.metadata.get(
                    "graph_runtime_requested_resume_from_checkpoint_id"
                )
                or ""
            ),
            "graph_runtime_requested_fork_from_checkpoint_id": str(
                graph_run.final_state.metadata.get(
                    "graph_runtime_requested_fork_from_checkpoint_id"
                )
                or ""
            ),
            "graph_runtime_trace": runtime_trace,
            "initial_state_sha256": graph_run.initial_state_sha256,
            "final_state_sha256": graph_run.final_state_sha256,
            "source_sha256": state.source_sha256,
            "current_node": graph_run.final_state.current_node,
            "current_phase": graph_run.final_state.current_phase,
            "next_action": graph_run.final_state.next_action,
            "checkpoint_ids": [
                checkpoint.checkpoint_id for checkpoint in graph_run.checkpoints
            ],
            "pending_interrupt_ids": [
                interrupt.interrupt_id for interrupt in graph_run.pending_interrupts
            ],
            "node_runs": [
                {
                    "node_id": record.node_id,
                    "status": record.status,
                    "phase": record.phase,
                    "checkpoint_id": record.checkpoint_id,
                    "interrupt_ids": list(record.interrupt_ids),
                }
                for record in graph_run.node_runs
            ],
            "state_summary": {
                "candidate_asset_count": len(graph_run.final_state.candidate_asset_ids),
                "approved_asset_count": len(graph_run.final_state.approved_asset_ids),
                "selected_target_count": len(graph_run.final_state.selected_target_ids),
                "host_run_count": len(graph_run.final_state.host_run_ids),
                "evidence_ref_count": len(graph_run.final_state.evidence_refs),
                "knowledge_ref_count": len(graph_run.final_state.knowledge_refs),
                "skill_ref_count": len(graph_run.final_state.skill_refs),
                "context_cache_key": graph_run.final_state.context_cache_key,
                "graph_runtime_mode": str(
                    graph_run.final_state.metadata.get("graph_runtime_mode") or ""
                ),
                "graph_runtime_effective_thread_id": runtime_trace.get(
                    "effective_thread_id", ""
                ),
                "graph_runtime_effective_branch_id": runtime_trace.get(
                    "effective_branch_id", ""
                ),
                "graph_runtime_last_checkpoint_id": runtime_trace.get(
                    "last_checkpoint_id", ""
                ),
                "graph_runtime_checkpoint_count": runtime_trace.get(
                    "checkpoint_count", 0
                ),
            },
            "final_state": graph_run.final_state.model_dump(mode="json"),
            # Durable state snapshots live in the LangGraph checkpointer.  An
            # event only needs stable references for audit/history/fork UI;
            # embedding every full state snapshot here repeated the same
            # growing metadata once per node and made a small Stage 1 run
            # produce megabyte-scale `/events` responses.
            "checkpoints": [
                {
                    "checkpoint_id": checkpoint.checkpoint_id,
                    "node_id": checkpoint.node_id,
                    "branch_id": checkpoint.branch_id,
                    "graph_thread_id": checkpoint.graph_thread_id,
                    "state_sha256": checkpoint.state_sha256,
                }
                for checkpoint in graph_run.checkpoints
            ],
        },
        run_id=graph_run.final_state.host_run_ids[0]
        if len(graph_run.final_state.host_run_ids) == 1
        else None,
    )
    _freeze_mission_coverage_once(
        store,
        engagement_id,
        graph_run=graph_run,
        event_type=event_type,
    )
    return event


_GRAPH_TASK_CREATION_LOCK = threading.Lock()
