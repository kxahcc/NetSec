from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netsec_agent_framework import (
    AgentGraphRunRequest,
    AgentGraphRunResponse,
    AgentGraphServiceCall,
    AgentGraphServiceResult,
    NetSecAgentGlobalState,
    build_service_node_handlers,
    run_netsec_v2_graph,
)
from netsec_v2_contracts import (
    AgentEvent,
    ApprovalDecision,
    ApprovalDecisionType,
    Asset,
    AssetStatus,
    CandidateFinding,
    EvidenceReference,
    HostRunRecord,
    WebSurface,
)

from .conversation_memory import ConversationMemoryQuery, build_conversation_memory_snapshot
from .host_evidence import collect_evidence_refs
from .stage2_readiness import stage2_ready_assets, stage2_web_coverage_missing_assets
from .store import ControlPlaneStore, EngagementRecord, WebAssessmentRecord


class EngagementAgentFrameworkStateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.engagement_agent_framework_state/1"] = "netsec.engagement_agent_framework_state/1"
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
    resume_from_checkpoint_id: str = Field(default="", max_length=180)
    fork_from_checkpoint_id: str = Field(default="", max_length=180)
    branch_id: str = Field(default="", max_length=180)
    reason: str = Field(default="operator requested engagement-backed Agent graph dry-run", max_length=800)


class EngagementAgentGraphRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.engagement_agent_graph_run/1"] = "netsec.engagement_agent_graph_run/1"
    engagement_id: str
    state: EngagementAgentFrameworkStateResponse
    graph_run: AgentGraphRunResponse
    event: AgentEvent


class EngagementAgentGraphRunHistoryRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    event_id: str
    backend: str
    status: str
    dry_run: bool = True
    source_sha256: str = ""
    initial_state_sha256: str = ""
    final_state_sha256: str = ""
    current_node: str = ""
    current_phase: str = ""
    next_action: str = ""
    checkpoint_ids: tuple[str, ...] = Field(default_factory=tuple)
    pending_interrupt_ids: tuple[str, ...] = Field(default_factory=tuple)
    node_run_count: int = 0
    checkpoint_count: int = 0
    created_at: datetime
    actor: str
    reason: str = ""
    state_summary: dict[str, Any] = Field(default_factory=dict)
    final_state: NetSecAgentGlobalState | None = None


class EngagementAgentGraphRunHistoryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.engagement_agent_graph_run_history/1"] = "netsec.engagement_agent_graph_run_history/1"
    engagement_id: str
    runs: tuple[EngagementAgentGraphRunHistoryRecord, ...] = Field(default_factory=tuple)
    latest_run: EngagementAgentGraphRunHistoryRecord | None = None
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)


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
) -> EngagementAgentFrameworkStateResponse:
    candidate_asset_ids = tuple(asset.asset_id for asset in assets if asset.status is AssetStatus.CANDIDATE)
    approved_asset_ids = tuple(asset.asset_id for asset in assets if asset.status is AssetStatus.APPROVED)
    approved_assets = tuple(asset for asset in assets if asset.status is AssetStatus.APPROVED)
    stage2_ready = stage2_ready_assets(approved_assets, assessment)
    web_coverage_missing = stage2_web_coverage_missing_assets(approved_assets, assessment)
    selected_target_ids = _latest_selected_target_ids(approvals, events)
    evidence_refs = _all_evidence_refs(assessment, events)
    skill_refs = _extract_skill_refs(events, host_runs)
    knowledge_refs = _extract_knowledge_refs(events, assessment)
    latest_intake_plan = _latest_operator_intake_plan_payload(events)
    latest_intake_route = _operator_intake_route_payload(latest_intake_plan)
    memory = build_conversation_memory_snapshot(
        engagement_id=engagement.engagement_id,
        events=events,
        query=ConversationMemoryQuery(
            agent_role="supervisor",
            max_items=48,
            max_memory_tokens=6000,
            include_deferred=False,
        ),
    )
    current_node, current_phase = _derive_current_node_and_phase(
        candidate_asset_ids=candidate_asset_ids,
        approved_asset_ids=approved_asset_ids,
        stage2_ready_asset_ids=tuple(asset.asset_id for asset in stage2_ready),
        selected_target_ids=selected_target_ids,
        assessment=assessment,
        host_runs=host_runs,
        evidence_refs=evidence_refs,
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
        branch_id=branch_id,
        current_node=current_node,
        current_phase=current_phase,
        autonomy_mode=_autonomy_mode_for_risk(str(engagement.scope_snapshot.risk_mode.value)),
        operator_intent=_operator_intent(explicit_goal, events, engagement),
        scope_snapshot_id=engagement.scope_snapshot.snapshot_id,
        candidate_asset_ids=candidate_asset_ids,
        approved_asset_ids=approved_asset_ids,
        web_assessment_id=_web_assessment_id(assessment),
        selected_target_ids=selected_target_ids,
        host_run_ids=tuple(run.run_id for run in host_runs),
        evidence_refs=tuple(ref.evidence_id for ref in evidence_refs),
        knowledge_refs=knowledge_refs,
        skill_refs=skill_refs,
        loaded_skill_names=tuple(_skill_name_from_ref(ref) for ref in skill_refs),
        tool_manifest_hashes=_tool_manifest_hashes(events, host_runs),
        conversation_memory_refs=tuple(item.memory_id for item in memory.retained_items),
        context_cache_key=memory.cache.cache_key,
        blockers=blockers,
        next_action=_next_action(current_node, blockers, assessment, host_runs),
        metrics=metrics,
        metadata={
            "source": "control_plane_event_sourced_bridge",
            "scope_allowed_roots": list(engagement.scope_snapshot.allowed_roots),
            "risk_mode": engagement.scope_snapshot.risk_mode.value,
            "active_quotas": engagement.scope_snapshot.quotas.model_dump(mode="json"),
            "web_surface": _web_surface_summary(assessment.web_surface if assessment else None),
            "host_run_status_counts": dict(Counter(run.status.value for run in host_runs)),
            "candidate_finding_ids": [
                finding.finding_id
                for finding in (assessment.candidate_findings if assessment else ())
            ],
            "stage2_ready_asset_ids": [asset.asset_id for asset in stage2_ready],
            "web_coverage_missing_asset_ids": [asset.asset_id for asset in web_coverage_missing],
            "operator_intake_start_phase": str(latest_intake_plan.get("start_phase") or "") if latest_intake_plan else "",
            "operator_intake_router_backend": str(latest_intake_route.get("router_backend") or "") if latest_intake_route else "",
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
    )


def run_engagement_agent_graph_dry_run(
    store: ControlPlaneStore,
    engagement_id: str,
    request: EngagementAgentGraphRunRequest,
) -> EngagementAgentGraphRunResponse:
    state = build_engagement_agent_framework_state_from_store(
        store,
        engagement_id,
        explicit_goal=request.explicit_goal,
        branch_id=request.branch_id,
    )
    graph_run = run_netsec_v2_graph(
        AgentGraphRunRequest(
            initial_state=state.global_state,
            max_nodes=request.max_nodes,
            require_langgraph=request.require_langgraph,
            approved_interrupt_ids=request.approved_interrupt_ids,
            resume_from_checkpoint_id=request.resume_from_checkpoint_id,
            fork_from_checkpoint_id=request.fork_from_checkpoint_id,
            dry_run=True,
            reason=request.reason,
        ),
        node_handlers=build_service_node_handlers(_engagement_graph_service_caller(state)),
    )
    event = append_engagement_agent_graph_run_event(
        store,
        engagement_id,
        graph_run=graph_run,
        state=state,
        actor=request.actor_id,
        reason=request.reason,
    )
    return EngagementAgentGraphRunResponse(
        engagement_id=engagement_id,
        state=state,
        graph_run=graph_run,
        event=event,
    )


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

    def caller(call: AgentGraphServiceCall, global_state: NetSecAgentGlobalState) -> AgentGraphServiceResult:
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
                notes=("Operator intent and scope snapshot were derived from Control Plane event stream.",),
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
                notes=("ScopePolicySnapshot and asset approval facts are bound to this graph run.",),
                audit_payload=audit_payload,
            )
        if call.node_id == "web_asset_discovery":
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="completed" if global_state.approved_asset_ids else "deferred",
                active_worker_ids=("passive_recon", "asset_normalization", "ownership_boundary"),
                knowledge_refs=global_state.knowledge_refs,
                metrics={
                    **metrics,
                    "approved_asset_count": len(global_state.approved_asset_ids),
                    "candidate_asset_count": len(global_state.candidate_asset_ids),
                },
                notes=("Web Asset worker service boundary is bound; real discovery remains explicit worker execution.",),
                audit_payload=audit_payload,
            )
        if call.node_id == "web_surface_assessment":
            assessment_ready = bool(global_state.web_assessment_id)
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="completed" if assessment_ready else "deferred",
                active_worker_ids=("web_surface_assessment", "technology_waf", "safe_validation"),
                evidence_refs=global_state.evidence_refs,
                knowledge_refs=global_state.knowledge_refs,
                skill_refs=global_state.skill_refs,
                metrics={
                    **metrics,
                    "web_assessment_bound": assessment_ready,
                    "candidate_finding_count": int(source_metrics.get("candidate_finding_count") or 0),
                    "web_service_observation_count": int(source_metrics.get("web_service_observation_count") or 0),
                },
                notes=("Web assessment package, safe-validation candidates and evidence refs are bound when present.",),
                audit_payload={
                    **audit_payload,
                    "web_surface": global_state.metadata.get("web_surface", {}),
                    "candidate_finding_ids": global_state.metadata.get("candidate_finding_ids", []),
                },
            )
        if call.node_id == "target_selection":
            needs_handoff = bool(global_state.selected_target_ids and not global_state.host_run_ids)
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="deferred" if needs_handoff else "completed",
                blockers=("host_runs_not_prepared_for_selected_targets",) if needs_handoff else (),
                metrics={
                    **metrics,
                    "selected_target_count": len(global_state.selected_target_ids),
                    "host_run_count": len(global_state.host_run_ids),
                },
                notes=("Stage 2 handoff gate is bound to selected targets and isolated Host runs.",),
                audit_payload=audit_payload,
            )
        if call.node_id == "host_pentest":
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="completed" if global_state.host_run_ids else "deferred",
                active_worker_ids=("host_pentest",),
                evidence_refs=global_state.evidence_refs,
                knowledge_refs=global_state.knowledge_refs,
                skill_refs=global_state.skill_refs,
                metrics={
                    **metrics,
                    "host_run_count": len(global_state.host_run_ids),
                    "running_host_run_count": int(source_metrics.get("running_host_run_count") or 0),
                    "terminal_host_run_count": int(source_metrics.get("terminal_host_run_count") or 0),
                },
                notes=("Host Pentest stage is bound as V2 Stage 2; real actions remain Host runtime responsibility.",),
                audit_payload={
                    **audit_payload,
                    "tool_manifest_hashes": list(global_state.tool_manifest_hashes),
                },
            )
        if call.node_id == "evidence_judge":
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="completed" if global_state.evidence_refs else "deferred",
                evidence_refs=global_state.evidence_refs,
                metrics={**metrics, "evidence_ref_count": len(global_state.evidence_refs)},
                notes=("Evidence Judge service boundary is bound to strict evidence refs, not raw banner claims.",),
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
                    "skill_distillation_candidate_count": 1 if global_state.evidence_refs else 0,
                },
                notes=("Skill Distiller boundary is bound; draft publication remains separate Human Gate workflow.",),
                audit_payload=audit_payload,
            )
        return AgentGraphServiceResult(
            node_id=call.node_id,
            metrics={
                **metrics,
                "final_blocker_count": len(global_state.blockers),
                "final_evidence_ref_count": len(global_state.evidence_refs),
            },
            notes=("Report and recovery service boundary summarized graph facts for UI and audit.",),
            audit_payload=audit_payload,
        )

    return caller


def append_engagement_agent_graph_run_event(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    graph_run: AgentGraphRunResponse,
    state: EngagementAgentFrameworkStateResponse,
    actor: str,
    reason: str,
) -> AgentEvent:
    return store.append_event(
        engagement_id,
        event_type="agent_framework.graph_dry_run",
        actor=actor,
        payload={
            "schema_version": "netsec.agent_framework_graph_run_event/1",
            "reason": reason,
            "run_id": graph_run.run_id,
            "backend": graph_run.backend,
            "status": graph_run.status,
            "dry_run": graph_run.dry_run,
            "initial_state_sha256": graph_run.initial_state_sha256,
            "final_state_sha256": graph_run.final_state_sha256,
            "source_sha256": state.source_sha256,
            "current_node": graph_run.final_state.current_node,
            "current_phase": graph_run.final_state.current_phase,
            "next_action": graph_run.final_state.next_action,
            "checkpoint_ids": [checkpoint.checkpoint_id for checkpoint in graph_run.checkpoints],
            "pending_interrupt_ids": [interrupt.interrupt_id for interrupt in graph_run.pending_interrupts],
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
            },
            "final_state": graph_run.final_state.model_dump(mode="json"),
            "checkpoints": [checkpoint.model_dump(mode="json") for checkpoint in graph_run.checkpoints],
        },
        run_id=graph_run.final_state.host_run_ids[0] if len(graph_run.final_state.host_run_ids) == 1 else None,
    )


def build_engagement_agent_graph_run_history(
    *,
    engagement_id: str,
    events: tuple[AgentEvent, ...],
    limit: int = 20,
) -> EngagementAgentGraphRunHistoryResponse:
    runs = tuple(_history_record_from_event(event) for event in events if event.event_type == "agent_framework.graph_dry_run")
    runs = tuple(record for record in runs if record is not None)
    runs = tuple(sorted(runs, key=lambda record: (record.created_at, record.event_id), reverse=True)[:limit])
    latest = runs[0] if runs else None
    return EngagementAgentGraphRunHistoryResponse(
        engagement_id=engagement_id,
        runs=runs,
        latest_run=latest,
        metrics={
            "run_count": len(runs),
            "interrupted_count": sum(1 for run in runs if run.status == "interrupted"),
            "blocked_count": sum(1 for run in runs if run.status == "blocked"),
            "completed_count": sum(1 for run in runs if run.status == "completed"),
            "latest_run_id": latest.run_id if latest else "",
            "latest_pending_interrupt_count": len(latest.pending_interrupt_ids) if latest else 0,
        },
    )


def build_engagement_agent_graph_run_history_from_store(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    limit: int = 20,
) -> EngagementAgentGraphRunHistoryResponse:
    store.get_engagement(engagement_id)
    return build_engagement_agent_graph_run_history(
        engagement_id=engagement_id,
        events=store.list_events(engagement_id),
        limit=limit,
    )


def _latest_selected_target_ids(
    approvals: tuple[ApprovalDecision, ...],
    events: tuple[AgentEvent, ...],
) -> tuple[str, ...]:
    for decision in reversed(approvals):
        if decision.decision_type is ApprovalDecisionType.SELECT_TARGETS:
            return tuple(_strings(decision.payload.get("asset_ids")))
    for event in reversed(events):
        if event.event_type == "targets.selected":
            return tuple(_strings(event.payload.get("asset_ids")))
    return ()


def _latest_operator_intake_plan_payload(events: tuple[AgentEvent, ...]) -> dict[str, Any]:
    for event in reversed(events):
        if event.event_type != "operator_intake.committed" or not isinstance(event.payload, dict):
            continue
        plan = event.payload.get("plan")
        if isinstance(plan, dict):
            return plan
    return {}


def _operator_intake_route_payload(plan: dict[str, Any]) -> dict[str, Any]:
    route = plan.get("intake_route") if isinstance(plan, dict) else None
    return dict(route) if isinstance(route, dict) else {}


def _history_record_from_event(event: AgentEvent) -> EngagementAgentGraphRunHistoryRecord | None:
    payload = event.payload if isinstance(event.payload, dict) else {}
    run_id = str(payload.get("run_id") or "").strip()
    if not run_id:
        return None
    raw_state = payload.get("final_state")
    final_state: NetSecAgentGlobalState | None = None
    if isinstance(raw_state, dict):
        try:
            final_state = NetSecAgentGlobalState.model_validate(raw_state)
        except Exception:
            final_state = None
    return EngagementAgentGraphRunHistoryRecord(
        run_id=run_id,
        event_id=event.event_id,
        backend=str(payload.get("backend") or ""),
        status=str(payload.get("status") or ""),
        dry_run=bool(payload.get("dry_run", True)),
        source_sha256=str(payload.get("source_sha256") or ""),
        initial_state_sha256=str(payload.get("initial_state_sha256") or ""),
        final_state_sha256=str(payload.get("final_state_sha256") or ""),
        current_node=str(payload.get("current_node") or ""),
        current_phase=str(payload.get("current_phase") or ""),
        next_action=str(payload.get("next_action") or ""),
        checkpoint_ids=tuple(_strings(payload.get("checkpoint_ids"))),
        pending_interrupt_ids=tuple(_strings(payload.get("pending_interrupt_ids"))),
        node_run_count=len(payload.get("node_runs") or []) if isinstance(payload.get("node_runs"), list) else 0,
        checkpoint_count=len(payload.get("checkpoints") or []) if isinstance(payload.get("checkpoints"), list) else len(_strings(payload.get("checkpoint_ids"))),
        created_at=event.created_at,
        actor=event.actor,
        reason=str(payload.get("reason") or ""),
        state_summary=payload.get("state_summary") if isinstance(payload.get("state_summary"), dict) else {},
        final_state=final_state,
    )


def _all_evidence_refs(
    assessment: WebAssessmentRecord | None,
    events: tuple[AgentEvent, ...],
) -> tuple[EvidenceReference, ...]:
    assessment_refs: list[EvidenceReference] = []
    if assessment is not None:
        assessment_refs.extend(assessment.evidence_refs)
        assessment_refs.extend(assessment.web_surface.screenshots)
        for observation in assessment.web_surface.service_observations:
            assessment_refs.extend(observation.evidence_refs)
        for relation in assessment.relations:
            assessment_refs.extend(relation.evidence_refs)
        for finding in assessment.candidate_findings:
            assessment_refs.extend(finding.evidence_refs)
    refs = list(collect_evidence_refs(assessment_refs=tuple(assessment_refs), host_events=events))
    for event in events:
        refs.extend(event.evidence_refs)
    unique: dict[str, EvidenceReference] = {}
    for ref in refs:
        unique[ref.evidence_id] = ref
    return tuple(sorted(unique.values(), key=lambda ref: (ref.observed_at, ref.evidence_id)))


def _extract_skill_refs(events: tuple[AgentEvent, ...], host_runs: tuple[HostRunRecord, ...]) -> tuple[str, ...]:
    refs: list[str] = []
    for run in host_runs:
        refs.extend(run.handoff.skill_refs)
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        refs.extend(_strings(payload.get("skill_refs")))
        refs.extend(_strings(payload.get("skill_names")))
        for key in ("skill_name", "name"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                refs.append(value.strip())
        skill = payload.get("skill")
        if isinstance(skill, dict) and isinstance(skill.get("name"), str):
            refs.append(str(skill["name"]).strip())
    return _dedupe_tuple(ref for ref in refs if ref)


def _extract_knowledge_refs(events: tuple[AgentEvent, ...], assessment: WebAssessmentRecord | None) -> tuple[str, ...]:
    refs: list[str] = []
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        refs.extend(_strings(payload.get("knowledge_refs")))
        refs.extend(_strings(payload.get("knowledge_source_ids")))
        refs.extend(_strings(payload.get("imported_source_ids")))
        refs.extend(_strings(payload.get("source_ids")))
        for key in ("knowledge_ref", "source_id"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                refs.append(value.strip())
        hits = payload.get("knowledge_hits")
        if isinstance(hits, list):
            refs.extend(_source_ids_from_knowledge_hits(hits))
    if assessment is not None:
        for finding in assessment.candidate_findings:
            refs.extend(_strings(_model_dump(finding).get("knowledge_refs")))
    return _dedupe_tuple(ref for ref in refs if ref)


def _source_ids_from_knowledge_hits(hits: list[Any]) -> list[str]:
    source_ids: list[str] = []
    for item in hits:
        if not isinstance(item, dict):
            continue
        source = item.get("source") if isinstance(item.get("source"), dict) else {}
        citation = item.get("citation") if isinstance(item.get("citation"), dict) else {}
        for value in (source.get("source_id"), citation.get("source_id"), item.get("source_id")):
            if isinstance(value, str) and value.strip():
                source_ids.append(value.strip())
    return source_ids


def _tool_manifest_hashes(events: tuple[AgentEvent, ...], host_runs: tuple[HostRunRecord, ...]) -> tuple[str, ...]:
    hashes: list[str] = []
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        for key in ("tool_runtime_manifest_hash", "manifest_hash", "tool_manifest_hash"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                hashes.append(value.strip())
        manifest = payload.get("tool_runtime_manifest")
        if isinstance(manifest, dict):
            value = manifest.get("manifest_hash")
            if isinstance(value, str) and value.strip():
                hashes.append(value.strip())
    for run in host_runs:
        metadata = _model_dump(run).get("metadata")
        if isinstance(metadata, dict):
            value = metadata.get("tool_runtime_manifest_hash")
            if isinstance(value, str) and value.strip():
                hashes.append(value.strip())
    return _dedupe_tuple(hashes)


def _operator_intent(explicit_goal: str, events: tuple[AgentEvent, ...], engagement: EngagementRecord) -> str:
    if explicit_goal.strip():
        return explicit_goal.strip()
    for event in reversed(events):
        if event.event_type == "operator_intake.committed":
            payload = event.payload if isinstance(event.payload, dict) else {}
            for key in ("operator_message", "normalized_goal", "message"):
                value = payload.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
    roots = ", ".join(engagement.scope_snapshot.allowed_roots)
    return f"Continue authorized NetSec V2 engagement for {roots}."


def _derive_current_node_and_phase(
    *,
    candidate_asset_ids: tuple[str, ...],
    approved_asset_ids: tuple[str, ...],
    stage2_ready_asset_ids: tuple[str, ...],
    selected_target_ids: tuple[str, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    evidence_refs: tuple[EvidenceReference, ...],
) -> tuple[str, str]:
    if host_runs:
        if evidence_refs and all(run.status.value in {"succeeded", "failed", "cancelled"} for run in host_runs):
            return "evidence_judge", "evidence_judge"
        return "host_pentest", "host_pentest"
    if selected_target_ids:
        return "target_selection", "target_selection"
    if stage2_ready_asset_ids:
        return "target_selection", "target_selection"
    if assessment is not None:
        return "target_selection", "target_selection"
    if approved_asset_ids:
        return "web_asset_discovery", "asset_discovery"
    if candidate_asset_ids:
        return "scope_confirmation", "scope_confirmation"
    return "operator_intake", "intake"


def _derive_blockers(
    *,
    assets: tuple[Asset, ...],
    approved_asset_ids: tuple[str, ...],
    assessment: WebAssessmentRecord | None,
    selected_target_ids: tuple[str, ...],
    host_runs: tuple[HostRunRecord, ...],
) -> tuple[str, ...]:
    blockers: list[str] = []
    approved_lookup = {asset.asset_id: asset for asset in assets}
    approved_assets = tuple(approved_lookup[asset_id] for asset_id in approved_asset_ids if asset_id in approved_lookup)
    ready_assets = stage2_ready_assets(approved_assets, assessment)
    selected_assets = tuple(approved_lookup[asset_id] for asset_id in selected_target_ids if asset_id in approved_lookup)
    missing_assessment = (
        stage2_web_coverage_missing_assets(selected_assets, assessment)
        if selected_assets
        else stage2_web_coverage_missing_assets(approved_assets, assessment)
    )
    if missing_assessment and (selected_assets or not ready_assets):
        blockers.append("approved_assets_missing_web_assessment_coverage")
    if selected_target_ids and not host_runs:
        blockers.append("host_runs_not_prepared_for_selected_targets")
    return tuple(blockers)


def _next_action(
    current_node: str,
    blockers: tuple[str, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
) -> str:
    if blockers:
        if "approved_assets_missing_web_assessment_coverage" in blockers:
            return "Probe approved Web/domain assets missing latest Web assessment coverage, or choose explicit IP/service targets for direct Host review."
        if "host_runs_not_prepared_for_selected_targets" in blockers:
            return "Prepare isolated Host Pentest runs from the selected targets."
    if current_node == "operator_intake":
        return "Plan or commit an operator intake request, then discover candidate assets."
    if current_node == "scope_confirmation":
        return "Review candidate ownership and approve or reject assets."
    if current_node == "web_asset_discovery":
        return "Run passive discovery and Web surface assessment workers for approved scope."
    if current_node == "target_selection":
        finding_count = len(assessment.candidate_findings) if assessment else 0
        return f"Select Stage 2 targets after reviewing Web surface and {finding_count} candidate finding(s)."
    if current_node == "host_pentest":
        running = [run.run_id for run in host_runs if run.status.value == "running"]
        return "Monitor running Host run(s): " + ", ".join(running) if running else "Start or resume prepared Host Agent runs."
    if current_node == "evidence_judge":
        return "Calibrate evidence levels, generate Skill drafts, and decide report/recovery next steps."
    return "Review report, recovery state and remaining conformance gaps."


def _metrics(
    *,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    events: tuple[AgentEvent, ...],
    approvals: tuple[ApprovalDecision, ...],
    evidence_refs: tuple[EvidenceReference, ...],
    skill_refs: tuple[str, ...],
    knowledge_refs: tuple[str, ...],
    memory_item_count: int,
    retained_memory_item_count: int,
) -> dict[str, int | float | str | bool]:
    status_counts = Counter(asset.status.value for asset in assets)
    host_counts = Counter(run.status.value for run in host_runs)
    web_surface = assessment.web_surface if assessment else None
    return {
        "asset_count": len(assets),
        "candidate_asset_count": status_counts.get("candidate", 0),
        "approved_asset_count": status_counts.get("approved", 0),
        "rejected_asset_count": status_counts.get("rejected", 0),
        "web_assessment_present": assessment is not None,
        "web_url_count": len(web_surface.urls) if web_surface else 0,
        "web_service_observation_count": len(web_surface.service_observations) if web_surface else 0,
        "web_technology_count": len(web_surface.technologies) if web_surface else 0,
        "candidate_finding_count": len(assessment.candidate_findings) if assessment else 0,
        "host_run_count": len(host_runs),
        "running_host_run_count": host_counts.get("running", 0),
        "prepared_host_run_count": host_counts.get("prepared", 0),
        "terminal_host_run_count": sum(host_counts.get(status, 0) for status in ("succeeded", "failed", "cancelled")),
        "evidence_ref_count": len(evidence_refs),
        "skill_ref_count": len(skill_refs),
        "knowledge_ref_count": len(knowledge_refs),
        "approval_count": len(approvals),
        "event_count": len(events),
        "memory_item_count": memory_item_count,
        "retained_memory_item_count": retained_memory_item_count,
    }


def _warnings(
    *,
    engagement: EngagementRecord,
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    skill_refs: tuple[str, ...],
    knowledge_refs: tuple[str, ...],
    memory_cache_key: str,
) -> tuple[str, ...]:
    warnings: list[str] = []
    if not engagement.scope_snapshot.allowed_roots:
        warnings.append("ScopePolicySnapshot has no allowed roots; graph execution should not proceed.")
    if assessment is not None and not assessment.evidence_refs and not assessment.web_surface.service_observations:
        warnings.append("Web assessment exists but has no evidence references or service observations.")
    if host_runs and not skill_refs:
        warnings.append("Host runs do not have Skill refs; load or select relevant approved Skills before real execution.")
    if host_runs and not knowledge_refs:
        warnings.append("Host runs do not have Knowledge refs yet; refresh RAG context before model-driven execution.")
    if not memory_cache_key:
        warnings.append("Conversation memory cache key is empty; context compression cannot be reused.")
    return tuple(warnings)


def _web_assessment_id(assessment: WebAssessmentRecord | None) -> str:
    if assessment is None:
        return ""
    payload = {
        "engagement_id": assessment.engagement_id,
        "asset_ids": list(assessment.asset_ids),
        "updated_at": assessment.updated_at.isoformat(),
        "surface": _web_surface_summary(assessment.web_surface),
        "candidate_findings": [finding.finding_id for finding in assessment.candidate_findings],
        "evidence_ids": [ref.evidence_id for ref in assessment.evidence_refs],
    }
    return f"web-assessment-{_sha256(payload)[:16]}"


def _web_surface_summary(surface: WebSurface | None) -> dict[str, Any]:
    if surface is None:
        return {}
    return {
        "urls": list(surface.urls[:20]),
        "technologies": list(surface.technologies[:20]),
        "services": list(surface.services[:20]),
        "waf": surface.waf,
        "cdn": surface.cdn,
        "observed_path_count": len(surface.observed_paths),
        "api_endpoint_count": len(surface.api_endpoints),
        "admin_interface_count": len(surface.admin_interfaces),
        "login_interface_count": len(surface.login_interfaces),
        "exposure_signal_count": len(surface.exposure_signals),
        "service_observation_count": len(surface.service_observations),
    }


def _source_hash(
    *,
    engagement: EngagementRecord,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    events: tuple[AgentEvent, ...],
    approvals: tuple[ApprovalDecision, ...],
    explicit_goal: str,
    branch_id: str,
) -> str:
    return _sha256(
        {
            "engagement": _model_dump(engagement.scope_snapshot),
            "created_at": engagement.created_at.isoformat(),
            "assets": [_model_dump(asset) for asset in assets],
            "assessment": _model_dump(assessment) if assessment else None,
            "host_runs": [_model_dump(run) for run in host_runs],
            "events": [_event_digest(event) for event in events],
            "approvals": [_model_dump(decision) for decision in approvals],
            "explicit_goal": explicit_goal,
            "branch_id": branch_id,
        }
    )


def _event_digest(event: AgentEvent) -> dict[str, Any]:
    return {
        "event_id": event.event_id,
        "event_type": event.event_type,
        "actor": event.actor,
        "run_id": event.run_id,
        "created_at": event.created_at.isoformat(),
        "payload_sha256": _sha256(event.payload),
        "evidence_ids": [ref.evidence_id for ref in event.evidence_refs],
    }


def _autonomy_mode_for_risk(risk_mode: str) -> str:
    if risk_mode in {"full_lab", "rce_confirm"}:
        return "lab_expansive"
    if risk_mode in {"standard_verify", "crash_confirm"}:
        return "balanced_verification"
    return "bounded_exploration"


def _skill_name_from_ref(ref: str) -> str:
    return ref.split(":", 1)[-1].strip()


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def _dedupe_tuple(values: Any) -> tuple[str, ...]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return tuple(result)


def _model_dump(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if hasattr(value, "__dict__"):
        return dict(value.__dict__)
    if isinstance(value, dict):
        return value
    return {"value": str(value)}


def _sha256(value: Any) -> str:
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()
