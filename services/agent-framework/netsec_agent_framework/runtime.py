from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from .dependencies import detect_agent_framework_stack
from .graph_spec import build_netsec_v2_graph_spec
from .models import AgentFrameworkStatus, AgentGraphNode
from .state import AgentFrameworkHumanInterrupt, NetSecAgentGlobalState, default_human_interrupts


GraphRunBackend = Literal["langgraph", "spec_dry_run", "dependency_missing"]
GraphRunStatus = Literal["completed", "interrupted", "blocked", "failed"]
GraphNodeRunStatus = Literal["completed", "interrupted", "skipped"]


class AgentGraphRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    initial_state: NetSecAgentGlobalState = Field(default_factory=NetSecAgentGlobalState)
    max_nodes: int = Field(default=12, ge=1, le=100)
    require_langgraph: bool = False
    approved_interrupt_ids: tuple[str, ...] = Field(default_factory=tuple)
    resume_from_checkpoint_id: str = ""
    fork_from_checkpoint_id: str = ""
    dry_run: bool = True
    reason: str = "operator requested graph runtime dry-run"


class AgentGraphCheckpointRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    checkpoint_id: str
    node_id: str
    branch_id: str
    graph_thread_id: str
    state_sha256: str
    state_snapshot: NetSecAgentGlobalState | None = None
    resume_modes: tuple[str, ...] = ("continue", "retry_node", "fork_from_checkpoint", "operator_edit_state")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AgentGraphNodeRunRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str
    title: str
    status: GraphNodeRunStatus
    phase: str
    state_patch: dict[str, Any] = Field(default_factory=dict)
    interrupt_ids: tuple[str, ...] = Field(default_factory=tuple)
    checkpoint_id: str = ""
    notes: tuple[str, ...] = Field(default_factory=tuple)
    executed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AgentGraphRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_graph_run/1"] = "netsec.agent_graph_run/1"
    run_id: str
    backend: GraphRunBackend
    status: GraphRunStatus
    dry_run: bool
    dependency_status: AgentFrameworkStatus
    initial_state_sha256: str
    final_state_sha256: str
    final_state: NetSecAgentGlobalState
    node_runs: tuple[AgentGraphNodeRunRecord, ...] = Field(default_factory=tuple)
    checkpoints: tuple[AgentGraphCheckpointRecord, ...] = Field(default_factory=tuple)
    pending_interrupts: tuple[AgentFrameworkHumanInterrupt, ...] = Field(default_factory=tuple)
    notes: tuple[str, ...] = Field(default_factory=tuple)


def run_netsec_v2_graph(request: AgentGraphRunRequest) -> AgentGraphRunResponse:
    """Run a safe framework-level graph simulation over NetSec global state.

    This is intentionally dry-run by default. It validates the long-task graph
    contract, HITL interrupt semantics and checkpoint/resume/fork metadata
    before production nodes start invoking real Web/Host services.
    """

    dependency_status = detect_agent_framework_stack()
    backend: GraphRunBackend = "langgraph" if dependency_status.ready else "spec_dry_run"
    notes: list[str] = []
    if request.require_langgraph and not dependency_status.ready:
        state = _prepare_state(request.initial_state, request=request)
        checkpoint = _checkpoint(node_id=state.current_node, state=state)
        return AgentGraphRunResponse(
            run_id=_run_id(),
            backend="dependency_missing",
            status="blocked",
            dry_run=request.dry_run,
            dependency_status=dependency_status,
            initial_state_sha256=_state_hash(request.initial_state),
            final_state_sha256=_state_hash(state),
            final_state=state,
            checkpoints=(checkpoint,),
            notes=("LangGraph/LangChain dependencies are required for this run but are not importable.",),
        )
    if not dependency_status.ready:
        notes.append("LangGraph/LangChain are not importable here; executing deterministic spec_dry_run only.")
    if request.dry_run:
        notes.append("Dry-run mode does not trigger scanners, Host Pentest actions, external MCP calls, or Skill publication.")

    result = _run_spec_dry(request)
    return result.model_copy(
        update={
            "backend": backend,
            "dependency_status": dependency_status,
            "notes": tuple([*result.notes, *notes]),
        }
    )


def _run_spec_dry(request: AgentGraphRunRequest) -> AgentGraphRunResponse:
    spec = build_netsec_v2_graph_spec()
    nodes_by_id = {node.node_id: node for node in spec.nodes}
    state = _prepare_state(request.initial_state, request=request)
    initial_hash = _state_hash(state)
    node_runs: list[AgentGraphNodeRunRecord] = []
    checkpoints: list[AgentGraphCheckpointRecord] = []
    pending_interrupts: list[AgentFrameworkHumanInterrupt] = []
    approved = set(request.approved_interrupt_ids)
    node_id = state.current_node or spec.entrypoint
    status: GraphRunStatus = "completed"

    for _ in range(request.max_nodes):
        node = nodes_by_id.get(node_id)
        if node is None:
            status = "failed"
            state = _patch_state(state, blockers=(*state.blockers, f"unknown_graph_node:{node_id}"), next_action="Fix graph spec node routing.")
            break
        interrupts = tuple(item for item in _interrupts_for_node(node.node_id, state) if item.interrupt_id not in approved)
        if interrupts:
            checkpoint = _checkpoint(node_id=node.node_id, state=state)
            checkpoints.append(checkpoint)
            pending_interrupts.extend(interrupts)
            state = _patch_state(
                state,
                current_node=node.node_id,
                pending_interrupt_ids=tuple(item.interrupt_id for item in interrupts),
                next_action=f"Waiting for operator decision at {node.node_id}.",
            )
            node_runs.append(
                AgentGraphNodeRunRecord(
                    node_id=node.node_id,
                    title=node.title,
                    status="interrupted",
                    phase=state.current_phase,
                    interrupt_ids=tuple(item.interrupt_id for item in interrupts),
                    checkpoint_id=checkpoint.checkpoint_id,
                    notes=("Human-in-the-Loop interrupt created; graph can resume or fork from this checkpoint.",),
                )
            )
            status = "interrupted"
            break

        patch = _node_patch(node, state)
        state = _patch_state(state, **patch)
        checkpoint = _checkpoint(node_id=node.node_id, state=state)
        checkpoints.append(checkpoint)
        node_runs.append(
            AgentGraphNodeRunRecord(
                node_id=node.node_id,
                title=node.title,
                status="completed",
                phase=state.current_phase,
                state_patch=_jsonable_patch(patch),
                checkpoint_id=checkpoint.checkpoint_id,
            )
        )
        if node.node_id in spec.terminal_nodes:
            break
        node_id = _next_node(node.node_id, state)
    else:
        status = "blocked"
        state = _patch_state(state, blockers=(*state.blockers, "max_nodes_reached"), next_action="Increase max_nodes or inspect graph loop.")

    return AgentGraphRunResponse(
        run_id=_run_id(),
        backend="spec_dry_run",
        status=status,
        dry_run=request.dry_run,
        dependency_status=detect_agent_framework_stack(),
        initial_state_sha256=initial_hash,
        final_state_sha256=_state_hash(state),
        final_state=state,
        node_runs=tuple(node_runs),
        checkpoints=tuple(checkpoints),
        pending_interrupts=tuple(pending_interrupts),
        notes=(),
    )


def _prepare_state(state: NetSecAgentGlobalState, *, request: AgentGraphRunRequest) -> NetSecAgentGlobalState:
    graph_thread_id = state.graph_thread_id or f"graph-thread-{uuid4().hex[:12]}"
    branch_id = state.branch_id or ("fork" if request.fork_from_checkpoint_id else "main")
    metadata = {
        **state.metadata,
        "framework_reason": request.reason,
        "resume_from_checkpoint_id": request.resume_from_checkpoint_id,
        "fork_from_checkpoint_id": request.fork_from_checkpoint_id,
        "dry_run": request.dry_run,
    }
    return state.model_copy(update={"graph_thread_id": graph_thread_id, "branch_id": branch_id, "metadata": metadata})


def _node_patch(node: AgentGraphNode, state: NetSecAgentGlobalState) -> dict[str, Any]:
    if node.node_id == "operator_intake":
        return {
            "current_node": node.node_id,
            "current_phase": "intake",
            "next_action": "Confirm scope, risk mode and initial asset candidates.",
        }
    if node.node_id == "scope_confirmation":
        return {
            "current_node": node.node_id,
            "current_phase": "scope_confirmed",
            "next_action": "Run Web Asset Intelligence discovery workers.",
        }
    if node.node_id == "web_asset_discovery":
        return {
            "current_node": node.node_id,
            "current_phase": "asset_discovery",
            "active_worker_ids": _append_unique(state.active_worker_ids, "web_asset_discovery"),
            "next_action": "Normalize discovered assets and prepare Web surface assessment.",
        }
    if node.node_id == "web_surface_assessment":
        blockers = state.blockers
        next_action = "Run approved Web/API surface assessment and safe validation."
        if not state.web_assessment_id:
            blockers = _append_unique(blockers, "web_assessment_required_before_stage2")
            next_action = "Create Web assessment before target handoff."
        return {
            "current_node": node.node_id,
            "current_phase": "web_surface_assessment",
            "active_worker_ids": _append_unique(state.active_worker_ids, "web_surface_assessment"),
            "blockers": blockers,
            "next_action": next_action,
        }
    if node.node_id == "target_selection":
        return {
            "current_node": node.node_id,
            "current_phase": "target_selection",
            "next_action": "Prepare isolated Host Pentest runs for selected targets.",
        }
    if node.node_id == "host_pentest":
        return {
            "current_node": node.node_id,
            "current_phase": "host_pentest",
            "active_worker_ids": _append_unique(state.active_worker_ids, "host_pentest"),
            "next_action": "Execute Host Pentest stage through Tool Runtime with evidence-backed progression.",
        }
    if node.node_id == "evidence_judge":
        next_action = "Judge evidence levels and decide whether repair, retry, Skill distillation or reporting is next."
        return {"current_node": node.node_id, "current_phase": "evidence_judge", "next_action": next_action}
    if node.node_id == "skill_distiller":
        return {
            "current_node": node.node_id,
            "current_phase": "skill_distillation",
            "next_action": "Draft or update reusable Skill from accepted evidence-backed path.",
        }
    return {
        "current_node": node.node_id,
        "current_phase": "reporting",
        "next_action": "Review report, recovery, conformance gaps and remaining blockers.",
    }


def _next_node(node_id: str, state: NetSecAgentGlobalState) -> str:
    if node_id == "operator_intake":
        return "scope_confirmation"
    if node_id == "scope_confirmation":
        return "web_asset_discovery" if state.scope_snapshot_id else "report_recovery"
    if node_id == "web_asset_discovery":
        return "web_surface_assessment"
    if node_id == "web_surface_assessment":
        return "target_selection" if state.web_assessment_id and not state.blockers else "report_recovery"
    if node_id == "target_selection":
        return "host_pentest" if state.host_run_ids else "report_recovery"
    if node_id == "host_pentest":
        return "evidence_judge"
    if node_id == "evidence_judge":
        if any("repair_host" in item for item in state.blockers):
            return "host_pentest"
        if state.evidence_refs:
            return "skill_distiller"
        return "report_recovery"
    if node_id == "skill_distiller":
        return "report_recovery"
    return "report_recovery"


def _interrupts_for_node(node_id: str, state: NetSecAgentGlobalState) -> tuple[AgentFrameworkHumanInterrupt, ...]:
    interrupts = {item.interrupt_id: item for item in default_human_interrupts()}
    needed: list[str] = []
    if node_id == "scope_confirmation":
        if not state.scope_snapshot_id:
            needed.append("confirm_scope")
        if state.candidate_asset_ids and not state.approved_asset_ids:
            needed.append("approve_assets")
    elif node_id == "target_selection" and state.web_assessment_id and not state.selected_target_ids:
        needed.append("select_stage2_targets")
    elif node_id == "host_pentest" and bool(state.metadata.get("requires_high_risk_gate")):
        needed.append("approve_high_risk_host_action")
    elif node_id == "skill_distiller" and any(ref.startswith("draft:") for ref in state.skill_refs):
        needed.append("publish_skill")
    return tuple(interrupts[item] for item in needed if item in interrupts)


def _patch_state(state: NetSecAgentGlobalState, **patch: Any) -> NetSecAgentGlobalState:
    return state.model_copy(update={**patch, "updated_at": datetime.now(timezone.utc)})


def _checkpoint(node_id: str, state: NetSecAgentGlobalState) -> AgentGraphCheckpointRecord:
    return AgentGraphCheckpointRecord(
        checkpoint_id=f"graph-cp-{uuid4().hex[:12]}",
        node_id=node_id,
        branch_id=state.branch_id,
        graph_thread_id=state.graph_thread_id,
        state_sha256=_state_hash(state),
        state_snapshot=state,
    )


def _state_hash(state: NetSecAgentGlobalState) -> str:
    encoded = json.dumps(state.model_dump(mode="json"), ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _append_unique(values: tuple[str, ...], item: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys([*values, item]))


def _jsonable_patch(patch: dict[str, Any]) -> dict[str, Any]:
    return json.loads(json.dumps(patch, ensure_ascii=False, default=str))


def _run_id() -> str:
    return f"graph-run-{uuid4().hex[:12]}"
