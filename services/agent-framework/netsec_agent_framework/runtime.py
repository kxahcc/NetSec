from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from .dependencies import detect_agent_framework_stack
from .graph_semantics import build_node_patch, interrupts_for_node, next_node
from .graph_spec import build_netsec_v2_graph_spec
from .langgraph_backend import (
    AgentFrameworkDependencyError,
    build_netsec_dry_run_node_handlers,
    compile_netsec_v2_langgraph,
    global_state_to_langgraph_state,
    langgraph_state_to_global_state,
)
from .models import AgentFrameworkStatus
from .state import AgentFrameworkHumanInterrupt, NetSecAgentGlobalState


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


def run_netsec_v2_graph(request: AgentGraphRunRequest, *, node_handlers: dict[str, Any] | None = None) -> AgentGraphRunResponse:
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

    if dependency_status.ready:
        try:
            result = _run_langgraph_dry(request, node_handlers=node_handlers)
            notes.append("Compiled LangGraph backend executed with injected NetSec node handlers.")
        except AgentFrameworkDependencyError:
            result = _run_spec_dry(request)
            backend = "spec_dry_run"
            notes.append("LangGraph compile failed after dependency detection; fell back to deterministic spec_dry_run.")
    else:
        result = _run_spec_dry(request)
    return result.model_copy(
        update={
            "backend": backend,
            "dependency_status": dependency_status,
            "notes": tuple([*result.notes, *notes]),
        }
    )


def _run_langgraph_dry(
    request: AgentGraphRunRequest,
    *,
    node_handlers: dict[str, Any] | None = None,
) -> AgentGraphRunResponse:
    spec = build_netsec_v2_graph_spec()
    nodes_by_id = {node.node_id: node for node in spec.nodes}
    state = _prepare_state(request.initial_state, request=request)
    initial_hash = _state_hash(state)
    node_runs: list[AgentGraphNodeRunRecord] = []
    checkpoints: list[AgentGraphCheckpointRecord] = []
    pending_interrupts: list[AgentFrameworkHumanInterrupt] = []
    approved = set(request.approved_interrupt_ids)
    entrypoint = state.current_node or spec.entrypoint
    status: GraphRunStatus = "completed"

    node = nodes_by_id.get(entrypoint)
    if node is None:
        state = _patch_state(
            state,
            blockers=(*state.blockers, f"unknown_graph_node:{entrypoint}"),
            next_action="Fix graph spec node routing.",
        )
        checkpoint = _checkpoint(node_id=entrypoint, state=state)
        return AgentGraphRunResponse(
            run_id=_run_id(),
            backend="langgraph",
            status="failed",
            dry_run=request.dry_run,
            dependency_status=detect_agent_framework_stack(),
            initial_state_sha256=initial_hash,
            final_state_sha256=_state_hash(state),
            final_state=state,
            checkpoints=(checkpoint,),
            notes=(f"Cannot execute unknown LangGraph entrypoint: {entrypoint}.",),
        )

    initial_interrupts = tuple(item for item in interrupts_for_node(entrypoint, state) if item.interrupt_id not in approved)
    if initial_interrupts:
        checkpoint = _checkpoint(node_id=entrypoint, state=state)
        checkpoints.append(checkpoint)
        pending_interrupts.extend(initial_interrupts)
        state = _patch_state(
            state,
            current_node=entrypoint,
            pending_interrupt_ids=tuple(item.interrupt_id for item in initial_interrupts),
            next_action=f"Waiting for operator decision at {entrypoint}.",
        )
        node_runs.append(
            AgentGraphNodeRunRecord(
                node_id=entrypoint,
                title=node.title,
                status="interrupted",
                phase=state.current_phase,
                interrupt_ids=tuple(item.interrupt_id for item in initial_interrupts),
                checkpoint_id=checkpoint.checkpoint_id,
                notes=("Human-in-the-Loop interrupt created before LangGraph node execution.",),
            )
        )
        return AgentGraphRunResponse(
            run_id=_run_id(),
            backend="langgraph",
            status="interrupted",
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

    graph = compile_netsec_v2_langgraph(
        node_handlers=node_handlers or build_netsec_dry_run_node_handlers(),
        entrypoint=entrypoint,
    )
    graph_state = global_state_to_langgraph_state(state)
    executed_count = 0
    stream_config = {"recursion_limit": max(request.max_nodes + 2, 4)}

    for event in graph.stream(graph_state, config=stream_config, stream_mode="updates"):
        if not isinstance(event, dict) or not event:
            continue
        node_id, patch = next(iter(event.items()))
        node = nodes_by_id.get(node_id)
        if node is None:
            state = _patch_state(
                state,
                blockers=(*state.blockers, f"unknown_graph_node:{node_id}"),
                next_action="Fix graph stream event routing.",
            )
            status = "failed"
            break
        graph_state.update(patch or {})
        state = langgraph_state_to_global_state(graph_state, base_state=state)
        checkpoint = _checkpoint(node_id=node_id, state=state)
        checkpoints.append(checkpoint)
        state_patch = _jsonable_patch(patch or {})
        node_runs.append(
            AgentGraphNodeRunRecord(
                node_id=node_id,
                title=node.title,
                status="completed",
                phase=state.current_phase,
                state_patch=state_patch,
                checkpoint_id=checkpoint.checkpoint_id,
            )
        )
        executed_count += 1
        if node_id in spec.terminal_nodes:
            status = "completed"
            break
        if executed_count >= request.max_nodes:
            status = "blocked"
            state = _patch_state(
                state,
                blockers=(*state.blockers, "max_nodes_reached"),
                next_action="Increase max_nodes or inspect graph loop.",
            )
            break
        next_node_id = next_node(node_id, state)
        next_interrupts = tuple(item for item in interrupts_for_node(next_node_id, state) if item.interrupt_id not in approved)
        if next_interrupts:
            interrupted_node = nodes_by_id.get(next_node_id)
            checkpoint = _checkpoint(node_id=next_node_id, state=state)
            checkpoints.append(checkpoint)
            pending_interrupts.extend(next_interrupts)
            state = _patch_state(
                state,
                current_node=next_node_id,
                pending_interrupt_ids=tuple(item.interrupt_id for item in next_interrupts),
                next_action=f"Waiting for operator decision at {next_node_id}.",
            )
            node_runs.append(
                AgentGraphNodeRunRecord(
                    node_id=next_node_id,
                    title=interrupted_node.title if interrupted_node else next_node_id,
                    status="interrupted",
                    phase=state.current_phase,
                    interrupt_ids=tuple(item.interrupt_id for item in next_interrupts),
                    checkpoint_id=checkpoint.checkpoint_id,
                    notes=("Human-in-the-Loop interrupt created; graph can resume or fork from this checkpoint.",),
                )
            )
            status = "interrupted"
            break
    else:
        if not node_runs:
            status = "failed"
            state = _patch_state(state, blockers=(*state.blockers, "langgraph_stream_produced_no_node_updates"))

    return AgentGraphRunResponse(
        run_id=_run_id(),
        backend="langgraph",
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
        interrupts = tuple(item for item in interrupts_for_node(node.node_id, state) if item.interrupt_id not in approved)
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

        patch = build_node_patch(node, state)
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
        node_id = next_node(node.node_id, state)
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


def _jsonable_patch(patch: dict[str, Any]) -> dict[str, Any]:
    return json.loads(json.dumps(patch, ensure_ascii=False, default=str))


def _run_id() -> str:
    return f"graph-run-{uuid4().hex[:12]}"
