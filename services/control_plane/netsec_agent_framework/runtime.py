from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from .dependencies import detect_agent_framework_stack
from .checkpoints import DurableCheckpointerUnavailable, durable_checkpointer
from .graph_semantics import GraphRoutingError, build_node_patch, interrupts_for_node, next_node
from .graph_spec import canonical_graph_spec
from .models import AgentGraphSpec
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
#: The vocabulary one advance can end in.  ``step_budget_reached`` is its own word
#: because "this advance used its whole step budget before the work finished" is not
#: "something is in the way": measured on r26 (2026-09-20), a reader (and this session's
#: own monitor) took ``blocked`` for "stuck" and mis-diagnosed a working budget gate.
GraphRunStatus = Literal[
    "completed",
    "interrupted",
    "waiting_worker",
    "blocked",
    "failed",
    "step_budget_reached",
]
GraphNodeRunStatus = Literal[
    "completed",
    "interrupted",
    "waiting_worker",
    "blocked",
    "failed",
    "skipped",
]
GraphRuntimeMode = Literal["dry_run", "production_plan", "production_runtime"]


class GraphCheckpointRuntimeError(RuntimeError):
    """Raised when a requested durable graph checkpoint cannot be resumed or forked."""


class AgentGraphRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    initial_state: NetSecAgentGlobalState = Field(default_factory=NetSecAgentGlobalState)
    max_nodes: int = Field(default=12, ge=1, le=100)
    require_langgraph: bool = False
    approved_interrupt_ids: tuple[str, ...] = Field(default_factory=tuple)
    resume_from_checkpoint_id: str = ""
    fork_from_checkpoint_id: str = ""
    source_thread_id: str = ""
    source_checkpoint_namespace: str = ""
    resume_payload: dict[str, Any] = Field(default_factory=dict)
    materialize_fork_only: bool = False
    dry_run: bool = True
    reason: str = "operator requested graph runtime dry-run"


class AgentGraphRuntimeConfig(BaseModel):
    """Runtime-level execution configuration for the canonical NetSec graph.

    LangGraph should own long-task routing/checkpoint semantics. NetSec keeps
    domain authority over scope, evidence, tool safety and service side effects.
    This config is the stable seam between both worlds so Control Plane code
    does not keep assembling graph execution details by hand.
    """

    model_config = ConfigDict(extra="forbid")

    runtime_id: str = Field(default="netsec-v2-global-runtime", min_length=1, max_length=180)
    mode: GraphRuntimeMode = "dry_run"
    prefer_langgraph: bool = True
    require_langgraph: bool = False
    checkpoint_backend: Literal["framework_default", "sqlite", "postgres", "external", "none"] = "framework_default"
    checkpoint_uri: str = ""
    require_durable_checkpoint: bool = False
    thread_id: str = ""
    branch_id: str = ""
    event_sink: str = ""
    metadata: dict[str, str | int | float | bool] = Field(default_factory=dict)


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


class NetSecGraphExecutionRuntime:
    """Production-facing graph runtime facade.

    Earlier V2 code could compile LangGraph, but Control Plane endpoints still
    carried too much execution orchestration. This facade centralizes:

    - dependency selection and fallback policy;
    - LangGraph compiled execution vs deterministic spec fallback;
    - checkpoint/resume/fork metadata;
    - node handler injection for production service boundaries;
    - run notes that the Web UI can expose as mature runtime diagnostics.
    """

    def __init__(
        self,
        *,
        config: AgentGraphRuntimeConfig | None = None,
        node_handlers: Mapping[str, Any] | None = None,
        checkpointer: Any | None = None,
    ) -> None:
        self.config = config or AgentGraphRuntimeConfig()
        self.node_handlers = dict(node_handlers or {})
        self.checkpointer = checkpointer

    def run(self, request: AgentGraphRunRequest) -> AgentGraphRunResponse:
        dependency_status = detect_agent_framework_stack()
        require_langgraph = request.require_langgraph or self.config.require_langgraph
        backend: GraphRunBackend = "langgraph" if dependency_status.ready and self.config.prefer_langgraph else "spec_dry_run"
        notes: list[str] = [
            f"Graph runtime {self.config.runtime_id} started in {self.config.mode} mode.",
            "LangGraph owns node routing; NetSec service handlers own scope, evidence and side-effect boundaries.",
        ]
        if require_langgraph and not dependency_status.ready:
            return self._dependency_missing_response(request, dependency_status, notes)
        if not dependency_status.ready or not self.config.prefer_langgraph:
            notes.append(
                "LangGraph/LangChain are not importable or not preferred here; executing deterministic spec_dry_run only."
            )
        if request.dry_run:
            notes.append(
                "Dry-run mode does not trigger scanners, Host Pentest actions, external MCP calls, or Skill publication."
            )
        elif self.config.mode == "production_plan":
            notes.append(
                "Production-plan mode may materialize durable Runtime tasks, but concrete scanner/tool execution remains worker-owned."
            )
        elif self.config.mode == "production_runtime":
            notes.append(
                "Production-runtime mode expects node handlers to call leased workers/tool loops and report ObservationFeedback."
            )
        try:
            resolved_checkpointer = self._resolve_checkpointer()
        except DurableCheckpointerUnavailable as exc:
            notes.append(f"Durable LangGraph checkpoint storage is unavailable: {exc}")
            return self._dependency_missing_response(request, dependency_status, notes)
        checkpointer_type = type(resolved_checkpointer).__name__ if resolved_checkpointer is not None else ""
        if resolved_checkpointer is not None:
            notes.append(f"LangGraph checkpointer active: {checkpointer_type}.")
        elif self.config.checkpoint_backend != "none":
            notes.append("LangGraph checkpointer is not active; NetSec checkpoint records still capture resumable graph state snapshots.")

        if dependency_status.ready and self.config.prefer_langgraph:
            try:
                result = _run_langgraph_runtime(
                    request,
                    node_handlers=self.node_handlers or None,
                    checkpointer=resolved_checkpointer,
                    runtime_config=self.config,
                )
                notes.append("Compiled LangGraph backend executed with injected NetSec node handlers.")
            except GraphCheckpointRuntimeError as exc:
                notes.append(f"Durable LangGraph checkpoint operation was blocked: {exc}")
                return self._checkpoint_blocked_response(request, dependency_status, notes)
            except GraphRoutingError as exc:
                notes.append(f"The active graph cannot be built: {exc}")
                result = self._routing_blocked_response(
                    request, dependency_status, notes, reason=str(exc)
                )
            except AgentFrameworkDependencyError:
                result = _run_spec_dry(request)
                backend = "spec_dry_run"
                notes.append("LangGraph compile failed after dependency detection; fell back to deterministic spec_dry_run.")
        else:
            result = _run_spec_dry(request)

        runtime_metadata = {
            **(result.final_state.metadata or {}),
            "graph_runtime_id": self.config.runtime_id,
            "graph_runtime_mode": self.config.mode,
            "graph_runtime_checkpoint_backend": self.config.checkpoint_backend,
            "graph_runtime_thread_id": self.config.thread_id,
            "graph_runtime_branch_id": self.config.branch_id,
            "graph_runtime_effective_thread_id": result.final_state.graph_thread_id,
            "graph_runtime_effective_branch_id": result.final_state.branch_id,
            "graph_runtime_parent_branch_id": result.final_state.parent_branch_id,
            "graph_runtime_event_sink": self.config.event_sink,
            "graph_runtime_checkpointer_active": resolved_checkpointer is not None,
            "graph_runtime_checkpointer_type": checkpointer_type,
            "graph_runtime_requested_resume_from_checkpoint_id": request.resume_from_checkpoint_id,
            "graph_runtime_requested_fork_from_checkpoint_id": request.fork_from_checkpoint_id,
            "graph_runtime_source_thread_id": request.source_thread_id,
            "graph_runtime_source_checkpoint_namespace": request.source_checkpoint_namespace,
            "graph_runtime_resume_or_fork_requested": bool(request.resume_from_checkpoint_id or request.fork_from_checkpoint_id),
            "graph_runtime_checkpoint_count": len(result.checkpoints),
            "graph_runtime_last_checkpoint_id": result.checkpoints[-1].checkpoint_id if result.checkpoints else "",
            "graph_runtime_metadata": dict(self.config.metadata),
        }
        runtime_metadata["graph_runtime_trace"] = {
            "runtime_id": self.config.runtime_id,
            "mode": self.config.mode,
            "checkpoint_backend": self.config.checkpoint_backend,
            "checkpointer_active": resolved_checkpointer is not None,
            "checkpointer_type": checkpointer_type,
            "requested_thread_id": self.config.thread_id,
            "requested_branch_id": self.config.branch_id,
            "effective_thread_id": result.final_state.graph_thread_id,
            "effective_branch_id": result.final_state.branch_id,
            "parent_branch_id": result.final_state.parent_branch_id,
            "requested_resume_from_checkpoint_id": request.resume_from_checkpoint_id,
            "requested_fork_from_checkpoint_id": request.fork_from_checkpoint_id,
            "source_thread_id": request.source_thread_id,
            "source_checkpoint_namespace": request.source_checkpoint_namespace,
            "checkpoint_namespace": _target_checkpoint_namespace(self.config),
            "materialize_fork_only": request.materialize_fork_only,
            "checkpoint_count": len(result.checkpoints),
            "checkpoint_ids": [checkpoint.checkpoint_id for checkpoint in result.checkpoints],
            "last_checkpoint_id": result.checkpoints[-1].checkpoint_id if result.checkpoints else "",
            "pending_interrupt_ids": [interrupt.interrupt_id for interrupt in result.pending_interrupts],
        }
        final_state = result.final_state.model_copy(update={"metadata": runtime_metadata, "updated_at": datetime.now(timezone.utc)})
        return result.model_copy(
            update={
                "backend": backend,
                "dependency_status": dependency_status,
                "final_state": final_state,
                "final_state_sha256": _state_hash(final_state),
                "notes": tuple([*result.notes, *notes]),
            }
        )

    def _checkpoint_blocked_response(
        self,
        request: AgentGraphRunRequest,
        dependency_status: AgentFrameworkStatus,
        notes: list[str],
    ) -> AgentGraphRunResponse:
        state = _prepare_state(request.initial_state, request=request)
        state = _patch_state(
            state,
            blockers=(*state.blockers, "graph_checkpoint_operation_blocked"),
            next_action="Select an existing durable checkpoint and retry the resume or fork operation.",
        )
        return AgentGraphRunResponse(
            run_id=_run_id(),
            backend="langgraph",
            status="blocked",
            dry_run=request.dry_run,
            dependency_status=dependency_status,
            initial_state_sha256=_state_hash(request.initial_state),
            final_state_sha256=_state_hash(state),
            final_state=state,
            notes=tuple(notes),
        )

    def _routing_blocked_response(
        self,
        request: AgentGraphRunRequest,
        dependency_status: AgentFrameworkStatus,
        notes: list[str],
        *,
        reason: str,
    ) -> AgentGraphRunResponse:
        """A run that stops because the graph itself is not buildable.

        The alternative used to be a silent fall back to the deterministic walk,
        which ran a *different* routing table than the one the deployment asked
        for; recording the failure names the graph and the unroutable edges.
        """

        state = _prepare_state(request.initial_state, request=request)
        state = _patch_state(
            state,
            blockers=(*state.blockers, f"graph_routing_error:{reason}"),
            next_action="Give the active graph its own edge selection and rebuild it.",
        )
        return AgentGraphRunResponse(
            run_id=_run_id(),
            backend="langgraph",
            status="failed",
            dry_run=request.dry_run,
            dependency_status=dependency_status,
            initial_state_sha256=_state_hash(request.initial_state),
            final_state_sha256=_state_hash(state),
            final_state=state,
            notes=tuple(notes),
        )

    def parked_run(
        self,
        request: AgentGraphRunRequest,
        *,
        reason: str = "",
        status: Literal["interrupted", "waiting_worker"] = "interrupted",
    ) -> AgentGraphRunResponse:
        """A run that executes **zero** nodes because the engagement is parked.

        Mirrors the rule the Host stage already learned the hard way
        (``_host_stage_run_entrypoint``: "...replayed it forever (280
        checkpoints). A completed terminal node means the run is done: no entry
        point.").  A product-graph run parked on an undecided operator gate is
        in the same position: the caller is not resuming it, so re-entering the
        graph replays the pre-interrupt node.  Observed on a real run:
        ``stage1_summary`` -> ``target_selection`` repeated 23 times in 22
        minutes while the run was waiting for the operator.

        Returning an explicit "no nodes executed" response keeps the call
        history honest (a real event is still appended by the caller) instead
        of synthesising an endpoint-level fake state.
        """

        state = _prepare_state(request.initial_state, request=request)
        state = state.model_copy(
            update={
                "metadata": {
                    **state.metadata,
                    "graph_runtime_id": self.config.runtime_id,
                    "graph_runtime_mode": self.config.mode,
                    "graph_parked_reason": reason or "operator_gate",
                },
                "updated_at": datetime.now(timezone.utc),
            }
        )
        checkpoint = _checkpoint(node_id=state.current_node, state=state)
        return AgentGraphRunResponse(
            run_id=_run_id(),
            backend="langgraph",
            status=status,
            dry_run=request.dry_run,
            dependency_status=detect_agent_framework_stack(),
            initial_state_sha256=_state_hash(request.initial_state),
            final_state_sha256=_state_hash(state),
            final_state=state,
            checkpoints=(checkpoint,),
            notes=(
                f"Parked before graph execution ({reason or 'operator_gate'}); "
                "no graph nodes were executed this pass.",
            ),
        )

    def _dependency_missing_response(
        self,
        request: AgentGraphRunRequest,
        dependency_status: AgentFrameworkStatus,
        notes: list[str],
    ) -> AgentGraphRunResponse:
        state = _prepare_state(request.initial_state, request=request)
        state = state.model_copy(
            update={
                "metadata": {
                    **state.metadata,
                    "graph_runtime_id": self.config.runtime_id,
                    "graph_runtime_mode": self.config.mode,
                },
                "updated_at": datetime.now(timezone.utc),
            }
        )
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
            notes=tuple([*notes, "LangGraph/LangChain dependencies are required for this run but are not importable."]),
        )

    def _resolve_checkpointer(self) -> Any | None:
        if self.config.checkpoint_backend == "none":
            return None
        if self.config.checkpoint_backend == "external":
            return self.checkpointer
        if self.checkpointer is not None:
            return self.checkpointer
        try:
            return build_default_langgraph_checkpointer(
                checkpoint_uri=self.config.checkpoint_uri,
                allow_memory=self.config.mode == "dry_run" and not self.config.require_durable_checkpoint,
            )
        except DurableCheckpointerUnavailable:
            if self.config.require_durable_checkpoint:
                raise
            return None


def run_netsec_v2_graph(
    request: AgentGraphRunRequest,
    *,
    node_handlers: dict[str, Any] | None = None,
    checkpointer: Any | None = None,
    runtime_config: AgentGraphRuntimeConfig | None = None,
) -> AgentGraphRunResponse:
    """Run the canonical NetSec V2 graph through the unified runtime facade."""

    return NetSecGraphExecutionRuntime(
        config=runtime_config,
        node_handlers=node_handlers,
        checkpointer=checkpointer,
    ).run(request)


def build_default_langgraph_checkpointer(
    *,
    checkpoint_uri: str = "",
    allow_memory: bool = True,
) -> Any | None:
    """Resolve a durable SQLite/PostgreSQL saver, with memory only for dry-run."""

    if checkpoint_uri.strip():
        return durable_checkpointer(checkpoint_uri)
    if not allow_memory:
        raise DurableCheckpointerUnavailable("production graph runtime requires a durable checkpoint URI")

    try:
        from langgraph.checkpoint.memory import MemorySaver
    except Exception:  # pragma: no cover - depends on optional LangGraph version
        return None
    return MemorySaver()


def _run_langgraph_runtime(
    request: AgentGraphRunRequest,
    *,
    node_handlers: dict[str, Any] | None = None,
    checkpointer: Any | None = None,
    runtime_config: AgentGraphRuntimeConfig | None = None,
) -> AgentGraphRunResponse:
    return _run_langgraph_execution(
        request,
        node_handlers=node_handlers,
        checkpointer=checkpointer,
        runtime_config=runtime_config,
    )


class GraphNodeRoutingError(RuntimeError):
    """Raised when the active graph has no node the run could start from."""


def _entrypoint_for_active_graph(cursor: str, spec: Any) -> tuple[str, tuple[str, ...]]:
    """Where a run starts: the state cursor if this graph owns it, else the entrypoint.

    The persisted state carries a node cursor so a parked run resumes where it
    stopped.  A cursor naming a node this graph does not have came from another
    orchestration's naming -- a projection written while a different graph was
    active, or state recorded before an orchestration switch.  Starting at this
    graph's entrypoint is the honest answer (the entrypoint re-derives the ledger,
    which is idempotent), and the note records the substitution instead of
    failing the run or pretending the two namings agree.
    """

    node_ids = {node.node_id for node in spec.nodes}
    name = str(cursor or "").strip()
    if name and name in node_ids:
        return name, ()
    if not name:
        return spec.entrypoint, ()
    return spec.entrypoint, (
        f"state cursor {name!r} is not a node of graph {spec.graph_id!r}; "
        f"starting at {spec.entrypoint!r}.",
    )


def _with_obligation_progress(
    state: NetSecAgentGlobalState,
    spec: AgentGraphSpec,
    *,
    fallback: NetSecAgentGlobalState | None = None,
) -> NetSecAgentGlobalState:
    """Publish the obligation reading a spec's router needs, when nobody has.

    The obligation graph refuses to route on a missing reading, on purpose: a run that
    closes because "nothing was enumerated" is indistinguishable from one that never
    looked.  A caller that hands in a bare state -- the deterministic spec walk, a unit
    fixture -- has no ledger to derive from, and the true reading is then "nothing has
    been enumerated yet", which routes to ``enumerate`` and re-derives its own work.
    The provenance says which of the two published it, so a reader can tell a real
    ledger reading from a run that has none.

    ``fallback`` is the caller's own state, and it is consulted before that zero: a run that
    resumes from a checkpoint carries the checkpoint's metadata, which does not include the
    reading this platform publishes per advance.  Inventing "0 obligations" there sent a run
    with 77 obligations back to ``enumerate`` on every pass -- 43 enumerations, and the
    ``prove`` role never ran once (measured 2026-09-21).
    """

    if spec.graph_id != "netsec-v2-obligation-graph":
        return state
    metadata = dict(state.metadata or {})
    if isinstance(metadata.get("obligation_summary"), Mapping):
        return state
    inherited = dict(getattr(fallback, "metadata", None) or {}) if fallback is not None else {}
    if isinstance(inherited.get("obligation_summary"), Mapping):
        metadata["obligation_summary"] = inherited["obligation_summary"]
        metadata["obligation_summary_source"] = inherited.get("obligation_summary_source") or {
            "publisher": "run_request",
            "events": 0,
        }
        return state.model_copy(update={"metadata": metadata})
    metadata["obligation_summary"] = {
        "schema_version": "netsec.obligations/1",
        "obligation_total": 0,
        "open_obligation_count": 0,
    }
    metadata["obligation_summary_source"] = {"publisher": "run_without_a_ledger", "events": 0}
    return state.model_copy(update={"metadata": metadata})


def _run_langgraph_execution(
    request: AgentGraphRunRequest,
    *,
    node_handlers: dict[str, Any] | None = None,
    checkpointer: Any | None = None,
    runtime_config: AgentGraphRuntimeConfig | None = None,
) -> AgentGraphRunResponse:
    spec = canonical_graph_spec()
    nodes_by_id = {node.node_id: node for node in spec.nodes}
    state = _with_obligation_progress(
        _prepare_state(request.initial_state, request=request),
        spec,
        fallback=request.initial_state,
    )
    entrypoint, cursor_note = _entrypoint_for_active_graph(state.current_node, spec)
    initial_hash = _state_hash(state)
    node_runs: list[AgentGraphNodeRunRecord] = []
    checkpoints: list[AgentGraphCheckpointRecord] = []
    pending_interrupts: list[AgentFrameworkHumanInterrupt] = []
    approved = set(request.approved_interrupt_ids)
    status: GraphRunStatus = "completed"

    node = nodes_by_id.get(entrypoint)
    if node is None:  # pragma: no cover - _entrypoint_for_active_graph guarantees a node
        raise GraphNodeRoutingError(
            f"graph {spec.graph_id} has no node {entrypoint!r} to start from"
        )

    initial_interrupts = tuple(item for item in interrupts_for_node(entrypoint, state) if item.interrupt_id not in approved)
    if initial_interrupts and checkpointer is None:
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

    base_handlers = node_handlers or build_netsec_dry_run_node_handlers()
    graph = compile_netsec_v2_langgraph(
        node_handlers=_interruptible_node_handlers(base_handlers, base_state=state, approved_interrupt_ids=approved),
        checkpointer=checkpointer,
        entrypoint=entrypoint,
    )
    target_thread_id = (
        request.source_thread_id
        if request.resume_from_checkpoint_id and request.source_thread_id
        else (runtime_config.thread_id if runtime_config else "")
        or state.graph_thread_id
        or f"graph-thread-{uuid4().hex[:12]}"
    )
    if request.fork_from_checkpoint_id and request.source_thread_id and target_thread_id == request.source_thread_id:
        raise GraphCheckpointRuntimeError("fork target thread must be different from the source thread")
    state = state.model_copy(update={"graph_thread_id": target_thread_id})
    graph_state = global_state_to_langgraph_state(state)
    executed_count = 0
    stream_config = {
        "recursion_limit": max(request.max_nodes + 2, 4),
        "configurable": {
            "thread_id": target_thread_id,
            # Root graphs use the empty namespace. Product branch identity is
            # represented by an independent thread_id plus state.branch_id;
            # checkpoint_ns is reserved by LangGraph for subgraphs.
            "checkpoint_ns": _target_checkpoint_namespace(runtime_config),
        },
    }
    graph_input: Any = graph_state
    if request.fork_from_checkpoint_id:
        if checkpointer is None:
            raise GraphCheckpointRuntimeError("fork requires a durable LangGraph checkpointer")
        if not request.source_thread_id:
            raise GraphCheckpointRuntimeError("fork requires source_thread_id")
        source_config = _checkpoint_config(
            thread_id=request.source_thread_id,
            checkpoint_id=request.fork_from_checkpoint_id,
            checkpoint_namespace=request.source_checkpoint_namespace,
        )
        source_snapshot = _required_graph_snapshot(graph, source_config)
        source_values = getattr(source_snapshot, "values", None)
        if not isinstance(source_values, dict):
            raise GraphCheckpointRuntimeError("source checkpoint does not contain graph state values")
        source_state = langgraph_state_to_global_state(source_values, base_state=state)
        state = source_state.model_copy(
            update={
                "engagement_id": state.engagement_id or source_state.engagement_id,
                "mission_id": state.mission_id or source_state.mission_id,
                "conversation_id": state.conversation_id or source_state.conversation_id,
                "graph_run_id": state.graph_run_id or source_state.graph_run_id,
                "parent_mission_id": state.parent_mission_id or source_state.parent_mission_id,
                "graph_thread_id": target_thread_id,
                "branch_id": state.branch_id,
                "parent_branch_id": source_state.branch_id or state.parent_branch_id,
                "metadata": {
                    **source_state.metadata,
                    **state.metadata,
                    "source_graph_thread_id": request.source_thread_id,
                    "source_checkpoint_id": request.fork_from_checkpoint_id,
                    "source_checkpoint_namespace": _normalize_checkpoint_namespace(
                        request.source_checkpoint_namespace
                    ),
                },
            }
        )
        graph_state = global_state_to_langgraph_state(state)
        as_node = str(source_values.get("current_node") or "").strip() or None
        if as_node not in nodes_by_id:
            as_node = None
        try:
            fork_config = graph.update_state(
                stream_config,
                graph_state,
                **({"as_node": as_node} if as_node else {}),
            )
        except Exception as exc:
            raise GraphCheckpointRuntimeError(f"failed to materialize fork checkpoint: {exc}") from exc
        fork_configurable = dict((fork_config or {}).get("configurable") or {})
        stream_config["configurable"].update(fork_configurable)
        graph_input = None
        state = _graph_snapshot_state(graph, stream_config, fallback=state)
        if request.materialize_fork_only:
            checkpoint = _langgraph_checkpoint_record(
                graph,
                stream_config,
                node_id=state.current_node or entrypoint,
                state=state,
            )
            fork_interrupts = _interrupt_models_from_snapshot(source_snapshot)
            state = _patch_state(
                state,
                pending_interrupt_ids=tuple(item.interrupt_id for item in fork_interrupts),
                next_action=(
                    f"Waiting for operator decision at {fork_interrupts[0].node_id}."
                    if fork_interrupts
                    else "Fork checkpoint is ready; continue the branch when the operator is ready."
                ),
            )
            return AgentGraphRunResponse(
                run_id=_run_id(),
                backend="langgraph",
                status="interrupted" if fork_interrupts else "blocked",
                dry_run=request.dry_run,
                dependency_status=detect_agent_framework_stack(),
                initial_state_sha256=initial_hash,
                final_state_sha256=_state_hash(state),
                final_state=state,
                checkpoints=(checkpoint,),
                pending_interrupts=fork_interrupts,
                notes=("Materialized an independent LangGraph thread from the selected durable checkpoint.",),
            )
        if not tuple(getattr(graph.get_state(stream_config), "next", ()) or ()):
            checkpoint = _langgraph_checkpoint_record(
                graph,
                stream_config,
                node_id=state.current_node or entrypoint,
                state=state,
            )
            return AgentGraphRunResponse(
                run_id=_run_id(),
                backend="langgraph",
                status="completed",
                dry_run=request.dry_run,
                dependency_status=detect_agent_framework_stack(),
                initial_state_sha256=initial_hash,
                final_state_sha256=_state_hash(state),
                final_state=state,
                checkpoints=(checkpoint,),
                notes=("Forked a terminal LangGraph checkpoint into an independent thread.",),
            )
    elif request.resume_from_checkpoint_id:
        if checkpointer is None:
            raise GraphCheckpointRuntimeError("resume requires a durable LangGraph checkpointer")
        stream_config["configurable"]["checkpoint_id"] = request.resume_from_checkpoint_id
        _required_graph_snapshot(graph, stream_config)
        try:
            from langgraph.types import Command

            graph_input = Command(
                resume=request.resume_payload
                or {
                    "decision": "approve",
                    "approved_interrupt_ids": list(request.approved_interrupt_ids),
                }
            )
        except ImportError:
            raise GraphCheckpointRuntimeError("installed LangGraph version does not provide Command resume")

    for event in graph.stream(graph_input, config=stream_config, stream_mode="updates"):
        if not isinstance(event, dict) or not event:
            continue
        node_id, patch = next(iter(event.items()))
        if node_id == "__interrupt__":
            current_interrupts = _interrupt_models_from_stream(patch)
            pending_interrupts.extend(current_interrupts)
            # The run's position is a node of the graph that is running: the cursor if it
            # names one, otherwise where the run started.  A declaration may still name
            # the vocabulary of a graph this product no longer runs, and a position that
            # names a node no graph has is how a parked run's console read something
            # nobody could act on (found 2026-09-18 while moving the gates onto the live
            # roles, C47).
            interrupted_node_id = (
                state.current_node if state.current_node in nodes_by_id else entrypoint
            )
            state = _graph_snapshot_state(graph, stream_config, fallback=state)
            state = _patch_state(
                state,
                current_node=interrupted_node_id,
                pending_interrupt_ids=tuple(item.interrupt_id for item in current_interrupts),
                next_action=f"Waiting for operator decision at {interrupted_node_id}.",
            )
            checkpoint = _langgraph_checkpoint_record(
                graph,
                stream_config,
                node_id=interrupted_node_id,
                state=state,
            )
            checkpoints.append(checkpoint)
            interrupted_node = nodes_by_id.get(interrupted_node_id)
            node_runs.append(
                AgentGraphNodeRunRecord(
                    node_id=interrupted_node_id,
                    title=interrupted_node.title if interrupted_node else interrupted_node_id,
                    status="interrupted",
                    phase=state.current_phase,
                    interrupt_ids=tuple(item.interrupt_id for item in current_interrupts),
                    checkpoint_id=checkpoint.checkpoint_id,
                    notes=("LangGraph interrupt() persisted this Human Gate in the durable thread checkpoint.",),
                )
            )
            status = "interrupted"
            break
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
        checkpoint = _langgraph_checkpoint_record(graph, stream_config, node_id=node_id, state=state)
        checkpoints.append(checkpoint)
        state_patch = _jsonable_patch(patch or {})
        reported = str(
            ((state_patch.get("metadata") or {}).get("last_service_handler_status") or "")
        ).strip()
        node_status: GraphNodeRunStatus = "completed"
        if reported == "deferred":
            node_status = "waiting_worker"
        elif reported == "blocked":
            node_status = "blocked"
        elif reported == "failed":
            node_status = "failed"
        node_runs.append(
            AgentGraphNodeRunRecord(
                node_id=node_id,
                title=node.title,
                status=node_status,
                phase=state.current_phase,
                state_patch=state_patch,
                checkpoint_id=checkpoint.checkpoint_id,
            )
        )
        executed_count += 1
        if node_id in spec.terminal_nodes:
            if reported in {"deferred", "blocked", "failed"}:
                # The terminal node ran and refused to finish: the run's own status
                # has to say so, otherwise "walked to the end" reads as "done".
                status = "waiting_worker" if reported == "deferred" else reported
                state = _patch_state(
                    state,
                    blockers=(*state.blockers, f"terminal_node_did_not_complete:{node_id}"),
                    next_action=f"The terminal node reported {reported}; this run is not finished.",
                )
            else:
                status = "completed"
            break
        if reported == "deferred":
            # A service node that materialized a Runtime worker has not produced the
            # fact its outgoing edge is conditional on yet.  Continuing here let the
            # global graph run enumerate -> decide -> close while the Stage 1 worker
            # was still starting, and the close gate then treated the empty ledger as
            # a terminal result.  One advance now owns one truthful worker wait.
            status = "waiting_worker"
            break
        if reported in {"blocked", "failed"}:
            status = reported
            break
        if executed_count >= request.max_nodes:
            status = "blocked"
            state = _patch_state(
                state,
                blockers=(*state.blockers, "max_nodes_reached"),
                # Operator-facing: the internal step limit is not a parameter the operator
                # sets from this surface, and naming it here told a reader to tune a knob
                # instead of saying what happened (r26, 2026-09-20: this text reached the
                # console's graph notice).
                next_action=(
                    "This advance used its whole step budget before the work finished; "
                    "the run resumes from here on the next advance."
                ),
            )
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
        notes=cursor_note,
    )


def _run_spec_dry(request: AgentGraphRunRequest) -> AgentGraphRunResponse:
    spec = canonical_graph_spec()
    nodes_by_id = {node.node_id: node for node in spec.nodes}
    state = _prepare_state(request.initial_state, request=request)
    initial_hash = _state_hash(state)
    node_runs: list[AgentGraphNodeRunRecord] = []
    checkpoints: list[AgentGraphCheckpointRecord] = []
    pending_interrupts: list[AgentFrameworkHumanInterrupt] = []
    approved = set(request.approved_interrupt_ids)
    node_id, cursor_note = _entrypoint_for_active_graph(state.current_node, spec)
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
        try:
            node_id = next_node(node.node_id, state)
        except GraphRoutingError as exc:
            status = "failed"
            state = _patch_state(
                state,
                blockers=(*state.blockers, f"graph_routing_error:{exc}"),
                next_action="Give the active graph its own edge selection; do not route with another graph's names.",
            )
            break
    else:
        # Its own word, not ``blocked``: the step budget for this advance ran out while
        # work remained.  The blocker below carries the machine reading.
        status = "step_budget_reached"
        state = _patch_state(
            state,
            blockers=(*state.blockers, "max_nodes_reached"),
            next_action=(
                "This advance used its whole step budget before the work finished; "
                "the run resumes from here on the next advance."
            ),
        )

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
        notes=cursor_note,
    )


def _prepare_state(state: NetSecAgentGlobalState, *, request: AgentGraphRunRequest) -> NetSecAgentGlobalState:
    graph_thread_id = state.graph_thread_id or f"graph-thread-{uuid4().hex[:12]}"
    branch_id = state.branch_id or (f"fork-{request.fork_from_checkpoint_id[-12:]}" if request.fork_from_checkpoint_id else "main")
    parent_branch_id = state.parent_branch_id or ("main" if request.fork_from_checkpoint_id else "")
    metadata = {
        **state.metadata,
        "framework_reason": request.reason,
        "resume_from_checkpoint_id": request.resume_from_checkpoint_id,
        "fork_from_checkpoint_id": request.fork_from_checkpoint_id,
        "requested_resume_from_checkpoint_id": request.resume_from_checkpoint_id,
        "requested_fork_from_checkpoint_id": request.fork_from_checkpoint_id,
        "effective_graph_thread_id": graph_thread_id,
        "effective_branch_id": branch_id,
        "parent_branch_id": parent_branch_id,
        "dry_run": request.dry_run,
    }
    return state.model_copy(
        update={
            "graph_thread_id": graph_thread_id,
            "branch_id": branch_id,
            "parent_branch_id": parent_branch_id,
            "metadata": metadata,
        }
    )


def _patch_state(state: NetSecAgentGlobalState, **patch: Any) -> NetSecAgentGlobalState:
    return state.model_copy(update={**patch, "updated_at": datetime.now(timezone.utc)})


def _checkpoint(
    node_id: str,
    state: NetSecAgentGlobalState,
    *,
    checkpoint_id: str = "",
) -> AgentGraphCheckpointRecord:
    return AgentGraphCheckpointRecord(
        checkpoint_id=checkpoint_id or f"graph-cp-{uuid4().hex[:12]}",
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


#: How a gate's *own* decision options map onto what the graph does with the node.
#:
#: A gate declares domain options (``state.py``): for the target-selection gate they are
#: ``prepare_host_runs`` / ``return_to_web_assessment`` / ``pause``.  The interrupt layer
#: used to speak a different vocabulary -- ``approve`` / ``reject`` / ``cancel`` -- with no
#: mapping between the two, so an operator could not choose anything but the first option
#: and the other two were declarations nothing consumed.
_GATE_OPTION_EFFECTS: dict[str, str] = {
    "approve": "approve",
    "prepare_host_runs": "approve",
    "return_to_web_assessment": "resolve_without_effect",
    # Resolve the gate without its effect: nothing is selected, nothing is prepared, and the
    # loop continues on what the ledger holds -- the survey keeps its say.
    "pause": "park",
    "reject": "park",
    "cancel": "park",
}


def _resolve_gate_decision(
    decision: Any,
    *,
    interrupts: Sequence[Any] = (),
    node_id: str = "",
) -> dict[str, Any]:
    """Read one gate decision into what the graph should do, in one place.

    ``park`` stops this node and records why.  ``approve`` runs the node's handler, which is
    where a gate's effect lives.  ``resolve_without_effect`` is the middle case: the operator
    answered the gate, and the answer was not "prepare" -- the effect is skipped and the
    choice is recorded, so the reader can tell "nobody answered" from "the answer was no".
    """

    payload = decision if isinstance(decision, Mapping) else {}
    answer = str(payload.get("decision") or "approve").strip() or "approve"
    effect = _GATE_OPTION_EFFECTS.get(answer, "approve" if not payload else "park")
    reason = str(payload.get("reason") or "").strip()
    if effect == "approve":
        return {"approve": True, "park": False, "blockers": (), "next_action": "", "metadata": {}}
    if effect == "park":
        return {
            "approve": False,
            "park": True,
            "blockers": (f"operator_{answer}:{node_id or _gate_label(interrupts)}",),
            "next_action": reason or "operator_stopped_the_gate",
            "metadata": {"gate_decision": answer, "gate_ids": list(_gate_ids(interrupts))},
        }
    return {
        "approve": False,
        "park": False,
        "blockers": (),
        "next_action": reason or f"operator_answered_{answer}",
        "metadata": {
            # A reader has to be able to tell this apart from "the gate was never answered",
            # which is exactly what the options were declared for.
            "gate_decision": answer,
            "gate_decision_reason": reason,
            "gate_ids": list(_gate_ids(interrupts)),
        },
    }


def _gate_ids(interrupts: Sequence[Any]) -> tuple[str, ...]:
    """The gate ids this decision answered, for the record."""

    return tuple(
        str(getattr(item, "interrupt_id", "") or "")
        for item in interrupts or ()
        if str(getattr(item, "interrupt_id", "") or "")
    )


def _gate_label(interrupts: Sequence[Any]) -> str:
    """The gate ids as one token, for a blocker that has no node to name."""

    return ",".join(_gate_ids(interrupts)) or "unknown_gate"


def _interruptible_node_handlers(
    handlers: Mapping[str, Any],
    *,
    base_state: NetSecAgentGlobalState,
    approved_interrupt_ids: set[str],
) -> dict[str, Any]:
    try:
        from langgraph.types import interrupt
    except ImportError:
        return dict(handlers)

    wrapped: dict[str, Any] = {}
    for node_id, handler in handlers.items():
        def run_with_interrupt(graph_state: dict[str, Any], _node_id: str = node_id, _handler: Any = handler):
            # A durable checkpoint owns graph position and conversation
            # history, while the Control Plane remains authoritative for
            # approvals, selected targets, Host runs and evidence.  Human Gate
            # decisions may update those facts between interrupt and resume;
            # merge the fresh snapshot into the resumed node rather than
            # continuing with stale checkpoint lanes.
            authoritative_patch = _authoritative_control_plane_patch(base_state)
            # Preserve graph-owned execution history while refreshing the
            # Control Plane fact lane. Replacing the full metadata mapping on
            # every node erased all service-handler results except the last
            # one, which made the product timeline and recovery trace lie
            # about which Agents actually ran.
            effective_graph_state = {
                **graph_state,
                **authoritative_patch,
                "metadata": {
                    **dict(graph_state.get("metadata") or {}),
                    **dict(authoritative_patch.get("metadata") or {}),
                },
            }
            current_state = langgraph_state_to_global_state(effective_graph_state, base_state=base_state)
            interrupts = tuple(
                item
                for item in interrupts_for_node(_node_id, current_state)
                if item.interrupt_id not in approved_interrupt_ids
            )
            if interrupts:
                decision = interrupt(
                    {
                        "schema_version": "netsec.action_request_interrupt/1",
                        "node_id": _node_id,
                        "mission_id": current_state.mission_id,
                        "conversation_id": current_state.conversation_id,
                        "graph_run_id": current_state.graph_run_id,
                        "interrupts": [item.model_dump(mode="json") for item in interrupts],
                    }
                )
                resolved = _resolve_gate_decision(
                    decision, interrupts=interrupts, node_id=_node_id
                )
                if resolved["park"]:
                    return {
                        "current_node": _node_id,
                        "blockers": [*current_state.blockers, *resolved["blockers"]],
                        "pending_interrupt_ids": [],
                        "next_action": resolved["next_action"],
                    }
                if not resolved["approve"]:
                    # The operator chose a declared option that is not "prepare": the gate is
                    # resolved without its effect.  The handler is not run, so nothing is
                    # selected and the loop continues on what the ledger already holds --
                    # which is what "go back to the survey" means for a gate that only guards
                    # one of the three decisions it offers.
                    return {
                        "current_node": _node_id,
                        "blockers": list(current_state.blockers),
                        "pending_interrupt_ids": [],
                        "next_action": resolved["next_action"],
                        "metadata": {
                            **dict(effective_graph_state.get("metadata") or {}),
                            **resolved["metadata"],
                        },
                    }
            patch = _handler(effective_graph_state)
            return {
                **authoritative_patch,
                **(patch or {}),
                "pending_interrupt_ids": [],
            }

        wrapped[node_id] = run_with_interrupt
    return wrapped


def _authoritative_control_plane_patch(state: NetSecAgentGlobalState) -> dict[str, Any]:
    """Return mutable fact lanes refreshed before a checkpoint resumes."""

    return {
        "scope_snapshot_id": state.scope_snapshot_id,
        "candidate_asset_ids": list(state.candidate_asset_ids),
        "approved_asset_ids": list(state.approved_asset_ids),
        "web_assessment_id": state.web_assessment_id,
        "selected_target_ids": list(state.selected_target_ids),
        "host_run_ids": list(state.host_run_ids),
        "evidence_refs": list(state.evidence_refs),
        "knowledge_refs": list(state.knowledge_refs),
        "skill_refs": list(state.skill_refs),
        "loaded_skill_names": list(state.loaded_skill_names),
        "tool_manifest_hashes": list(state.tool_manifest_hashes),
        "conversation_memory_refs": list(state.conversation_memory_refs),
        "context_cache_key": state.context_cache_key,
        "blockers": list(state.blockers),
        "metrics": dict(state.metrics),
        "metadata": dict(state.metadata),
    }


def _interrupt_models_from_stream(value: Any) -> tuple[AgentFrameworkHumanInterrupt, ...]:
    raw_items = value if isinstance(value, (list, tuple)) else (value,)
    models: list[AgentFrameworkHumanInterrupt] = []
    for raw in raw_items:
        payload = getattr(raw, "value", raw)
        if not isinstance(payload, dict):
            continue
        for item in payload.get("interrupts") or ():
            if not isinstance(item, dict):
                continue
            try:
                models.append(AgentFrameworkHumanInterrupt.model_validate(item))
            except Exception:
                continue
    return tuple(models)


def _interrupt_models_from_snapshot(snapshot: Any) -> tuple[AgentFrameworkHumanInterrupt, ...]:
    models: list[AgentFrameworkHumanInterrupt] = []
    for task in tuple(getattr(snapshot, "tasks", ()) or ()):
        for raw in tuple(getattr(task, "interrupts", ()) or ()):
            models.extend(_interrupt_models_from_stream(raw))
    return tuple(models)


def _graph_snapshot_state(graph: Any, config: dict[str, Any], *, fallback: NetSecAgentGlobalState) -> NetSecAgentGlobalState:
    try:
        snapshot = graph.get_state(config)
        values = getattr(snapshot, "values", None)
        if isinstance(values, dict):
            return langgraph_state_to_global_state(values, base_state=fallback)
    except (AttributeError, KeyError, TypeError, ValueError):
        pass
    return fallback


def _required_graph_snapshot(graph: Any, config: dict[str, Any]) -> Any:
    try:
        snapshot = graph.get_state(config)
    except Exception as exc:
        raise GraphCheckpointRuntimeError(f"cannot load LangGraph checkpoint: {exc}") from exc
    snapshot_config = getattr(snapshot, "config", None)
    values = getattr(snapshot, "values", None)
    if not snapshot_config or not isinstance(values, dict):
        configurable = config.get("configurable") or {}
        raise GraphCheckpointRuntimeError(
            "checkpoint not found for "
            f"thread={configurable.get('thread_id', '')} "
            f"checkpoint={configurable.get('checkpoint_id', '')}"
        )
    return snapshot


def _checkpoint_config(
    *,
    thread_id: str,
    checkpoint_id: str,
    checkpoint_namespace: str = "",
) -> dict[str, Any]:
    return {
        "configurable": {
            "thread_id": thread_id,
            "checkpoint_ns": _normalize_checkpoint_namespace(checkpoint_namespace),
            "checkpoint_id": checkpoint_id,
        }
    }


def _target_checkpoint_namespace(runtime_config: AgentGraphRuntimeConfig | None) -> str:
    if runtime_config is None:
        return ""
    raw = runtime_config.metadata.get("checkpoint_namespace", "")
    return _normalize_checkpoint_namespace(str(raw))


def _normalize_checkpoint_namespace(value: str) -> str:
    # Earlier alpha builds used the product branch label `main` as a root
    # checkpoint namespace. LangGraph reserves checkpoint_ns for subgraphs, so
    # root graphs must keep it empty and isolate branches by thread_id.
    normalized = value.strip()
    return "" if normalized in {"", "main", "root"} else normalized


def _langgraph_checkpoint_record(
    graph: Any,
    config: dict[str, Any],
    *,
    node_id: str,
    state: NetSecAgentGlobalState,
) -> AgentGraphCheckpointRecord:
    checkpoint_id = ""
    try:
        snapshot = graph.get_state(config)
        snapshot_config = getattr(snapshot, "config", {}) or {}
        checkpoint_id = str((snapshot_config.get("configurable") or {}).get("checkpoint_id") or "")
    except Exception:
        checkpoint_id = ""
    return _checkpoint(node_id=node_id, state=state, checkpoint_id=checkpoint_id)
