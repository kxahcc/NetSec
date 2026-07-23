from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .graph_semantics import build_node_patch
from .graph_spec import build_netsec_v2_graph_spec
from .langgraph_backend import NetSecV2GraphState, NodeHandler, langgraph_state_to_global_state
from .models import AgentGraphNode
from .state import NetSecAgentGlobalState


class AgentGraphServiceCall(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_graph_service_call/1"] = "netsec.agent_graph_service_call/1"
    node_id: str
    title: str
    agent_role: str
    netsec_service: str
    dry_run: bool = True
    state_summary: dict[str, Any] = Field(default_factory=dict)
    requested_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AgentGraphServiceResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_graph_service_result/1"] = "netsec.agent_graph_service_result/1"
    node_id: str
    status: Literal["completed", "deferred", "blocked", "failed"] = "completed"
    state_patch: dict[str, Any] = Field(default_factory=dict)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    knowledge_refs: tuple[str, ...] = Field(default_factory=tuple)
    skill_refs: tuple[str, ...] = Field(default_factory=tuple)
    active_worker_ids: tuple[str, ...] = Field(default_factory=tuple)
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    repair_actions: tuple[str, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | float | str | bool] = Field(default_factory=dict)
    notes: tuple[str, ...] = Field(default_factory=tuple)
    audit_payload: dict[str, Any] = Field(default_factory=dict)


AgentGraphServiceCaller = Callable[[AgentGraphServiceCall, NetSecAgentGlobalState], AgentGraphServiceResult]


def build_service_node_handlers(
    caller: AgentGraphServiceCaller,
    *,
    dry_run: bool = True,
) -> dict[str, NodeHandler]:
    """Build LangGraph node handlers backed by a NetSec service caller.

    The caller owns platform facts and side-effect decisions. This adapter owns
    only state-shape plumbing: it preserves canonical graph semantics, merges
    service refs/metrics/blockers, and records compact service-call metadata for
    audit and recovery views.
    """

    spec = build_netsec_v2_graph_spec()
    return {node.node_id: _service_node_handler(node, caller, dry_run=dry_run) for node in spec.nodes}


def _service_node_handler(
    node: AgentGraphNode,
    caller: AgentGraphServiceCaller,
    *,
    dry_run: bool,
) -> NodeHandler:
    node_id = node.node_id

    def handler(state: NetSecV2GraphState) -> dict[str, Any]:
        global_state = langgraph_state_to_global_state(state, base_state=NetSecAgentGlobalState())
        semantic_patch = _graph_patch(build_node_patch(node, global_state))
        call = AgentGraphServiceCall(
            node_id=node_id,
            title=node.title,
            agent_role=node.agent_role,
            netsec_service=node.netsec_service,
            dry_run=dry_run,
            state_summary=_state_summary(global_state),
        )
        try:
            service_result = caller(call, global_state)
        except Exception as exc:  # pragma: no cover - defensive boundary for injected production callers
            service_result = AgentGraphServiceResult(
                node_id=node_id,
                status="failed",
                blockers=(f"service_handler_failed:{node_id}",),
                repair_actions=("inspect_agent_graph_service_handler",),
                notes=(f"{type(exc).__name__}: {exc}",),
            )
        patch = _merge_service_result(
            state=state,
            semantic_patch=semantic_patch,
            service_result=service_result,
        )
        visited = [*state.get("visited_nodes", []), node_id]
        patch["visited_nodes"] = visited
        return patch

    return handler


def _merge_service_result(
    *,
    state: NetSecV2GraphState,
    semantic_patch: dict[str, Any],
    service_result: AgentGraphServiceResult,
) -> dict[str, Any]:
    patch = dict(semantic_patch)
    patch.update(_graph_patch(service_result.state_patch))
    for field_name, values in (
        ("evidence_refs", service_result.evidence_refs),
        ("knowledge_refs", service_result.knowledge_refs),
        ("skill_refs", service_result.skill_refs),
        ("active_worker_ids", service_result.active_worker_ids),
        ("blockers", service_result.blockers),
        ("repair_actions", service_result.repair_actions),
    ):
        if values:
            patch[field_name] = _append_unique(_list(patch.get(field_name) or state.get(field_name)), values)
    if service_result.status in {"blocked", "failed"}:
        patch["blockers"] = _append_unique(
            _list(patch.get("blockers") or state.get("blockers")),
            (f"service_handler_{service_result.status}:{service_result.node_id}",),
        )
    metrics = dict(state.get("metrics") or {})
    metrics.update(service_result.metrics)
    metrics["agent_graph_service_handler_count"] = int(metrics.get("agent_graph_service_handler_count") or 0) + 1
    patch["metrics"] = metrics
    metadata = dict(state.get("metadata") or {})
    records = list(metadata.get("service_handler_results") or [])
    records.append(_service_result_record(service_result))
    metadata["service_handler_results"] = records[-24:]
    metadata["last_service_handler_node"] = service_result.node_id
    metadata["last_service_handler_status"] = service_result.status
    patch["metadata"] = metadata
    return patch


def _service_result_record(result: AgentGraphServiceResult) -> dict[str, Any]:
    payload = result.model_dump(mode="json")
    payload.pop("state_patch", None)
    if len(str(payload.get("audit_payload") or "")) > 4000:
        payload["audit_payload"] = {"truncated": True}
    return payload


def _state_summary(state: NetSecAgentGlobalState) -> dict[str, Any]:
    return {
        "engagement_id": state.engagement_id,
        "current_node": state.current_node,
        "current_phase": state.current_phase,
        "candidate_asset_count": len(state.candidate_asset_ids),
        "approved_asset_count": len(state.approved_asset_ids),
        "selected_target_count": len(state.selected_target_ids),
        "host_run_count": len(state.host_run_ids),
        "evidence_ref_count": len(state.evidence_refs),
        "knowledge_ref_count": len(state.knowledge_refs),
        "skill_ref_count": len(state.skill_refs),
        "blockers": list(state.blockers[:8]),
        "context_cache_key": state.context_cache_key,
    }


def _graph_patch(patch: dict[str, Any]) -> dict[str, Any]:
    converted: dict[str, Any] = {}
    for key, value in patch.items():
        if isinstance(value, tuple):
            converted[key] = list(value)
        elif isinstance(value, dict):
            converted[key] = dict(value)
        else:
            converted[key] = value
    return converted


def _append_unique(existing: list[Any], values: tuple[str, ...]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for item in [*existing, *values]:
        text = str(item or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return result


def _list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, set):
        return list(value)
    if value is None:
        return []
    return [value]
