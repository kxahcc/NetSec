from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .agent_execution import AgentNodeObservationFeedback
from .graph_semantics import build_node_patch
from .graph_spec import canonical_graph_spec
from .langgraph_backend import NetSecV2GraphState, NodeHandler, langgraph_state_to_global_state
from .models import AgentGraphNode
from .obligation_graph_spec import ENUMERATE
from .state import NetSecAgentGlobalState


class AgentGraphServiceCall(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_graph_service_call/1"] = "netsec.agent_graph_service_call/1"
    node_id: str
    #: The node of the graph that is running.  For an obligation role this is the
    #: role (``prove``), while ``node_id`` is the implementation that serves it.
    graph_node_id: str = ""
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


class AgentRuntimeServiceCall(BaseModel):
    """Production runtime handler input for one leased Agent Runtime task.

    LangGraph can materialize and route tasks, but the runtime worker still
    needs a stable execution packet. This call object connects the durable task
    lease, LCEL context assembly and AgentNodeExecutionEnvelope to a concrete
    service handler without giving the framework direct access to Control Plane
    stores or scanner side effects.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_runtime_service_call/1"] = "netsec.agent_runtime_service_call/1"
    call_id: str
    engagement_id: str
    task_id: str
    session_id: str = ""
    host_run_id: str = ""
    agent_role: str
    worker_kind: str
    current_phase: str = ""
    graph_node_id: str = ""
    netsec_service: str = ""
    dispatch_id: str = ""
    handler_mode: Literal["production_runtime"] = "production_runtime"
    dry_run: bool = True
    context_fingerprint: str = ""
    execution_id: str = ""
    execution_envelope: dict[str, Any] = Field(default_factory=dict)
    compact_execution_envelope: dict[str, Any] = Field(default_factory=dict)
    state_summary: dict[str, Any] = Field(default_factory=dict)
    requested_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AgentRuntimeServiceResult(BaseModel):
    """Normalized result from a production runtime service handler.

    Every worker type can still perform specialized work, but it should report
    through this shape so reflection, Evidence Judge, recovery and Web UI can
    reason over one durable feedback contract.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_runtime_service_result/1"] = "netsec.agent_runtime_service_result/1"
    call_id: str
    task_id: str
    worker_kind: str
    status: Literal["running", "completed", "deferred", "waiting_user", "blocked", "failed"]
    summary: str
    next_action: str = ""
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    artifact_refs: tuple[str, ...] = Field(default_factory=tuple)
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    repair_actions: tuple[str, ...] = Field(default_factory=tuple)
    failure_attribution: dict[str, Any] = Field(default_factory=dict)
    failure_category: str = ""
    reflection_required: bool = False
    judge_required: bool = False
    context_fingerprint: str = ""
    observation_feedback: AgentNodeObservationFeedback | None = None
    metrics: dict[str, int | float | str | bool] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    audit_payload: dict[str, Any] = Field(default_factory=dict)
    completed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


def build_service_node_handlers(
    caller: AgentGraphServiceCaller,
    *,
    dry_run: bool = True,
    spec: Any = None,
    progress_refresher: Any = None,
) -> dict[str, NodeHandler]:
    """Build LangGraph node handlers backed by a NetSec service caller.

    The caller owns platform facts and side-effect decisions. This adapter owns
    only state-shape plumbing: it preserves canonical graph semantics, merges
    service refs/metrics/blockers, and records compact service-call metadata for
    audit and recovery views.  ``spec`` lets a caller build handlers for the
    obligation graph while the legacy graph is still the default.
    """

    spec = spec or canonical_graph_spec()
    return {
        node.node_id: _service_node_handler(
            node,
            caller,
            dry_run=dry_run,
            progress_refresher=progress_refresher,
        )
        for node in spec.nodes
    }


def build_runtime_service_call(
    *,
    task: dict[str, Any],
    execution_envelope: dict[str, Any],
    compact_execution_envelope: dict[str, Any],
    dispatch_id: str = "",
    dry_run: bool = True,
    context_fingerprint: str = "",
    state_summary: dict[str, Any] | None = None,
) -> AgentRuntimeServiceCall:
    metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
    execution_id = str(execution_envelope.get("execution_id") or "")
    task_id = str(task.get("task_id") or "")
    call_id = _stable_id(
        "runtime-service-call",
        task.get("engagement_id"),
        task_id,
        task.get("worker_kind"),
        execution_id,
        dispatch_id,
    )
    return AgentRuntimeServiceCall(
        call_id=call_id,
        engagement_id=str(task.get("engagement_id") or execution_envelope.get("engagement_id") or ""),
        task_id=task_id,
        session_id=str(task.get("session_id") or ""),
        host_run_id=str(task.get("host_run_id") or execution_envelope.get("run_id") or ""),
        agent_role=str(task.get("agent_role") or execution_envelope.get("agent_role") or ""),
        worker_kind=str(task.get("worker_kind") or execution_envelope.get("node_id") or ""),
        current_phase=str(task.get("phase") or execution_envelope.get("node_phase") or ""),
        graph_node_id=str(
            metadata.get("graph_node_id")
            or metadata.get("target_phase")
            or metadata.get("host_stage_node")
            or ""
        ),
        netsec_service=str(metadata.get("netsec_service") or ""),
        dispatch_id=dispatch_id,
        dry_run=dry_run,
        context_fingerprint=context_fingerprint or str(task.get("context_fingerprint") or ""),
        execution_id=execution_id,
        execution_envelope=execution_envelope,
        compact_execution_envelope=compact_execution_envelope,
        state_summary=state_summary or {},
    )


def build_runtime_service_result(
    *,
    call: AgentRuntimeServiceCall,
    status: str,
    summary: str,
    next_action: str = "",
    evidence_refs: tuple[str, ...] = (),
    artifact_refs: tuple[str, ...] = (),
    blockers: tuple[str, ...] = (),
    repair_actions: tuple[str, ...] = (),
    failure_attribution: dict[str, Any] | None = None,
    metrics: dict[str, int | float | str | bool] | None = None,
    metadata: dict[str, Any] | None = None,
) -> AgentRuntimeServiceResult:
    normalized_status = _runtime_status(status)
    failure = failure_attribution or {}
    failure_category = str(failure.get("category") or (metadata or {}).get("failure_category") or _failure_category(normalized_status, blockers))
    normalized_blockers = tuple(_strings(blockers))
    normalized_repairs = tuple(_strings(repair_actions or _repair_actions(normalized_status, failure_category, normalized_blockers)))
    reflection_required = bool(
        normalized_status in {"deferred", "blocked", "failed", "waiting_user"}
        or failure_category
        or normalized_blockers
        or normalized_repairs
    )
    judge_policy = call.execution_envelope.get("judge_policy")
    judge_policy_enabled = bool(judge_policy.get("enabled")) if isinstance(judge_policy, dict) else False
    judge_required = bool(evidence_refs or _requires_evidence_judge(call) or judge_policy_enabled)
    feedback = AgentNodeObservationFeedback(
        feedback_id=_stable_id("runtime-feedback", call.call_id, normalized_status, summary),
        execution_id=call.execution_id,
        node_id=call.graph_node_id or call.worker_kind,
        status=normalized_status,
        summary=_compact_text(summary, 1200),
        evidence_refs=tuple(_strings(evidence_refs, limit=48)),
        checkpoint_refs=tuple(_strings((metadata or {}).get("checkpoint_refs"), limit=16)),
        resume_plan_refs=tuple(_strings((metadata or {}).get("resume_plan_refs"), limit=16)),
        failure_attribution_refs=tuple(_strings((metadata or {}).get("failure_attribution_refs"), limit=16)),
        tool_result_envelope_refs=tuple(_strings((metadata or {}).get("tool_result_envelope_refs"), limit=48)),
        tool_result_resource_refs=tuple(_strings(artifact_refs, limit=48)),
        stale_or_superseded_refs=tuple(_strings((metadata or {}).get("stale_or_superseded_refs"), limit=48)),
        blockers=normalized_blockers,
        failure_category=failure_category,
        failure_class=str(failure.get("class") or failure.get("failure_class") or ""),
        repair_actions=normalized_repairs,
        reflection_required=reflection_required,
        judge_required=judge_required,
        next_action=_compact_text(next_action, 1200),
    )
    return AgentRuntimeServiceResult(
        call_id=call.call_id,
        task_id=call.task_id,
        worker_kind=call.worker_kind,
        status=normalized_status,
        summary=_compact_text(summary, 2000),
        next_action=_compact_text(next_action, 1200),
        evidence_refs=tuple(_strings(evidence_refs, limit=64)),
        artifact_refs=tuple(_strings(artifact_refs, limit=64)),
        blockers=normalized_blockers,
        repair_actions=normalized_repairs,
        failure_attribution=failure,
        failure_category=failure_category,
        reflection_required=reflection_required,
        judge_required=judge_required,
        context_fingerprint=call.context_fingerprint,
        observation_feedback=feedback,
        metrics={
            "production_runtime_service_handler": True,
            "reflection_required": reflection_required,
            "judge_required": judge_required,
            **(metrics or {}),
        },
        metadata={
            "handler_mode": call.handler_mode,
            "dispatch_id": call.dispatch_id,
            "graph_node_id": call.graph_node_id,
            "execution_id": call.execution_id,
            **(metadata or {}),
        },
        audit_payload={
            "call_id": call.call_id,
            "task_id": call.task_id,
            "worker_kind": call.worker_kind,
            "agent_role": call.agent_role,
            "host_run_id": call.host_run_id,
            "context_fingerprint": call.context_fingerprint,
            "compact_execution_envelope": call.compact_execution_envelope,
        },
    )


def compact_runtime_service_call(call: AgentRuntimeServiceCall | dict[str, Any]) -> dict[str, Any]:
    payload = call.model_dump(mode="json") if isinstance(call, AgentRuntimeServiceCall) else dict(call)
    payload.pop("execution_envelope", None)
    return payload


def compact_runtime_service_result(result: AgentRuntimeServiceResult | dict[str, Any]) -> dict[str, Any]:
    payload = result.model_dump(mode="json") if isinstance(result, AgentRuntimeServiceResult) else dict(result)
    if len(str(payload.get("audit_payload") or "")) > 4000:
        payload["audit_payload"] = {"truncated": True}
    return payload


def _service_node_handler(
    node: AgentGraphNode,
    caller: AgentGraphServiceCaller,
    *,
    dry_run: bool,
    progress_refresher: Any = None,
) -> NodeHandler:
    node_id = node.node_id
    # One vocabulary: the graph's node is the role, and the bridge is keyed on it.
    # The service the node reaches is the one the spec declares, so nothing has to
    # translate a role into the name of a node that no longer exists.
    dispatch_service = node.netsec_service

    def handler(state: NetSecV2GraphState) -> dict[str, Any]:
        global_state = langgraph_state_to_global_state(state, base_state=NetSecAgentGlobalState())
        semantic_patch = _graph_patch(build_node_patch(node, global_state))
        call = AgentGraphServiceCall(
            node_id=node_id,
            graph_node_id=node_id,
            title=node.title,
            agent_role=node.agent_role,
            netsec_service=dispatch_service,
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
                audit_payload={
                    "handler_mode": "production_plan" if not dry_run else "dry_run",
                    "error_type": type(exc).__name__,
                    "error": str(exc)[:800],
                },
            )
        patch = _merge_service_result(
            state=state,
            semantic_patch=semantic_patch,
            service_result=service_result,
        )
        visited = [*state.get("visited_nodes", []), node_id]
        patch["visited_nodes"] = visited
        if node_id == ENUMERATE and service_result.status == "completed":
            # C65: "nothing enumerated yet" and "enumerated and found nothing" are
            # different facts, and the graph has to tell them apart to stop looking.
            # Without this marker an empty ledger sends `decide` back to `enumerate`
            # forever, bounded only by the caller's node budget.  The marker belongs to
            # a completed enumeration only: a handler that materialized a worker and
            # returned deferred has not looked yet, and marking it here let the graph
            # close an empty ledger while that worker was still starting.
            patch["metadata"] = {
                **(patch.get("metadata") or {}),
                "obligation_enumeration": {
                    "recorded": True,
                    "enumerate_visits": visited.count(ENUMERATE),
                },
            }
        if progress_refresher is not None:
            patch = _apply_progress_refresh(
                patch,
                state=state,
                progress_refresher=progress_refresher,
            )
        return patch

    return handler


def _apply_progress_refresh(
    patch: dict[str, Any],
    *,
    state: NetSecV2GraphState,
    progress_refresher: Any,
) -> dict[str, Any]:
    """Let the platform republish the run's progress after this node ran.

    A graph routes on readings the platform owns (how many obligations are still
    open).  Recomputing them here -- after the node did its work, before the router
    is asked -- is what makes the second pass see the first pass's verdicts; a
    router fed a stale reading sends the same batch back forever.
    """

    try:
        refresh = progress_refresher(state) or {}
    except Exception as exc:  # noqa: BLE001 - a failed refresh is a recorded blocker
        blockers = list(patch.get("blockers") or ())
        blockers.append(f"obligation_progress_unavailable:{type(exc).__name__}")
        patch["blockers"] = blockers
        return patch
    refresh = dict(refresh)
    metadata = dict(patch.get("metadata") or {})
    nested = refresh.pop("metadata", None)
    if isinstance(nested, dict):
        metadata.update(nested)
    if refresh:
        # The router reads the run's progress from
        # ``metadata["obligation_summary"]`` (see ``obligation_graph_spec``).  The refresher
        # returns exactly that reading, and this used to scatter its keys loose at the top of
        # the patch -- so the one place the router looks was never refreshed by it.  A router
        # fed a stale reading sends the same batch back forever, which is what the docstring
        # above promises to prevent (measured 2026-09-21: a run looped decide<->enumerate 25
        # times with the platform's own ledger at 77 obligations).
        metadata["obligation_summary"] = refresh
    patch["metadata"] = metadata
    return patch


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
    # A service result may carry metadata of its own (the obligation batch, the lane a
    # proof was dispatched to).  Building the framework's metadata from the state alone
    # and then assigning it dropped every such key silently -- the reading existed in
    # the result and never reached the run.
    metadata = dict(state.get("metadata") or {})
    patched_metadata = patch.get("metadata")
    if isinstance(patched_metadata, dict):
        metadata.update(patched_metadata)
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


def _runtime_status(value: str) -> Literal["running", "completed", "deferred", "waiting_user", "blocked", "failed"]:
    normalized = str(value or "").strip().lower()
    if normalized in {"running", "completed", "deferred", "waiting_user", "blocked", "failed"}:
        return normalized  # type: ignore[return-value]
    if normalized in {"warn", "review", "action_required"}:
        return "deferred"
    if normalized in {"ok", "success", "succeeded"}:
        return "completed"
    return "failed"


def _failure_category(
    status: str,
    blockers: tuple[str, ...],
) -> str:
    if status in {"completed", "running"} and not blockers:
        return ""
    joined = " ".join(blockers).lower()
    blocker_rules = (
        (("scope", "drift"), "scope_policy"),
        (("quota", "budget"), "quota_capacity"),
        (("tool", "dependency", "missing"), "local_environment"),
        (("evidence",), "evidence_insufficient"),
    )
    for tokens, category in blocker_rules:
        if any(token in joined for token in tokens):
            return category
    status_categories = {
        "waiting_user": "operator_gate",
        "deferred": "runtime_dependency",
    }
    return status_categories.get(status, "runtime_failure")


def _requires_evidence_judge(call: AgentRuntimeServiceCall) -> bool:
    """Return whether a runtime result should carry Evidence Judge semantics.

    This is not a restriction layer.  It is the shared feedback contract that
    helps the LLM, runtime, recovery view and report pipeline distinguish
    "attempted" from "target-bound evidence accepted" across Web validation and
    Host proof-loop nodes.
    """

    worker_kind = str(call.worker_kind or "").lower()
    graph_node_id = str(call.graph_node_id or "").lower()
    current_phase = str(call.current_phase or "").lower()
    netsec_service = str(call.netsec_service or "").lower()
    evidence_roles = {
        "evidence_judge",
        "safe_validation",
        "web_surface",
        "web_surface_assessment",
        "host_pentest",
        "host_handoff",
        "host_evidence_judge",
    }
    evidence_nodes = {
        "web_surface_assessment",
        "safe_validation",
        "target_selection",
        "host_pentest",
        "host_l3_safe_validation",
        "l3_safe_validation",
        "poc_strategy_selection",
        "command_primitive_verification",
        "l4_control_validation",
        "l5_impact_validation",
        "host_evidence_judge",
        "host_report_recovery",
        "skill_distiller",
        "report_recovery",
    }
    evidence_services = {
        "web_surface",
        "safe_validation",
        "host_pentest",
        "evidence_judge",
        "skill_distiller",
        "report_recovery",
    }
    return bool(
        worker_kind in evidence_roles
        or graph_node_id in evidence_nodes
        or current_phase in {"web_surface", "safe_validation", "host_pentest", "evidence", "report"}
        or netsec_service in evidence_services
    )


def _repair_actions(
    status: str,
    failure_category: str,
    blockers: tuple[str, ...],
) -> tuple[str, ...]:
    if status in {"completed", "running"} and not failure_category and not blockers:
        return ()
    mapping = {
        "scope_policy": "review_scope_or_target_selection",
        "quota_capacity": "adjust_runtime_quota_or_reduce_task_scope",
        "local_environment": "repair_kali_tool_runtime_dependency",
        "evidence_insufficient": "rerun_with_target_bound_evidence_requirement",
        "operator_gate": "request_operator_decision",
        "runtime_dependency": "retry_after_predecessor_worker_completes",
        "runtime_failure": "inspect_runtime_report_and_fork_retry",
    }
    action = mapping.get(failure_category or "", "")
    if action:
        return (action,)
    return ("review_runtime_task_and_retry",)


def _strings(values: Any, *, limit: int = 32) -> list[str]:
    if values is None:
        return []
    if isinstance(values, str):
        iterable = [values]
    elif isinstance(values, (list, tuple, set)):
        iterable = list(values)
    else:
        iterable = [values]
    result: list[str] = []
    seen: set[str] = set()
    for item in iterable:
        text = str(item or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
        if len(result) >= limit:
            break
    return result


def _stable_id(prefix: str, *parts: Any) -> str:
    payload = json.dumps([str(part or "") for part in parts], ensure_ascii=False, sort_keys=True)
    return f"{prefix}-{hashlib.sha256(payload.encode('utf-8')).hexdigest()[:16]}"


def _compact_text(value: Any, limit: int) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[: limit - 1] + "…"
