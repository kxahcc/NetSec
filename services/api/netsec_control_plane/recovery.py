from __future__ import annotations

from pathlib import Path
from typing import Any

from agent.storage.session import SessionStore

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import AgentEvent, HostRunRecord


class HostRunRecoveryCheckpointSummary(BaseModel):
    model_config = ConfigDict(extra="ignore")

    checkpoint_id: str
    checkpoint_path: str
    event: str = ""
    phase: str = ""
    step_index: int = 0
    llm_turn_count: int = 0
    created_at: str = ""
    pending_actions: list[str] = Field(default_factory=list)
    is_latest: bool = False


class HostRunRecoveryTranscriptEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")

    timestamp: str
    event_type: str
    step_index: int | None = None
    phase: str | None = None
    summary: str


class HostRunRecoveryFlowSummary(BaseModel):
    model_config = ConfigDict(extra="ignore")

    turn_count: int = 0
    checkpoint_count: int = 0
    human_gate_count: int = 0
    tool_feedback_count: int = 0
    resume_count: int = 0
    phase_sequence: list[str] = Field(default_factory=list)
    selected_target: str = ""
    latest_phase: str = ""
    latest_step_index: int = 0
    last_control_action: str = ""
    last_control_reason: str = ""
    latest_checkpoint: str = ""
    resume_ready: bool = False
    pending_actions: list[str] = Field(default_factory=list)


class HostRunRecoverySessionIndex(BaseModel):
    model_config = ConfigDict(extra="ignore")

    run_id: str = ""
    created_at: str = ""
    updated_at: str = ""
    turn_count: int = 0
    checkpoint_count: int = 0
    latest_checkpoint: str = ""
    latest_checkpoint_at: str = ""
    latest_phase: str = ""
    latest_step_index: int = 0
    mode: str = ""
    planner: str = "langgraph"
    target_input_type: str = ""
    selected_target: str = ""
    pending_actions: list[str] = Field(default_factory=list)
    last_control_action: str = ""
    last_control_reason: str = ""
    recommended_skills: list[dict[str, Any]] = Field(default_factory=list)
    loaded_skills: list[dict[str, Any]] = Field(default_factory=list)
    recommended_knowledge: list[dict[str, Any]] = Field(default_factory=list)
    loaded_knowledge: list[dict[str, Any]] = Field(default_factory=list)
    llm_provider: str = ""
    llm_model: str = ""
    llm_base_url: str = ""
    llm_api_path: str = ""
    llm_auth_env: str = ""
    source_run_id: str = ""
    source_checkpoint_id: str = ""
    source_checkpoint_path: str = ""
    source_checkpoint_at: str = ""
    resume_ready: bool = False
    llm_usage_totals: dict[str, int] = Field(default_factory=dict)
    llm_budget: dict[str, Any] = Field(default_factory=dict)
    llm_last_route: dict[str, Any] = Field(default_factory=dict)
    tool_runtime_manifest_hash: str = ""
    tool_runtime_manifest_phase: str = ""
    tool_runtime_manifest_runtime_model: str = "native_with_optional_external_mcp"


class HostRunRecoveryLLMUsage(BaseModel):
    model_config = ConfigDict(extra="ignore")

    totals: dict[str, int] = Field(default_factory=dict)
    recent: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    count: int = 0
    budget: dict[str, Any] = Field(default_factory=dict)
    budget_events: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    last_route: dict[str, Any] = Field(default_factory=dict)
    routes: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    path: str = "netsec://events/agent-runtime"


class HostRunToolRuntimeManifestSummary(BaseModel):
    model_config = ConfigDict(extra="ignore")

    available: bool = False
    path: str = "netsec://agent-tools/catalog"
    snapshot_path: str = ""
    manifest_hash: str = ""
    runtime_model: str = "native_with_optional_external_mcp"
    phase: str = ""
    mode: str = ""
    bootstrap_tool_count: int = 0
    #: Distinct built-in tool ids this run's tool loop actually called.  It is not the size
    #: of the catalog the run was handed (that lives in the runtime's own manifest, which the
    #: event ledger does not carry), so nothing here is called "available".
    registered_native_tool_count: int = 0
    gated_native_tool_count: int = 0
    external_mcp_tool_count: int = 0
    top_native_tools: tuple[str, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)


class HostRunSnapshotCheck(BaseModel):
    model_config = ConfigDict(extra="ignore")

    ok: bool = False
    reason: str | None = None
    manifest_path: str | None = None
    files: list[dict[str, Any]] = Field(default_factory=list)


class HostRunRecoveryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    run_id: str
    host_run: HostRunRecord
    run_dir: str | None = None
    session_dir: str | None = None
    session_available: bool = False
    snapshot_check: HostRunSnapshotCheck | None = None
    session_index: HostRunRecoverySessionIndex = Field(default_factory=HostRunRecoverySessionIndex)
    flow: HostRunRecoveryFlowSummary = Field(default_factory=HostRunRecoveryFlowSummary)
    checkpoint_summaries: tuple[HostRunRecoveryCheckpointSummary, ...] = Field(default_factory=tuple)
    transcript_tail: tuple[HostRunRecoveryTranscriptEntry, ...] = Field(default_factory=tuple)
    latest_checkpoint: HostRunRecoveryCheckpointSummary | None = None
    latest_recap: dict[str, Any] | None = None
    llm_usage: HostRunRecoveryLLMUsage = Field(default_factory=HostRunRecoveryLLMUsage)
    tool_runtime_manifest: HostRunToolRuntimeManifestSummary = Field(default_factory=HostRunToolRuntimeManifestSummary)


def build_host_run_recovery_response(
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    events: tuple[AgentEvent, ...] = (),
    limit: int = 12,
) -> HostRunRecoveryResponse:
    """Project Host recovery from authoritative Agent runtime events.

    V2 does not treat a V1 filesystem session as the source of truth.  Graph
    checkpoints, worker turns, Human Gates, evidence feedback and model usage
    are recovered from the control-plane event ledger and remain available
    across Web/API process restarts when the store is persistent.
    """

    scoped_events = tuple(event for event in events if _belongs_to_run(event, host_run))
    run_dir = _resolve_run_dir(host_run)
    session_summary = _session_replay_summary(host_run, run_dir=run_dir, limit=limit)
    session_index_raw = session_summary.get("session_index") if isinstance(session_summary.get("session_index"), dict) else {}
    session_flow_raw = session_summary.get("flow") if isinstance(session_summary.get("flow"), dict) else {}
    session_checkpoints = _session_checkpoint_summaries(session_summary)
    checkpoints = _checkpoint_summaries(scoped_events) or session_checkpoints
    latest_checkpoint = checkpoints[-1].model_copy(update={"is_latest": True}) if checkpoints else None
    if latest_checkpoint and checkpoints:
        checkpoints = (*checkpoints[:-1], latest_checkpoint)
    pending_actions = _pending_action_ids(scoped_events)
    if not pending_actions:
        pending_actions = tuple(str(item) for item in session_flow_raw.get("pending_actions", ()) if str(item))
    phases = _phase_sequence(scoped_events)
    if not phases:
        phases = tuple(str(item) for item in session_flow_raw.get("phase_sequence", ()) if str(item))
    turns = tuple(event for event in scoped_events if event.event_type == "agent_runtime.tool_loop_turn_recorded")
    session_usage_raw = session_summary.get("llm_usage") if isinstance(session_summary.get("llm_usage"), dict) else {}
    # The persistent target loop records one model-call event per turn, not a
    # usage-bearing tool-loop row for every call.  Passing only ``turns`` made
    # a 721K-token Host run publish 0 tokens in its recovery/report projection.
    usage = _llm_usage(scoped_events, session_usage=session_usage_raw)
    event_transcript = tuple(
        HostRunRecoveryTranscriptEntry(
            timestamp=event.created_at.isoformat(),
            event_type=event.event_type,
            step_index=_int_value(event.payload.get("turn_index")),
            phase=_event_phase(event) or None,
            summary=_event_summary(event),
        )
        for event in scoped_events[-max(1, limit) :]
    )
    session_transcript = _session_transcript_entries(session_summary)
    transcript = session_transcript or event_transcript
    target = host_run.handoff.target
    selected_target = target.url or target.ip or target.host or target.asset_id
    selected_target = selected_target or str(session_flow_raw.get("selected_target") or session_index_raw.get("selected_target") or "")
    latest_phase = phases[-1] if phases else str(session_flow_raw.get("latest_phase") or session_index_raw.get("latest_phase") or host_run.graph_entrypoint)
    flow = HostRunRecoveryFlowSummary(
        turn_count=len(turns) or _int_value(session_flow_raw.get("turn_count")) or _int_value(session_index_raw.get("turn_count")) or 0,
        checkpoint_count=len(checkpoints),
        human_gate_count=sum(1 for event in scoped_events if event.event_type == "action_request.created")
        or _int_value(session_flow_raw.get("human_gate_count"))
        or 0,
        tool_feedback_count=(
            sum(
            1
            for event in scoped_events
            if event.event_type in {"agent_runtime.observation_feedback_recorded", "agent_runtime.tool_loop_turn_recorded"}
            )
            or _int_value(session_flow_raw.get("tool_feedback_count"))
            or 0
        ),
        resume_count=sum(1 for event in scoped_events if event.event_type in {"host_run.resume_prepared", "agent_runtime.host_graph_resumed"}),
        phase_sequence=list(phases),
        selected_target=selected_target,
        latest_phase=latest_phase,
        latest_step_index=len(turns) or _int_value(session_flow_raw.get("latest_step_index")) or _int_value(session_index_raw.get("latest_step_index")) or 0,
        last_control_action=_last_control_value(scoped_events, "decision") or str(session_flow_raw.get("last_control_action") or session_index_raw.get("last_control_action") or ""),
        last_control_reason=_last_control_value(scoped_events, "reason") or str(session_flow_raw.get("last_control_reason") or session_index_raw.get("last_control_reason") or ""),
        latest_checkpoint=latest_checkpoint.checkpoint_path if latest_checkpoint and latest_checkpoint.checkpoint_path else (latest_checkpoint.checkpoint_id if latest_checkpoint else ""),
        resume_ready=bool(latest_checkpoint),
        pending_actions=list(pending_actions),
    )
    session_index = HostRunRecoverySessionIndex(
        run_id=host_run.run_id,
        created_at=host_run.created_at.isoformat(),
        updated_at=host_run.updated_at.isoformat(),
        turn_count=len(turns),
        checkpoint_count=len(checkpoints),
        latest_checkpoint=latest_checkpoint.checkpoint_id if latest_checkpoint else "",
        latest_checkpoint_at=latest_checkpoint.created_at if latest_checkpoint else "",
        latest_phase=latest_phase,
        latest_step_index=flow.latest_step_index,
        mode=host_run.handoff.risk_mode.value,
        selected_target=selected_target,
        pending_actions=list(pending_actions),
        last_control_action=flow.last_control_action,
        last_control_reason=flow.last_control_reason,
        source_run_id=str(session_index_raw.get("source_run_id") or ""),
        source_checkpoint_id=host_run.resume_checkpoint_id or str(session_index_raw.get("source_checkpoint_id") or ""),
        source_checkpoint_path=str(session_index_raw.get("source_checkpoint_path") or ""),
        source_checkpoint_at=str(session_index_raw.get("source_checkpoint_at") or ""),
        resume_ready=bool(latest_checkpoint),
        llm_usage_totals=usage.totals,
        llm_budget=usage.budget,
        llm_last_route=usage.last_route,
        recommended_skills=list(session_index_raw.get("recommended_skills") or []),
        loaded_skills=list(session_index_raw.get("loaded_skills") or []),
        recommended_knowledge=list(session_index_raw.get("recommended_knowledge") or []),
        loaded_knowledge=list(session_index_raw.get("loaded_knowledge") or []),
        llm_provider=str(session_index_raw.get("llm_provider") or ""),
        llm_model=str(session_index_raw.get("llm_model") or ""),
        llm_base_url=str(session_index_raw.get("llm_base_url") or ""),
        llm_api_path=str(session_index_raw.get("llm_api_path") or ""),
        llm_auth_env=str(session_index_raw.get("llm_auth_env") or ""),
        tool_runtime_manifest_hash=str(session_index_raw.get("tool_runtime_manifest_hash") or ""),
        tool_runtime_manifest_phase=str(session_index_raw.get("tool_runtime_manifest_phase") or ""),
        tool_runtime_manifest_runtime_model=str(
            session_index_raw.get("tool_runtime_manifest_runtime_model") or "native_with_optional_external_mcp"
        ),
    )
    manifest = _tool_manifest(scoped_events, latest_phase=latest_phase, mode=host_run.handoff.risk_mode.value)
    if session_summary:
        manifest = _merge_session_tool_manifest(manifest, session_summary, session_index_raw, latest_phase=latest_phase, mode=host_run.handoff.risk_mode.value)
    snapshot_check = HostRunSnapshotCheck(
        ok=bool(latest_checkpoint) or bool(scoped_events) or bool(session_summary),
        reason=None
        if (scoped_events or session_summary)
        else "No persisted Agent runtime events are available for this Host Mission.",
        manifest_path="netsec://events/agent-runtime" if scoped_events else (str(Path(str(run_dir)) / "session" / "session.json") if run_dir else None),
        files=[
            {"kind": "checkpoint", "checkpoint_id": item.checkpoint_id, "uri": item.checkpoint_path}
            for item in checkpoints[-8:]
        ],
    )
    session_recap = session_summary.get("runtime_recap") if isinstance(session_summary.get("runtime_recap"), dict) else {}
    latest_recap = session_recap.get("latest") if isinstance(session_recap.get("latest"), dict) else None
    latest_recap = latest_recap or {
        "source": "control_plane_event_projection",
        "latest_phase": latest_phase,
        "pending_actions": list(pending_actions),
        "evidence_event_count": sum(1 for event in scoped_events if event.evidence_refs),
        "latest_event_id": scoped_events[-1].event_id if scoped_events else "",
    }
    return HostRunRecoveryResponse(
        engagement_id=engagement_id,
        run_id=host_run.run_id,
        host_run=host_run,
        run_dir=str(run_dir) if run_dir else None,
        session_dir="netsec://events/agent-runtime" if scoped_events else (str(run_dir / "session") if run_dir and session_summary else None),
        session_available=bool(scoped_events) or bool(session_summary),
        snapshot_check=snapshot_check,
        session_index=session_index,
        flow=flow,
        checkpoint_summaries=checkpoints,
        transcript_tail=transcript,
        latest_checkpoint=latest_checkpoint,
        latest_recap=latest_recap,
        llm_usage=usage,
        tool_runtime_manifest=manifest,
    )


def _belongs_to_run(event: AgentEvent, host_run: HostRunRecord) -> bool:
    return bool(
        event.run_id == host_run.run_id
        or (host_run.mission_id and event.mission_id == host_run.mission_id)
        or (host_run.conversation_id and event.conversation_id == host_run.conversation_id)
        or (host_run.graph_run_id and event.graph_run_id == host_run.graph_run_id)
    )


def _checkpoint_summaries(events: tuple[AgentEvent, ...]) -> tuple[HostRunRecoveryCheckpointSummary, ...]:
    rows: dict[str, HostRunRecoveryCheckpointSummary] = {}
    turn_count = 0
    pending: list[str] = []
    for event in events:
        if event.event_type == "agent_runtime.tool_loop_turn_recorded":
            turn_count += 1
        if event.event_type == "action_request.created":
            request = event.payload.get("action_request") if isinstance(event.payload.get("action_request"), dict) else {}
            action_id = str(request.get("action_request_id") or "")
            if action_id:
                pending.append(action_id)
        if event.event_type in {"action_request.completed", "action_request.superseded", "action_request.expired"}:
            action_id = str(event.payload.get("action_request_id") or "")
            pending = [item for item in pending if item != action_id]
        for checkpoint_id in _checkpoint_ids(event.payload):
            rows[checkpoint_id] = HostRunRecoveryCheckpointSummary(
                checkpoint_id=checkpoint_id,
                checkpoint_path=f"langgraph://checkpoint/{checkpoint_id}",
                event=event.event_type,
                phase=_event_phase(event),
                step_index=turn_count,
                llm_turn_count=turn_count,
                created_at=event.created_at.isoformat(),
                pending_actions=list(pending),
            )
    return tuple(rows.values())


def _normalize_checkpoint_id(value: str) -> str:
    """Strip repeated langgraph://checkpoint/ prefixes from a checkpoint id.

    Event payloads sometimes carry the full URI (or a doubly-prefixed variant
    from prior recovery projections), which made the same checkpoint appear as
    several different artifact URIs and inflated host evidence with duplicate
    langgraph://checkpoint/langgraph://checkpoint/... entries.
    """
    text = str(value or "").strip()
    prefix = "langgraph://checkpoint/"
    while text.startswith(prefix):
        text = text[len(prefix):]
    return text.strip()


def _checkpoint_ids(value: Any, *, depth: int = 0) -> list[str]:
    if depth > 5:
        return []
    if isinstance(value, dict):
        result: list[str] = []
        for key, item in value.items():
            if key in {"checkpoint_id", "materialized_checkpoint_id", "resume_from_checkpoint_id"} and isinstance(item, str) and item:
                result.append(_normalize_checkpoint_id(item))
            elif key in {"checkpoint_ids", "checkpoint_refs", "materialized_checkpoint_ids"} and isinstance(item, (list, tuple)):
                for child in item:
                    if isinstance(child, str) and child:
                        result.append(_normalize_checkpoint_id(child))
                    elif isinstance(child, dict):
                        result.extend(_checkpoint_ids(child, depth=depth + 1))
            elif isinstance(item, (dict, list, tuple)):
                result.extend(_checkpoint_ids(item, depth=depth + 1))
        return result
    if isinstance(value, (list, tuple)):
        result: list[str] = []
        for item in value:
            if isinstance(item, dict):
                result.extend(_checkpoint_ids(item, depth=depth + 1))
        return result
    return []


def _pending_action_ids(events: tuple[AgentEvent, ...]) -> tuple[str, ...]:
    pending: dict[str, None] = {}
    for event in events:
        if event.event_type == "action_request.created":
            request = event.payload.get("action_request") if isinstance(event.payload.get("action_request"), dict) else {}
            action_id = str(request.get("action_request_id") or "")
            if action_id:
                pending[action_id] = None
        elif event.event_type in {"action_request.completed", "action_request.superseded", "action_request.expired"}:
            pending.pop(str(event.payload.get("action_request_id") or ""), None)
    return tuple(pending)


def _phase_sequence(events: tuple[AgentEvent, ...]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(phase for event in events if (phase := _event_phase(event))))


def _event_phase(event: AgentEvent) -> str:
    payload = event.payload if isinstance(event.payload, dict) else {}
    metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    return str(
        payload.get("node_id")
        or payload.get("current_node")
        or payload.get("phase")
        or metadata.get("target_phase")
        or metadata.get("host_stage_node")
        or metadata.get("node_phase")
        or ""
    )


def _event_summary(event: AgentEvent) -> str:
    """What an event says about itself, in the console's hands rather than in prose.

    The platform used to answer the *event type* when a payload carried nothing readable, so
    the transcript panel printed the protocol name -- measured in a real browser, the line
    under the heading "已装载执行上下文" repeated ``agent_runtime.task_execution_envelope_loaded``.
    The event type is not a summary: the console already names the entry from it, and a body
    that only repeats the heading teaches the reader nothing.  An empty answer is the honest
    one, and the console shows nothing rather than a token.

    ``summary_code`` comes first: producers that have something to say publish a code the
    console phrases (one console, two languages), and rows recorded before the codes existed
    keep the words they were written with.
    """
    payload = event.payload if isinstance(event.payload, dict) else {}
    for key in ("summary_code", "summary", "message", "next_action", "reason", "status"):
        value = str(payload.get(key) or "").strip()
        if value:
            return value[:1200]
    return ""


def _llm_usage(
    turns: tuple[AgentEvent, ...],
    *,
    session_usage: dict[str, Any] | None = None,
) -> HostRunRecoveryLLMUsage:
    session_usage = session_usage or {}
    if not turns and session_usage:
        return HostRunRecoveryLLMUsage(
            totals=_dict_ints(session_usage.get("totals")),
            recent=tuple(item for item in session_usage.get("recent", ()) if isinstance(item, dict))[-12:],
            count=_int_value(session_usage.get("count")) or 0,
            budget=_dict_payload(session_usage.get("budget")),
            budget_events=tuple(item for item in session_usage.get("budget_events", ()) if isinstance(item, dict))[-12:],
            last_route=_dict_payload(session_usage.get("last_route")),
            routes=tuple(item for item in session_usage.get("routes", ()) if isinstance(item, dict))[-12:],
            path=str(session_usage.get("path") or "netsec://events/agent-runtime"),
        )
    model_calls = tuple(
        event
        for event in turns
        if event.event_type == "agent_runtime.model_call_completed"
    )
    if model_calls:
        totals = {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "cached_prompt_tokens": 0,
            "uncached_prompt_tokens": 0,
        }
        recent: list[dict[str, Any]] = []
        routes: list[dict[str, Any]] = []
        for event in model_calls:
            payload = event.payload if isinstance(event.payload, dict) else {}
            usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
            prompt = _int_value(usage.get("prompt_tokens")) or 0
            completion = _int_value(usage.get("completion_tokens")) or 0
            cached = _int_value(
                usage.get("cached_prompt_tokens")
                or usage.get("prompt_cache_hit_tokens")
            ) or 0
            uncached = _int_value(
                usage.get("uncached_prompt_tokens")
                or usage.get("prompt_cache_miss_tokens")
            ) or 0
            if prompt and not uncached:
                # Some providers report only ``prompt_tokens`` plus the cached
                # subset.  The uncached remainder is still billable and must
                # not collapse to zero merely because the provider omitted its
                # cache-miss field.
                uncached = max(0, prompt - cached)
            totals["prompt_tokens"] += prompt
            totals["completion_tokens"] += completion
            totals["total_tokens"] += (
                _int_value(usage.get("total_tokens")) or prompt + completion
            )
            totals["cached_prompt_tokens"] += cached
            totals["uncached_prompt_tokens"] += uncached
            route = {
                "provider": str(payload.get("provider") or ""),
                "model": str(payload.get("model") or ""),
                "route": str(payload.get("route") or ""),
                "duration_ms": _int_value(payload.get("duration_ms")),
            }
            if route["provider"] or route["model"]:
                routes.append(route)
            recent.append(
                {
                    "event_id": event.event_id,
                    "created_at": event.created_at.isoformat(),
                    "usage": usage,
                }
            )
        return HostRunRecoveryLLMUsage(
            totals=totals,
            recent=tuple(recent[-12:]),
            count=len(model_calls),
            last_route=routes[-1] if routes else {},
            routes=tuple(routes[-12:]),
            path="netsec://events/agent-runtime/model-calls",
        )
    if not turns:
        return HostRunRecoveryLLMUsage()
    totals: dict[str, int] = {}
    recent: list[dict[str, Any]] = []
    routes: list[dict[str, Any]] = []
    for event in turns:
        metadata = event.payload.get("metadata") if isinstance(event.payload.get("metadata"), dict) else {}
        usage = metadata.get("usage") if isinstance(metadata.get("usage"), dict) else {}
        route = metadata.get("route") if isinstance(metadata.get("route"), dict) else {}
        if route:
            routes.append(route)
        if not usage:
            continue
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            totals[key] = totals.get(key, 0) + (_int_value(usage.get(key)) or 0)
        recent.append({"event_id": event.event_id, "created_at": event.created_at.isoformat(), "usage": usage})
    if totals and totals["total_tokens"] == 0:
        totals["total_tokens"] = totals.get("prompt_tokens", 0) + totals.get("completion_tokens", 0)
    return HostRunRecoveryLLMUsage(
        totals=totals,
        recent=tuple(recent[-12:]),
        count=len(recent),
        last_route=routes[-1] if routes else {},
        routes=tuple(routes[-12:]),
    )


def _tool_manifest(events: tuple[AgentEvent, ...], *, latest_phase: str, mode: str) -> HostRunToolRuntimeManifestSummary:
    tool_ids: list[str] = []
    external_ids: list[str] = []
    gated = 0
    for event in events:
        if event.event_type == "action_request.created":
            request = event.payload.get("action_request") if isinstance(event.payload.get("action_request"), dict) else {}
            if request.get("gate_type") == "tool_execution":
                gated += 1
        if event.event_type != "agent_runtime.tool_loop_turn_recorded":
            continue
        for call in event.payload.get("tool_calls", ()):
            if not isinstance(call, dict):
                continue
            tool_id = str(call.get("tool_id") or "")
            if not tool_id:
                continue
            tool_ids.append(tool_id)
            if tool_id.startswith("external_mcp:"):
                external_ids.append(tool_id)
    unique = tuple(dict.fromkeys(tool_ids))
    return HostRunToolRuntimeManifestSummary(
        available=bool(events),
        manifest_hash="event-ledger",
        phase=latest_phase,
        mode=mode,
        bootstrap_tool_count=sum(1 for item in unique if item in {"tool_search", "tool_detail", "tool_call", "resource_read", "online_search"}),
        registered_native_tool_count=sum(1 for item in unique if not item.startswith("external_mcp:")),
        gated_native_tool_count=gated,
        external_mcp_tool_count=len(set(external_ids)),
        top_native_tools=tuple(item for item in unique if not item.startswith("external_mcp:"))[:8],
    )


def _last_control_value(events: tuple[AgentEvent, ...], key: str) -> str:
    for event in reversed(events):
        if event.event_type.startswith("action_request."):
            value = str(event.payload.get(key) or "")
            if value:
                return value
    return ""


def _resolve_run_dir(host_run: HostRunRecord) -> Path | None:
    uri = str(host_run.log_artifact_uri or "").strip()
    if not uri:
        return None
    path = Path(uri)
    return path.parent if path.is_file() else path


def _session_replay_summary(host_run: HostRunRecord, *, run_dir: Path | None, limit: int) -> dict[str, Any]:
    if run_dir is None:
        return {}
    try:
        session = SessionStore.open_existing(run_dir, host_run.run_id)
    except Exception:  # noqa: BLE001 - replay summary is best-effort during recovery.
        return {}
    try:
        if not session.has_session_data():
            return {}
        return session.build_replay_summary(limit=max(1, limit))
    except Exception:  # noqa: BLE001 - replay summary is best-effort during recovery.
        return {}


def _session_checkpoint_summaries(summary: dict[str, Any]) -> tuple[HostRunRecoveryCheckpointSummary, ...]:
    rows: list[HostRunRecoveryCheckpointSummary] = []
    candidates = summary.get("recent_checkpoints") if isinstance(summary.get("recent_checkpoints"), list) else []
    latest = summary.get("latest_checkpoint") if isinstance(summary.get("latest_checkpoint"), dict) else {}
    if not candidates and latest:
        candidates = [latest]
    for index, item in enumerate(candidates):
        if not isinstance(item, dict):
            continue
        raw_checkpoint_id = str(item.get("checkpoint_id") or Path(str(item.get("checkpoint_path") or "")).stem or f"checkpoint-{index + 1}")
        checkpoint_id = _normalize_checkpoint_id(raw_checkpoint_id)
        checkpoint_path = str(item.get("checkpoint_path") or "")
        if checkpoint_path.startswith("langgraph://checkpoint/"):
            checkpoint_path = f"langgraph://checkpoint/{checkpoint_id}"
        elif not checkpoint_path:
            checkpoint_path = checkpoint_id
        rows.append(
            HostRunRecoveryCheckpointSummary(
                checkpoint_id=checkpoint_id,
                checkpoint_path=checkpoint_path,
                event=str(item.get("event") or item.get("event_type") or ""),
                phase=str(item.get("phase") or ""),
                step_index=_int_value(item.get("step_index")) or 0,
                llm_turn_count=_int_value(item.get("llm_turn_count")) or 0,
                created_at=str(item.get("created_at") or item.get("timestamp") or ""),
                pending_actions=[
                    str(action)
                    for action in (item.get("pending_actions") if isinstance(item.get("pending_actions"), list) else [])
                    if str(action)
                ],
            )
        )
    return tuple(rows)


def _session_transcript_entries(summary: dict[str, Any]) -> tuple[HostRunRecoveryTranscriptEntry, ...]:
    recent_events = summary.get("recent_events") if isinstance(summary.get("recent_events"), list) else []
    rows: list[HostRunRecoveryTranscriptEntry] = []
    for item in recent_events:
        if not isinstance(item, dict):
            continue
        rows.append(
            HostRunRecoveryTranscriptEntry(
                timestamp=str(item.get("timestamp") or ""),
                event_type=str(item.get("event_type") or item.get("type") or "session_event"),
                step_index=_int_value(item.get("step_index")),
                phase=str(item.get("phase") or "") or None,
                summary=str(item.get("summary") or ""),
            )
        )
    return tuple(rows)


def _merge_session_tool_manifest(
    manifest: HostRunToolRuntimeManifestSummary,
    session_summary: dict[str, Any],
    session_index: dict[str, Any],
    *,
    latest_phase: str,
    mode: str,
) -> HostRunToolRuntimeManifestSummary:
    raw_manifest = session_summary.get("tool_runtime_manifest") if isinstance(session_summary.get("tool_runtime_manifest"), dict) else {}
    path = str(session_index.get("tool_runtime_manifest_path") or raw_manifest.get("path") or manifest.path)
    manifest_hash = str(session_index.get("tool_runtime_manifest_hash") or raw_manifest.get("manifest_hash") or manifest.manifest_hash)
    runtime_model = str(
        session_index.get("tool_runtime_manifest_runtime_model")
        or raw_manifest.get("runtime_model")
        or manifest.runtime_model
        or "native_with_optional_external_mcp"
    )
    return manifest.model_copy(
        update={
            "available": manifest.available or bool(raw_manifest) or bool(path),
            "path": path,
            "manifest_hash": manifest.manifest_hash or manifest_hash,
            "runtime_model": runtime_model,
            "phase": manifest.phase or latest_phase,
            "mode": manifest.mode or mode,
        }
    )


def _dict_payload(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _dict_ints(value: Any) -> dict[str, int]:
    if not isinstance(value, dict):
        return {}
    rows: dict[str, int] = {}
    for key, item in value.items():
        number = _int_value(item)
        if number is not None:
            rows[str(key)] = number
    return rows


def _int_value(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None
