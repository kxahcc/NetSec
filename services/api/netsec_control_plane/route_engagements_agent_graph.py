from __future__ import annotations

import threading
from typing import Any, Mapping
from fastapi import Query
from starlette.exceptions import HTTPException as StarletteHTTPException
from agent.core.common import safe_int
from netsec_skill_service import SkillStatus
from netsec_v2_contracts import (
    AgentEvent,
    ContractViolation,
)
from .agent_interrupts import signal_agent_task_interrupt
from .event_emitter import emit_control_plane_event
from .agent_runtime import (
    AgentRuntimeTaskCreateRequest,
    task_from_create_request,
)
from .agent_graph import (
    AgentGraphAckRequest,
    AgentGraphAgentCreateRequest,
    AgentGraphFinishRequest,
    AgentGraphMessageRequest,
    AgentGraphMutationResponse,
    AgentGraphSnapshot,
    AgentGraphStopRequest,
    AgentGraphWaitRequest,
    build_agent_graph_snapshot,
    new_agent_id,
    new_message_id,
)
from .subagent_profiles import SubagentProfile, apply_profile_to_spawn
from .subagent_profile_config import (
    effective_subagent_profiles,
)
from .app_helpers import (
    _agent_is_descendant,
    _operator_event_summary,
    _safe_float,
    _subagent_profile_registry,
    _validate_subagent_result_contract,
)
from .app_models import (
    _SUBAGENT_AGENT_ROLES,
    _SUBAGENT_WORKER_KINDS,
)
from .host_target_session import canonical_evidence_records
from netsec_agent_framework.host_target_loop import (
    HostTargetLoopState,
    apply_host_subagent_message,
)

_AGENT_GRAPH_SNAPSHOT_CACHE: dict[
    str,
    tuple[tuple[int, ...], AgentGraphSnapshot],
] = {}
_AGENT_GRAPH_SNAPSHOT_CACHE_LOCK = threading.Lock()
_AGENT_GRAPH_SNAPSHOT_CACHE_LIMIT = 64
_SUBAGENT_OBJECTIVE_MAX_CHARS = 1200


def _bounded_subagent_objective(value: Any) -> tuple[str, bool, int]:
    """Keep a spawn objective inside the runtime task contract.

    The model owns the task wording, but a verbose proof brief must not reach
    Pydantic as an invalid request.  Preserve both the opening assignment and
    the terminal success condition; the middle remains available through
    ``parent_context`` metadata.
    """

    text = str(value or "").strip()
    original_chars = len(text)
    if original_chars <= _SUBAGENT_OBJECTIVE_MAX_CHARS:
        return text, False, original_chars
    marker = "\n...[objective compacted; continue from parent_context]...\n"
    remaining = _SUBAGENT_OBJECTIVE_MAX_CHARS - len(marker)
    head_chars = max(1, int(remaining * 0.68))
    tail_chars = max(1, remaining - head_chars)
    compacted = (
        text[:head_chars].rstrip()
        + marker
        + text[-tail_chars:].lstrip()
    )
    return compacted[:_SUBAGENT_OBJECTIVE_MAX_CHARS], True, original_chars


def _agent_graph_snapshot_for_web(
    active_store: Any,
    engagement_id: str,
) -> AgentGraphSnapshot:
    """Project a graph once per append-only event count.

    The console polls this endpoint while a session is open.  Rebuilding from
    every historical event on each poll retained about 1.5 MB of temporary
    objects per response for an engagement with 1,700 events.  The event count
    is the cache signature because the ledger is append-only.
    """

    signature_fn = getattr(active_store, "event_ledger_signature", None)
    if callable(signature_fn):
        signature = tuple(int(value) for value in signature_fn(engagement_id))
    else:
        signature = (int(active_store.count_events(engagement_id)),)
    with _AGENT_GRAPH_SNAPSHOT_CACHE_LOCK:
        cached = _AGENT_GRAPH_SNAPSHOT_CACHE.get(engagement_id)
        if cached is not None and cached[0] == signature:
            return cached[1]
    snapshot = build_agent_graph_snapshot(
        engagement_id=engagement_id,
        events=active_store.list_events(engagement_id),
    )
    with _AGENT_GRAPH_SNAPSHOT_CACHE_LOCK:
        _AGENT_GRAPH_SNAPSHOT_CACHE[engagement_id] = (signature, snapshot)
        if len(_AGENT_GRAPH_SNAPSHOT_CACHE) > _AGENT_GRAPH_SNAPSHOT_CACHE_LIMIT:
            for stale_key in list(_AGENT_GRAPH_SNAPSHOT_CACHE)[
                : _AGENT_GRAPH_SNAPSHOT_CACHE_LIMIT // 2
            ]:
                _AGENT_GRAPH_SNAPSHOT_CACHE.pop(stale_key, None)
    return snapshot




def _bounded_spawn_metadata(value: Any, *, depth: int = 0) -> dict[str, Any]:
    """Keep caller metadata on a spawn, bounded and JSON-safe.

    Spawn metadata is written into the child's runtime task and the registered
    event, so it must stay small: nested mappings are bounded in depth, lists in
    length and every string in characters.
    """

    if not isinstance(value, dict):
        return {}
    if depth >= 3:
        return {}
    bounded: dict[str, Any] = {}
    for index, (key, item) in enumerate(value.items()):
        if index >= 12:
            break
        name = str(key or "").strip()
        if not name:
            continue
        if isinstance(item, dict):
            nested = _bounded_spawn_metadata(item, depth=depth + 1)
            if nested:
                bounded[name] = nested
            continue
        if isinstance(item, (list, tuple)):
            rows: list[Any] = []
            for entry in item[:12]:
                if isinstance(entry, (str, int, float, bool)) or entry is None:
                    rows.append(str(entry)[:400] if isinstance(entry, str) else entry)
                elif isinstance(entry, dict):
                    nested = _bounded_spawn_metadata(entry, depth=depth + 1)
                    if nested:
                        rows.append(nested)
            if rows:
                bounded[name] = rows
            continue
        if isinstance(item, str):
            clipped = item[:2000]
            if clipped:
                bounded[name] = clipped
            continue
        if isinstance(item, (int, float, bool)) or item is None:
            bounded[name] = item
    return bounded


def _deliver_host_target_subagent_message(
    active_store: Any,
    *,
    engagement_id: str,
    parent_task: Any,
    message: dict[str, Any],
) -> HostTargetLoopState | None:
    """Merge a child result into the durable parent target session."""

    metadata = (
        parent_task.metadata
        if isinstance(getattr(parent_task, "metadata", None), dict)
        else {}
    )
    if not metadata.get("host_target_loop"):
        return None
    run_id = str(getattr(parent_task, "host_run_id", "") or "").strip()
    if not run_id:
        return None
    stored = active_store.get_host_target_state(engagement_id, run_id)
    if not isinstance(stored, Mapping):
        return None
    state = HostTargetLoopState.model_validate(dict(stored))
    evidence_ids = tuple(
        str(item).strip()
        for item in message.get("evidence_refs") or ()
        if str(item).strip()
    )
    records = canonical_evidence_records(
        active_store.list_events(engagement_id),
        evidence_ids,
    )
    message["evidence_records"] = list(records.values())
    updated = apply_host_subagent_message(state, message)
    active_store.save_host_target_state(
        engagement_id,
        run_id,
        updated.model_dump(mode="json"),
    )
    return updated


def register_engagement_agent_graph_routes(
    app: Any,
    *,
    _agent_inbox_text: Any,
    _deliver_agent_inbox: Any,
    _task_conversation_id_for_agent: Any,
    active_skill_registry: Any,
    active_store: Any,
    active_subagent_profile_config_store: Any,
    current_engagement_agent_runtime: Any,
) -> None:
    @app.get(
        "/engagements/{engagement_id}/agent-graph",
        response_model=AgentGraphSnapshot,
    )
    def get_engagement_agent_graph(engagement_id: str) -> AgentGraphSnapshot:
        active_store.get_engagement(engagement_id)
        return _agent_graph_snapshot_for_web(active_store, engagement_id)
    @app.get("/engagements/{engagement_id}/agent-graph/agents/{agent_id}/events")
    def get_engagement_agent_graph_agent_events(
        engagement_id: str,
        agent_id: str,
        limit: int = Query(default=30, ge=1, le=200),
    ) -> dict[str, object]:
        graph = _agent_graph_snapshot_for_web(active_store, engagement_id)
        agent = next((item for item in graph.agents if item.agent_id == agent_id), None)
        if agent is None:
            raise ContractViolation(f"unknown agent {agent_id}")
        task = next(
            (
                item
                for item in current_engagement_agent_runtime(engagement_id).tasks
                if item.task_id == (agent.task_id or agent.agent_id)
            ),
            None,
        )
        conversation_id = task.conversation_id if task is not None else ""
        events = active_store.list_recent_events(
            engagement_id,
            limit=1000,
        )
        selected = []
        for event in reversed(events):
            payload = event.payload if isinstance(event.payload, dict) else {}
            matches_task = str(payload.get("task_id") or "") == (agent.task_id or agent.agent_id)
            matches_conversation = bool(conversation_id) and event.conversation_id == conversation_id
            if not (matches_task or matches_conversation):
                continue
            selected.append(
                {
                    "event_id": event.event_id,
                    "event_type": event.event_type,
                    "actor": event.actor,
                    "summary": _operator_event_summary(event),
                    "created_at": event.created_at.isoformat(),
                }
            )
            if len(selected) >= limit:
                break
        return {
            "agent_id": agent_id,
            "task_id": agent.task_id or agent.agent_id,
            "events": selected,
        }
    @app.post(
        "/engagements/{engagement_id}/agent-graph/agents",
        response_model=AgentGraphMutationResponse,
    )
    def create_engagement_agent_graph_agent(
        engagement_id: str,
        request: AgentGraphAgentCreateRequest,
    ) -> AgentGraphMutationResponse:
        active_store.get_engagement(engagement_id)
        graph = _agent_graph_snapshot_for_web(active_store, engagement_id)
        parent_id = str(request.parent_agent_id or "").strip()
        parent_registration_events: list[AgentEvent] = []
        if parent_id:
            parent = next((agent for agent in graph.agents if agent.agent_id == parent_id), None)
            if parent is None:
                # A Supervisor may spawn before it was ever registered in the
                # graph.  Auto-register the parent from its runtime task so the
                # child completion report can reach it and the Web tree shows
                # the full lineage.
                parent_task = next(
                    (
                        item
                        for item in current_engagement_agent_runtime(engagement_id).tasks
                        if item.task_id == parent_id
                    ),
                    None,
                )
                if parent_task is None:
                    raise ContractViolation(f"unknown parent agent {parent_id}")
                parent_registration_events.append(
                    emit_control_plane_event(active_store,
                        engagement_id,
                        event_type="agent_graph.registered",
                        actor=request.actor_id,
                        run_id=parent_task.host_run_id,
                        mission_id=parent_task.mission_id or None,
                        conversation_id=parent_task.conversation_id or None,
                        graph_run_id=parent_task.graph_run_id or None,
                        payload={
                            "agent_id": parent_id,
                            "parent_id": parent_task.parent_task_id or "",
                            "name": parent_task.title or "Supervisor",
                            "role": parent_task.agent_role,
                            "worker_kind": parent_task.worker_kind,
                            "task_id": parent_task.task_id,
                            "skills": [],
                            "objective": parent_task.objective,
                            "status": "running",
                            "metadata": {"source": "agent_spawn_auto_parent"},
                        },
                    )
                )
        elif graph.agents:
            parent_id = graph.roots[0] if graph.roots else graph.agents[0].agent_id
        parent_task_record = next(
            (
                item
                for item in current_engagement_agent_runtime(engagement_id).tasks
                if parent_id and item.task_id == parent_id
            ),
            None,
        )
        agent_id = new_agent_id("subagent")
        requested_skills = tuple(
            str(item).strip()
            for item in request.skills
            if str(item).strip()
        )[:5]
        profile = None
        if request.profile.strip():
            effective_profile = next(
                (
                    item
                    for item in effective_subagent_profiles(
                        _subagent_profile_registry().list(),
                        active_subagent_profile_config_store,
                    )
                    if item.profile_id == request.profile.strip()
                ),
                None,
            )
            if effective_profile is None:
                raise ContractViolation(
                    f"unknown subagent profile {request.profile!r}; "
                    "list available profiles with tool_detail agent_spawn."
                )
            if not effective_profile.enabled:
                raise ContractViolation(
                    f"subagent profile {request.profile!r} is disabled in Agent settings; "
                    "enable it before spawning this specialist."
                )
            profile = SubagentProfile(
                profile_id=effective_profile.profile_id,
                name=effective_profile.name,
                description=effective_profile.description,
                skills=effective_profile.skills,
                agent_role=effective_profile.agent_role,
                worker_kind=effective_profile.worker_kind,
                required_tools=effective_profile.required_tools,
                max_tool_calls=effective_profile.max_tool_calls,
                objective_template=effective_profile.objective_template,
                phases=effective_profile.phases,
                result_schema=effective_profile.result_schema,
                max_turns=safe_int(effective_profile.budget.get("max_turns"), default=0),
                max_total_turns=safe_int(effective_profile.budget.get("max_total_turns"), default=0),
                max_tokens=safe_int(effective_profile.budget.get("max_tokens"), default=0),
                max_wall_clock_seconds=_safe_float(effective_profile.budget.get("max_wall_clock_seconds")),
                max_tool_wall_clock_seconds=_safe_float(effective_profile.budget.get("max_tool_wall_clock_seconds")),
                ttl_seconds=safe_int(effective_profile.budget.get("ttl_seconds"), default=0),
            )
        profile_overrides: dict[str, Any] = {}
        if profile is not None:
            profile_overrides = apply_profile_to_spawn(
                profile,
                requested_name=request.name,
                requested_task=request.task,
                requested_skills=requested_skills,
                requested_agent_role=request.agent_role,
                requested_worker_kind=request.worker_kind,
            )
        name = str(profile_overrides.get("name") or request.name)
        task_objective, objective_compacted, objective_original_chars = (
            _bounded_subagent_objective(
                profile_overrides.get("task") or request.task
            )
        )
        suggested_profiles: list[str] = []
        if profile is None:
            # G40: offer specialist profiles by task keywords (suggestion only,
            # never a gate).
            lowered_objective = task_objective.lower()
            keyword_map = {
                "subdomain_recon": ("subdomain", "dns", "enumerate", "asset discovery"),
                "web_surface_prober": ("web", "http", "surface", "probe", "url", "endpoint"),
                "access_strategy_researcher": ("login", "credential", "access", "auth", "bypass"),
                "sql_injection_validator": ("sql", "injection", "sqli", "parameter"),
                "xss_validator": ("xss", "cross-site", "script", "reflected"),
                "web_access_control_validator": ("idor", "authorization", "access control", "role", "privilege"),
                "evidence_reviewer": ("evidence", "judge", "review", "verify"),
                "knowledge_deep_dive": ("knowledge", "rag", "research", "retrieval"),
            }
            for profile_id, keywords in keyword_map.items():
                if any(keyword in lowered_objective for keyword in keywords):
                    suggested_profiles.append(profile_id)
        skills = tuple(str(item).strip() for item in profile_overrides.get("skills") or requested_skills)[:5]
        role = str(profile_overrides.get("agent_role") or request.agent_role)
        worker_kind = str(profile_overrides.get("worker_kind") or request.worker_kind)
        spawn_metadata = dict(profile_overrides.get("metadata") or {})
        # The spawn contract carries caller metadata (spawn_reason, spawned_by,
        # parent_context, coverage-fanout group ids).  Dropping it broke two
        # things at once: the deterministic coverage fan-out's dedupe guard
        # (``dispatched_fanout_categories`` reads ``metadata.spawn_reason ==
        # "coverage_fanout"``) and the structured parent handoff that
        # ``agent_spawn`` builds for its child.  Only bounded, primitive values
        # are kept so one spawn cannot bloat the event stream.
        request_metadata = _bounded_spawn_metadata(request.metadata)
        if skills:
            known_skills = {
                skill.name
                for skill in active_skill_registry.list_skills(statuses=(SkillStatus.APPROVED,))
            }
            missing_skills = [skill for skill in requested_skills if skill not in known_skills]
            if missing_skills:
                raise ContractViolation(
                    "agent_spawn references unknown or unapproved skills: "
                    + ", ".join(missing_skills[:5])
                    + "; list approved skills with skill_search and retry with valid names."
                )
            # Profile-suggested skills that are not yet approved are dropped
            # (with a hint) instead of failing the spawn.
            skills = tuple(skill for skill in skills if skill in known_skills)
        role = (
            role
            if role in _SUBAGENT_AGENT_ROLES
            else "web_asset_intelligence"
        )
        worker_kind = (
            worker_kind
            if worker_kind in _SUBAGENT_WORKER_KINDS
            else "subagent"
        )
        task = task_from_create_request(
            engagement_id=engagement_id,
            current_phase="subagent",
            request=AgentRuntimeTaskCreateRequest(
                agent_role=role,
                status="ready",
                mission_id=(
                    parent_task_record.mission_id
                    if parent_task_record is not None
                    else ""
                ),
                conversation_id=f"session.{engagement_id}.subagent.{agent_id}",
                graph_run_id=(
                    parent_task_record.graph_run_id
                    if parent_task_record is not None
                    else ""
                ),
                parent_mission_id=(
                    parent_task_record.mission_id
                    if parent_task_record is not None
                    else ""
                ),
                title=name,
                objective=task_objective,
                phase="subagent",
                worker_kind=worker_kind,
                parent_task_id=parent_id or None,
                target_asset_ids=(),
                host_run_id=(
                    parent_task_record.host_run_id
                    if parent_task_record is not None
                    else None
                ),
                context_fingerprint="",
                priority=request.priority,
                actor_id=request.actor_id,
                metadata={
                    "source": "agent_spawn",
                    "agent_graph_parent": parent_id or "",
                    "agent_graph_agent_id": agent_id,
                    "skills": list(skills),
                    "objective_compacted": objective_compacted,
                    "objective_original_chars": objective_original_chars,
                    **request_metadata,
                    **spawn_metadata,
                    **({"suggested_profiles": suggested_profiles} if suggested_profiles else {}),
                    "scope_snapshot_id": request.scope_snapshot_id,
                    "risk_mode": request.risk_mode,
                    "inherit_context": request.inherit_context,
                    "agent_spawned_by": parent_id or "operator",
                    # 2.4: every spawned child gets its own evidence namespace so
                    # concurrent subagents never collide and the parent can
                    # validate the refs a child hands back at agent_finish.
                    "evidence_namespace": f"subagent:{agent_id}",
                    **(
                        {"subagent_result_schema": profile_overrides["result_schema"]}
                        if profile_overrides.get("result_schema")
                        else {}
                    ),
                },
            ),
        )
        created_event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_runtime.task_created",
            actor=request.actor_id,
            run_id=task.host_run_id,
            mission_id=task.mission_id or None,
            conversation_id=task.conversation_id or None,
            graph_run_id=task.graph_run_id or None,
            payload={
                "task": task.model_dump(mode="json"),
                "runtime_plan_id": f"agent_graph_spawn_{agent_id}",
                "source": "agent_spawn",
            },
        )
        registered_event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_graph.registered",
            actor=request.actor_id,
            run_id=task.host_run_id,
            mission_id=task.mission_id or None,
            conversation_id=task.conversation_id or None,
            graph_run_id=task.graph_run_id or None,
            payload={
                "agent_id": agent_id,
                "parent_id": parent_id or "",
                "name": name,
                "role": task.agent_role,
                "worker_kind": task.worker_kind,
                "task_id": task.task_id,
                "skills": list(skills),
                "objective": task_objective,
                "scope_snapshot_id": request.scope_snapshot_id,
                "risk_mode": request.risk_mode,
                "status": "running",
                "metadata": {
                    "source": "agent_spawn",
                    "inherit_context": request.inherit_context,
                    "priority": request.priority,
                    "actor_id": request.actor_id,
                    "evidence_namespace": f"subagent:{agent_id}",
                    **request_metadata,
                    **spawn_metadata,
                    **({"suggested_profiles": suggested_profiles} if suggested_profiles else {}),
                },
            },
        )
        return AgentGraphMutationResponse(
            engagement_id=engagement_id,
            event_ids=(
                *(event.event_id for event in parent_registration_events),
                created_event.event_id,
                registered_event.event_id,
            ),
            result={
                "agent_id": agent_id,
                "task_id": task.task_id,
                "name": request.name,
                "parent_id": parent_id or "",
                "status": "running",
                **({"suggested_profiles": suggested_profiles} if suggested_profiles else {}),
            },
            snapshot=_agent_graph_snapshot_for_web(
                active_store,
                engagement_id,
            ),
        )
    @app.post(
        "/engagements/{engagement_id}/agent-graph/agents/{agent_id}:message",
        response_model=AgentGraphMutationResponse,
    )
    def deliver_engagement_agent_graph_message(
        engagement_id: str,
        agent_id: str,
        request: AgentGraphMessageRequest,
    ) -> AgentGraphMutationResponse:
        active_store.get_engagement(engagement_id)
        graph = _agent_graph_snapshot_for_web(active_store, engagement_id)
        target = next((agent for agent in graph.agents if agent.agent_id == agent_id), None)
        if target is None:
            raise ContractViolation(f"unknown target agent {agent_id}")
        if request.target_agent_id and request.target_agent_id != agent_id:
            raise ContractViolation("target_agent_id must match the endpoint agent_id")
        message_id = new_message_id()
        delivered_event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_graph.message_delivered",
            actor=request.actor_id,
            run_id="",
            mission_id=None,
            conversation_id=_task_conversation_id_for_agent(engagement_id, target.task_id or target.agent_id),
            graph_run_id=None,
            payload={
                "message_id": message_id,
                "target_agent_id": target.agent_id,
                "from_agent_id": request.from_agent_id,
                "message_type": request.message_type,
                "priority": request.priority,
                "content": request.message,
            },
        )
        target_task = next(
            (
                item
                for item in current_engagement_agent_runtime(engagement_id).tasks
                if item.task_id == (target.task_id or target.agent_id)
            ),
            None,
        )
        if target_task is not None:
            _deliver_host_target_subagent_message(
                active_store,
                engagement_id=engagement_id,
                parent_task=target_task,
                message={
                    "agent_id": request.from_agent_id,
                    "message": request.message,
                    "message_type": request.message_type,
                    "status": "",
                    "result": {},
                    "evidence_refs": [],
                },
            )
        wake_events = _deliver_agent_inbox(
            engagement_id=engagement_id,
            agent_id=target.agent_id,
            task_id=target.task_id or target.agent_id,
            pending_messages=target.pending_message_count + 1,
            inbox_text=_agent_inbox_text(graph, target.agent_id, message_id, request.from_agent_id, request.message_type, request.message),
            message_ids=(
                *(
                    message.message_id
                    for message in graph.messages
                    if message.target_agent_id == target.agent_id
                    and message.consumed_at is None
                ),
                message_id,
            ),
            actor_id=request.actor_id,
        )
        return AgentGraphMutationResponse(
            engagement_id=engagement_id,
            event_ids=tuple(event.event_id for event in (delivered_event, *wake_events)),
            result={
                "message_id": message_id,
                "target_agent_id": target.agent_id,
                "from_agent_id": request.from_agent_id,
                "delivery_status": "delivered",
                "woke_parked_agent": bool(wake_events),
            },
            snapshot=_agent_graph_snapshot_for_web(
                active_store,
                engagement_id,
            ),
        )
    @app.post("/engagements/{engagement_id}/agent-graph/agents/{agent_id}:ack")
    def ack_engagement_agent_graph_messages(
        engagement_id: str,
        agent_id: str,
        request: AgentGraphAckRequest,
    ) -> dict[str, object]:
        active_store.get_engagement(engagement_id)
        graph = _agent_graph_snapshot_for_web(active_store, engagement_id)
        agent = next((item for item in graph.agents if item.agent_id == agent_id), None)
        if agent is None:
            raise ContractViolation(f"unknown agent {agent_id}")
        requested = set(request.message_ids)
        acked: list[str] = []
        events: list[AgentEvent] = []
        for message in graph.messages:
            if (
                message.message_id in requested
                and message.target_agent_id == agent_id
                and message.consumed_at is None
            ):
                events.append(
                    emit_control_plane_event(active_store,
                        engagement_id,
                        event_type="agent_graph.message_consumed",
                        actor=request.actor_id,
                        run_id="",
                        payload={
                            "message_id": message.message_id,
                            "target_agent_id": agent_id,
                        },
                    )
                )
                acked.append(message.message_id)
        return {
            "engagement_id": engagement_id,
            "agent_id": agent_id,
            "acked_message_ids": acked,
            "event_ids": [event.event_id for event in events],
        }
    @app.post(
        "/engagements/{engagement_id}/agent-graph/agents/{agent_id}:wait",
        response_model=AgentGraphMutationResponse,
    )
    def wait_engagement_agent_graph_agent(
        engagement_id: str,
        agent_id: str,
        request: AgentGraphWaitRequest,
    ) -> AgentGraphMutationResponse:
        active_store.get_engagement(engagement_id)
        graph = _agent_graph_snapshot_for_web(active_store, engagement_id)
        agent = next((item for item in graph.agents if item.agent_id == agent_id), None)
        if agent is None:
            raise ContractViolation(f"unknown agent {agent_id}")
        task = next(
            (
                item
                for item in current_engagement_agent_runtime(engagement_id).tasks
                if item.task_id == (agent.task_id or agent.agent_id)
            ),
            None,
        )
        pending_messages = tuple(
            message
            for message in graph.messages
            if message.target_agent_id == agent_id and message.consumed_at is None
        )
        events: list[AgentEvent] = []
        wait_outcome = "timeout"
        if pending_messages:
            wait_outcome = "message_arrived"
            for message in pending_messages:
                events.append(
                    emit_control_plane_event(active_store,
                        engagement_id,
                        event_type="agent_graph.message_consumed",
                        actor=request.actor_id,
                        run_id="",
                        payload={
                            "message_id": message.message_id,
                            "target_agent_id": agent_id,
                        },
                    )
                )
            if task is not None and task.status == "waiting_agent":
                # Messages are consumed and returned directly to the running
                # model turn; only a task that is somehow already parked needs
                # waking (no extra interrupt for the normal running case).
                events.extend(
                    _deliver_agent_inbox(
                        engagement_id=engagement_id,
                        agent_id=agent_id,
                        task_id=agent.task_id or agent.agent_id,
                        pending_messages=0,
                        inbox_text="",
                        actor_id=request.actor_id,
                    )
                )
        else:
            wait_outcome = "waiting"
            if task is not None and task.status != "waiting_agent":
                events.append(
                    emit_control_plane_event(active_store,
                        engagement_id,
                        event_type="agent_runtime.task_updated",
                        actor=request.actor_id,
                        run_id=task.host_run_id,
                        payload={
                            "task_id": task.task_id,
                            "update": {
                                "status": "waiting_agent",
                                "next_action": "agent_parked_waiting_for_messages",
                                "blockers": [],
                                "evidence_refs": [],
                                "summary": str(request.reason or "Agent parked waiting for messages."),
                                "metadata": {
                                    "agent_wait_state": "parked",
                                    "agent_wait_reason": str(request.reason or ""),
                                    "agent_wait_timeout_seconds": request.timeout_seconds,
                                    "agent_pending_messages": 0,
                                    "agent_inbox_messages": [],
                                },
                            },
                        },
                    )
                )
        return AgentGraphMutationResponse(
            engagement_id=engagement_id,
            event_ids=tuple(event.event_id for event in events),
            result={
                "agent_id": agent_id,
                "wait_outcome": wait_outcome,
                "pending_messages": [
                    {
                        "message_id": message.message_id,
                        "from_agent_id": message.from_agent_id,
                        "message_type": message.message_type,
                        "priority": message.priority,
                        "content": message.content,
                    }
                    for message in pending_messages
                ],
                "reason": request.reason,
            },
            snapshot=_agent_graph_snapshot_for_web(
                active_store,
                engagement_id,
            ),
        )
    @app.post(
        "/engagements/{engagement_id}/agent-graph/agents/{agent_id}:finish",
        response_model=AgentGraphMutationResponse,
    )
    def finish_engagement_agent_graph_agent(
        engagement_id: str,
        agent_id: str,
        request: AgentGraphFinishRequest,
    ) -> AgentGraphMutationResponse:
        active_store.get_engagement(engagement_id)
        graph = _agent_graph_snapshot_for_web(active_store, engagement_id)
        agent = next((item for item in graph.agents if item.agent_id == agent_id), None)
        if agent is None:
            raise ContractViolation(f"unknown agent {agent_id}")
        if agent.parent_id is None and request.report_to_parent:
            raise ContractViolation("root agents cannot report to a parent; finish the task normally")
        # 2.2 structured completion contract: if the spawning profile defined a
        # result_schema, validate the finish payload before accepting it.
        agent_task = next(
            (
                item
                for item in current_engagement_agent_runtime(engagement_id).tasks
                if item.task_id == agent.task_id
            ),
            None,
        )
        result_schema = (agent_task.metadata or {}).get("subagent_result_schema") if agent_task is not None else None
        if isinstance(result_schema, dict) and result_schema:
            contract_errors = _validate_subagent_result_contract(
                result_schema,
                result_summary=request.result_summary,
                findings=request.findings,
                final_recommendations=request.final_recommendations,
                evidence_refs=request.evidence_refs,
            )
            if contract_errors:
                raise StarletteHTTPException(
                    status_code=422,
                    detail={
                        "contract_errors": contract_errors,
                        "agent_id": agent.agent_id,
                        "message": "Subagent completion does not satisfy the profile result contract; fix the payload and retry.",
                    },
                )
        # 2.4: evidence refs handed back must live in the child's own evidence
        # namespace (set at spawn), so one subagent can never inject another
        # agent's refs into the parent's accepted evidence set.
        evidence_namespace = str((agent_task.metadata or {}).get("evidence_namespace") or "") if agent_task is not None else ""
        evidence_refs = tuple(
            str(ref)[len("ev_tool_"):]
            if str(ref).startswith("ev_tool_subagent:")
            else str(ref)
            for ref in request.evidence_refs
        )
        if evidence_refs:
            if not evidence_namespace:
                raise StarletteHTTPException(
                    status_code=422,
                    detail={
                        "agent_id": agent.agent_id,
                        "message": "This agent has no evidence namespace; agent_finish cannot hand over evidence_refs.",
                    },
                )
            invalid_refs = [
                ref
                for ref in evidence_refs
                if not str(ref).startswith(f"{evidence_namespace}:")
            ]
            if invalid_refs:
                raise StarletteHTTPException(
                    status_code=422,
                    detail={
                        "agent_id": agent.agent_id,
                        "evidence_namespace": evidence_namespace,
                        "invalid_refs": invalid_refs[:16],
                        "message": "agent_finish evidence_refs must stay inside the child evidence namespace.",
                    },
                )
        completion_message_id = new_message_id()
        completion_event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_graph.completed",
            actor=request.actor_id,
            run_id="",
            mission_id=None,
            conversation_id=_task_conversation_id_for_agent(engagement_id, agent.task_id or agent.agent_id),
            graph_run_id=None,
            payload={
                "agent_id": agent.agent_id,
                "task_id": agent.task_id or agent.agent_id,
                "message_id": completion_message_id,
                "success": request.success,
                "result_summary": request.result_summary,
                "findings": list(request.findings),
                "final_recommendations": list(request.final_recommendations),
                "report_to_parent": request.report_to_parent,
                "evidence_refs": list(evidence_refs),
                "accept_evidence": request.accept_evidence,
            },
        )
        events: list[AgentEvent] = [completion_event]
        if request.report_to_parent and agent.parent_id:
            parent = next((item for item in graph.agents if item.agent_id == agent.parent_id), None)
            if parent is not None:
                parent_task = next(
                    (
                        item
                        for item in current_engagement_agent_runtime(engagement_id).tasks
                        if item.task_id == (parent.task_id or parent.agent_id)
                    ),
                    None,
                )
                if parent_task is not None:
                    _deliver_host_target_subagent_message(
                        active_store,
                        engagement_id=engagement_id,
                        parent_task=parent_task,
                        message={
                            "agent_id": agent.agent_id,
                            "status": "completed" if request.success else "failed",
                            "message": request.result_summary,
                            "result": {
                                "success": request.success,
                                "summary": request.result_summary,
                                "findings": list(request.findings),
                                "recommendations": list(
                                    request.final_recommendations
                                ),
                            },
                            "evidence_refs": (
                                list(evidence_refs)
                                if request.accept_evidence
                                else []
                            ),
                            "reported_evidence_refs": list(evidence_refs),
                        },
                    )
                report_lines = [
                    f"== Completion report from {agent.name} ({agent.agent_id}) ==",
                    f"Status: {'SUCCESS' if request.success else 'FAILED'}",
                    "",
                    "Summary:",
                    request.result_summary,
                ]
                if request.findings:
                    report_lines.append("")
                    report_lines.append("Findings:")
                    report_lines.extend(f"- {item}" for item in request.findings)
                if request.final_recommendations:
                    report_lines.append("")
                    report_lines.append("Recommendations:")
                    report_lines.extend(f"- {item}" for item in request.final_recommendations)
                if evidence_refs:
                    report_lines.append("")
                    report_lines.append("Evidence refs (child namespace):")
                    report_lines.extend(f"- {item}" for item in evidence_refs)
                    if request.accept_evidence:
                        report_lines.append("")
                        report_lines.append(
                            "These refs were accepted into the parent's agent_child_evidence_refs "
                            "ledger under this child's id; cite them directly in your report."
                        )
                if not request.success:
                    report_lines.append("")
                    report_lines.append(
                        "System suggestion: options are (a) retry with adjusted parameters/hypothesis, "
                        "(b) fork this child as a new branch, or (c) redistribute the subtask to another "
                        "specialist. Review the failure before repeating identical work."
                    )
                # The agent_graph.completed projection already delivers exactly
                # one completion message to the parent's inbox; writing another
                # message_delivered here duplicated the report and inflated the
                # pending counter.  Only wake/queue the parent inbox here.
                events.extend(
                    _deliver_agent_inbox(
                        engagement_id=engagement_id,
                        agent_id=parent.agent_id,
                        task_id=parent.task_id or parent.agent_id,
                        pending_messages=parent.pending_message_count + 1,
                        inbox_text=_agent_inbox_text(
                            graph,
                            parent.agent_id,
                            completion_message_id,
                            agent.agent_id,
                            "completion",
                            "\n".join(report_lines),
                        ),
                        message_ids=(
                            *(
                                message.message_id
                                for message in graph.messages
                                if message.target_agent_id == parent.agent_id
                                and message.consumed_at is None
                            ),
                            completion_message_id,
                        ),
                        actor_id=request.actor_id,
                    )
                )
                # 2.4: accept the child's evidence into the parent's ledger.
                # The projection merges agent_child_evidence_append against the
                # latest parent task, so concurrent children never clobber each
                # other's accepted refs.
                if evidence_refs and request.accept_evidence:
                    parent_task = next(
                        (
                            item
                            for item in current_engagement_agent_runtime(engagement_id).tasks
                            if item.task_id == (parent.task_id or parent.agent_id)
                        ),
                        None,
                    )
                    if parent_task is not None:
                        events.append(
                            emit_control_plane_event(active_store,
                                engagement_id,
                                event_type="agent_runtime.task_updated",
                                actor=request.actor_id,
                                run_id=parent_task.host_run_id,
                                payload={
                                    "task_id": parent_task.task_id,
                                    "update": {
                                        "status": parent_task.status,
                                        "next_action": parent_task.next_action,
                                        "blockers": list(parent_task.blockers),
                                        "evidence_refs": list(parent_task.evidence_refs),
                                        "summary": str(parent_task.metadata.get("summary") or ""),
                                        "metadata": {
                                            "agent_child_evidence_append": {
                                                agent.agent_id: list(evidence_refs)
                                            },
                                        },
                                    },
                                },
                            )
                        )
                        # 2.6: first-class result acceptance audit event so the
                        # Agent timeline and consistency checks can observe
                        # which child evidence the parent accepted/merged.
                        events.append(
                            emit_control_plane_event(active_store,
                                engagement_id,
                                event_type="agent_graph.evidence_accepted",
                                actor=request.actor_id,
                                run_id=parent_task.host_run_id,
                                conversation_id=parent_task.conversation_id or None,
                                payload={
                                    "parent_agent_id": parent.agent_id,
                                    "parent_task_id": parent_task.task_id,
                                    "child_agent_id": agent.agent_id,
                                    "child_task_id": agent.task_id or agent.agent_id,
                                    "evidence_refs": list(evidence_refs),
                                    "accepted": True,
                                },
                            )
                        )
        return AgentGraphMutationResponse(
            engagement_id=engagement_id,
            event_ids=tuple(event.event_id for event in events),
            result={
                "agent_id": agent.agent_id,
                "completed": True,
                "parent_notified": request.report_to_parent and bool(agent.parent_id),
                "summary": request.result_summary,
                "findings_count": len(request.findings),
                "evidence_accepted_count": (
                    len(evidence_refs)
                    if evidence_refs and request.accept_evidence
                    else 0
                ),
            },
            snapshot=_agent_graph_snapshot_for_web(
                active_store,
                engagement_id,
            ),
        )
    @app.post(
        "/engagements/{engagement_id}/agent-graph/agents/{agent_id}:stop",
        response_model=AgentGraphMutationResponse,
    )
    def stop_engagement_agent_graph_agent(
        engagement_id: str,
        agent_id: str,
        request: AgentGraphStopRequest,
    ) -> AgentGraphMutationResponse:
        active_store.get_engagement(engagement_id)
        graph = _agent_graph_snapshot_for_web(active_store, engagement_id)
        agent = next((item for item in graph.agents if item.agent_id == agent_id), None)
        if agent is None:
            raise ContractViolation(f"unknown agent {agent_id}")
        stop_event = emit_control_plane_event(active_store,
            engagement_id,
            event_type="agent_graph.stopped",
            actor=request.actor_id,
            run_id="",
            payload={
                "agent_id": agent_id,
                "cascade": request.cascade,
                "reason": request.reason,
            },
        )
        events: list[AgentEvent] = [stop_event]
        if agent.parent_id:
            parent = next(
                (item for item in graph.agents if item.agent_id == agent.parent_id),
                None,
            )
            if parent is not None:
                parent_task = next(
                    (
                        item
                        for item in current_engagement_agent_runtime(engagement_id).tasks
                        if item.task_id == (parent.task_id or parent.agent_id)
                    ),
                    None,
                )
                if parent_task is not None:
                    _deliver_host_target_subagent_message(
                        active_store,
                        engagement_id=engagement_id,
                        parent_task=parent_task,
                        message={
                            "agent_id": agent_id,
                            "status": "stopped",
                            "message": str(request.reason or "Subagent stopped."),
                            "result": {
                                "success": False,
                                "summary": str(request.reason or ""),
                            },
                            "evidence_refs": [],
                        },
                    )
        target_ids = [agent_id]
        if request.cascade:
            target_ids = [
                item.agent_id
                for item in graph.agents
                if item.agent_id == agent_id or _agent_is_descendant(graph, agent_id, item.agent_id)
            ]
        for target_id in target_ids:
            target = next((item for item in graph.agents if item.agent_id == target_id), None)
            if target is None:
                continue
            task = next(
                (
                    item
                    for item in current_engagement_agent_runtime(engagement_id).tasks
                    if item.task_id == (target.task_id or target.agent_id)
                ),
                None,
            )
            if task is None or task.status in {"completed", "cancelled"}:
                continue
            events.append(
                emit_control_plane_event(active_store,
                    engagement_id,
                    event_type="agent_runtime.task_updated",
                    actor=request.actor_id,
                    run_id=task.host_run_id,
                    payload={
                        "task_id": task.task_id,
                        "update": {
                            "status": "cancelled",
                            "next_action": "agent_stopped_by_peer_or_operator",
                            "blockers": ["agent_stopped"],
                            "evidence_refs": [],
                            "summary": str(request.reason or "Agent subtree stopped."),
                            "metadata": {"agent_stop_reason": request.reason or "", "agent_stop_cascade": request.cascade},
                        },
                    },
                )
            )
            if task.status == "running" and task.lease is not None and task.lease.status == "active":
                signal_agent_task_interrupt(
                    engagement_id,
                    task.task_id,
                    reason="agent_stop",
                )
        return AgentGraphMutationResponse(
            engagement_id=engagement_id,
            event_ids=tuple(event.event_id for event in events),
            result={
                "agent_id": agent_id,
                "stopped": True,
                "cascade": request.cascade,
                "stopped_ids": target_ids,
            },
            snapshot=_agent_graph_snapshot_for_web(
                active_store,
                engagement_id,
            ),
        )
