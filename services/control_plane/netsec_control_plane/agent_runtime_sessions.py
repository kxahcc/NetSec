from __future__ import annotations

import hashlib
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from netsec_v2_contracts import AgentEvent

from .agent_runtime_context import (
    _dedupe,
    _dump,
    _field,
    _int,
    context_overflow_state,
)
from .agent_runtime_models import (
    AgentRuntimeContextWindow,
    AgentRuntimeSession,
    AgentRuntimeSessionStatus,
    AgentRuntimeTask,
)
from .mission_identity import graph_run_id_for, mission_id_for, runtime_conversation_id


_PROCESS_STARTED_AT = datetime.now(timezone.utc)


_PROCESS_STARTED_MONOTONIC = time.monotonic()


def _current_utc_time() -> datetime:
    """Return a wall clock bounded by this process's monotonic elapsed time."""

    runtime_module = sys.modules.get("netsec_control_plane.agent_runtime")
    started_at = getattr(runtime_module, "_PROCESS_STARTED_AT", _PROCESS_STARTED_AT)
    started_monotonic = getattr(
        runtime_module,
        "_PROCESS_STARTED_MONOTONIC",
        _PROCESS_STARTED_MONOTONIC,
    )
    now = datetime.now(timezone.utc)
    wall_elapsed = (now - started_at).total_seconds()
    monotonic_elapsed = time.monotonic() - started_monotonic
    if abs(wall_elapsed - monotonic_elapsed) > 60:
        return started_at + timedelta(seconds=max(0.0, monotonic_elapsed))
    return now


_CONTEXT_FINGERPRINT_SECTION_FIELDS = (
    "section_id",
    "priority",
    "retained",
    "refs",
)


def role_scoped_context_window(
    window: AgentRuntimeContextWindow, role_profile: Any
) -> AgentRuntimeContextWindow:
    """Re-report a shared window under the role's own ceiling.

    The snapshot builds one window and hands the same object to every session,
    so each role displayed the supervisor's ceiling (and, before the role
    profile object was read properly, the 32000 historical default).  Only the
    ceiling and the derived overflow state are role-specific; the assembled
    sections stay shared, which is why this is a copy and not a rebuild.
    """

    max_context_tokens = _int(_field(role_profile, "max_context_tokens"), default=0)
    if max_context_tokens <= 0 or max_context_tokens == window.max_context_tokens:
        return window
    return window.model_copy(
        update={
            "max_context_tokens": max_context_tokens,
            "overflow_state": context_overflow_state(
                retained_tokens=window.retained_tokens,
                max_context_tokens=max_context_tokens,
            ),
        }
    )


def _sessions_from_tasks(
    *,
    engagement_id: str,
    tasks: tuple[AgentRuntimeTask, ...],
    host_runs: tuple[Any, ...],
    events: tuple[AgentEvent, ...],
    role_profiles: tuple[Any, ...],
    context_window: AgentRuntimeContextWindow,
) -> tuple[AgentRuntimeSession, ...]:
    by_session: dict[str, list[AgentRuntimeTask]] = {}
    for task in tasks:
        by_session.setdefault(task.session_id or _session_id(engagement_id, task.agent_role, task.host_run_id), []).append(task)
    sessions: list[AgentRuntimeSession] = []
    pool_paused = _engagement_worker_pool_paused(events)
    for session_id, session_tasks in sorted(by_session.items()):
        root_task = sorted(session_tasks, key=lambda task: (task.parent_task_id is not None, -task.priority, task.created_at))[0]
        conversation_id = root_task.conversation_id or session_id
        mission_id = root_task.mission_id or mission_id_for(
            engagement_id,
            host_run_id=root_task.host_run_id,
        )
        graph_run_id = root_task.graph_run_id or graph_run_id_for(
            root_task.conversation_id or session_id,
            root_task.branch_id,
        )
        session_events = tuple(
            event
            for event in events
            if event.conversation_id == conversation_id
            or event.graph_run_id == graph_run_id
            or (
                event.mission_id == mission_id
                and event.conversation_id is None
                and event.graph_run_id is None
            )
            or (
                root_task.host_run_id
                and event.run_id == root_task.host_run_id
                and event.conversation_id is None
                and event.graph_run_id is None
            )
            or (
                not event.conversation_id
                and not event.mission_id
                and not event.graph_run_id
                and str(event.payload.get("session_id") or "") == session_id
            )
        )
        evidence_refs = _evidence_refs_from_events(session_events)
        checkpoint_refs = _checkpoint_refs_from_events(session_events)
        role_profile = _role_profile(role_profiles, root_task.agent_role)
        session_context_window = role_scoped_context_window(context_window, role_profile)
        retry_superseded_task_ids = {
            task.source_task_id
            for task in session_tasks
            if task.source_task_id
            and str(task.metadata.get("branch_mode") or "").strip().lower() == "retry"
        }
        effective_tasks = tuple(task for task in session_tasks if task.task_id not in retry_superseded_task_ids)
        statuses = {task.status for task in (effective_tasks or session_tasks)}
        session_paused = _session_is_explicitly_paused(events, session_id)
        host_run = next((r for r in host_runs if str(r.run_id) == str(root_task.host_run_id)), None) if root_task.host_run_id else None
        host_run_status = (
            str(getattr(getattr(host_run, "status", None), "value", "")) if host_run is not None else ""
        )
        host_run_paused = host_run_status == "paused"
        # Terminal state wins over any pause intent.  A session whose tasks are
        # all finished must never be projected as "paused" just because an
        # operator pause (or a budget-gate pool pause) was the latest control
        # event: completed baselines were showing up as paused in the task
        # centre and the conversation view long after their Host run
        # succeeded.
        terminal_statuses = {"completed", "cancelled"}
        terminal_tasks = bool(statuses) and statuses <= terminal_statuses
        # "Planned" leftover tasks are never-claimed materialisations; they are
        # not work in flight, so they must not keep a finished session looking
        # pausable.  Anything genuinely actionable (running/ready/deferred/
        # blocked/waiting_*) still falls through to the pause projection.
        settled = bool(statuses) and statuses <= {"completed", "cancelled", "planned"}
        # Once the engagement has a successful Host run, leftover *ready* lane
        # materialisations are historical noise: the daemon never claims them
        # again (the project is structurally finished), so they must not keep a
        # finished baseline projected as paused.  A task that is actually
        # running still wins, and engagements whose Host run never succeeded
        # are unaffected.
        engagement_completed = any(
            str(getattr(getattr(run, "status", None), "value", "")) == "succeeded"
            for run in host_runs
        )
        if host_run_status == "cancelled":
            status: AgentRuntimeSessionStatus = "cancelled"
        elif host_run_status == "budget_exhausted":
            status = "budget_exhausted"
        elif host_run_status == "failed" or (
            statuses and statuses <= (terminal_statuses | {"failed"}) and "failed" in statuses
        ):
            status = "failed"
        elif (
            host_run_status in {"succeeded", "completed"}
            or terminal_tasks
            or settled
            or (
                engagement_completed
                and "running" not in statuses
                and "failed" not in statuses
            )
        ):
            status = "completed"
        elif session_paused or host_run_paused or pool_paused:
            status = "paused"
        elif "running" in statuses or "ready" in statuses:
            status = "active"
        elif "waiting_user" in statuses or "waiting_agent" in statuses:
            status = "paused"
        elif "deferred" in statuses or "blocked" in statuses:
            # deferred/blocked are transient auto-resolvable worker states,
            # not an operator pause; keep the session "active" so the mission
            # does not flicker to "paused" while workers are still advancing.
            status = "active"
        else:
            status = "planned"
        session_created_at = _session_began_at(
            session_events=session_events, session_tasks=session_tasks
        )
        session_updated_at = max(
            [task.updated_at for task in session_tasks] + [session_created_at]
        )
        sessions.append(
            AgentRuntimeSession(
                session_id=session_id,
                engagement_id=engagement_id,
                mission_id=mission_id,
                conversation_id=conversation_id,
                graph_run_id=graph_run_id,
                parent_mission_id=root_task.parent_mission_id,
                agent_role=root_task.agent_role,
                status=status,
                session_kind=_session_kind_for_task(root_task),
                operator_visible=_session_kind_for_task(root_task)
                in {"recon", "target"},
                root_task_id=root_task.task_id,
                host_run_id=root_task.host_run_id,
                model_route=_model_route(role_profile),
                context_fingerprint=root_task.context_fingerprint
                or _context_hash(session_context_window),
                context_window=session_context_window,
                conversation_turn_count=sum(1 for event in session_events if _is_conversation_event(event)),
                event_count=len(session_events),
                checkpoint_refs=checkpoint_refs,
                evidence_refs=evidence_refs,
                budget=_budget(role_profile),
                created_at=session_created_at,
                updated_at=session_updated_at,
            )
        )
    return tuple(sessions)


def _session_began_at(
    *,
    session_events: tuple[AgentEvent, ...],
    session_tasks: tuple[AgentRuntimeTask, ...],
) -> datetime:
    """When this lane began, read from what was recorded.

    ``min(task.created_at)`` is not that reading.  A lane's root task can be
    *derived* at read time (``derived.supervisor.root…``), so the earliest stamp
    the session could see was the instant somebody looked.  Measured on the fifth
    acceptance run: the supervisor lane reported "created 15:53" while its first
    recorded event was 11:51 — four hours earlier, and later than the Host
    session it precedes, so the two stages were ordered backwards wherever the
    console sorts by creation time.

    The lane's own events are the recorded facts, so they decide; a task only
    answers when the lane recorded none.
    """

    stamps = [event.created_at for event in session_events if event.created_at]
    if not stamps:
        stamps = [task.created_at for task in session_tasks if task.created_at]
    if not stamps:
        return _current_utc_time()
    return min(stamps)


def _session_is_explicitly_paused(events: tuple[AgentEvent, ...], session_id: str) -> bool:
    """Return the durable operator pause intent for one runtime session.

    A running tool is allowed to finish safely, but the scheduler must not
    claim another task until a later session_continued event clears the pause.
    """

    controls = tuple(
        event
        for event in events
        if event.event_type in {"agent_runtime.session_paused", "agent_runtime.session_continued"}
        and str(event.payload.get("session_id") or "") == session_id
    )
    if not controls:
        return False
    # Control events are state transitions in an append-only ledger.  Mixed
    # UTC/local timestamps must not make an older pause win over a newer resume.
    latest = controls[-1]
    return latest.event_type == "agent_runtime.session_paused"


def _engagement_worker_pool_paused(events: tuple[AgentEvent, ...]) -> bool:
    """Return whether the engagement worker pool is currently paused.

    A budget-gate pause writes ``agent_runtime.worker_pool_configured`` with
    ``policy.paused=true`` but does not emit a per-session pause event, so the
    session projection must consult the pool policy directly.  Otherwise the
    Supervisor/Stage1 sessions stay ``active`` (their tasks remain ready/running)
    while the daemon refuses to claim them, and the UI shows "ready, waiting to
    start" for a paused engagement.
    """
    controls = tuple(
        event for event in events if event.event_type == "agent_runtime.worker_pool_configured"
    )
    if not controls:
        return False
    # Ledger order is authoritative for worker-pool policy; a bad legacy
    # timestamp must not resurrect an old pause after a newer resume.
    latest = controls[-1]
    policy = latest.payload.get("policy") if isinstance(latest.payload, dict) else {}
    return bool(policy.get("paused"))


def _session_kind_for_task(
    task: AgentRuntimeTask,
) -> Literal["recon", "target", "support", "maintenance"]:
    if task.execution_class == "maintenance":
        return "maintenance"
    if task.host_run_id and task.agent_role == "host_pentest":
        return "target"
    if task.agent_role == "supervisor" and not task.host_run_id:
        # The Stage-1 supervisor *is* the Recon lane. Treating it as a support
        # session hid the product conversation whenever no delegated Recon
        # worker had been materialized yet, leaving the control plane unable to
        # fork or continue the very graph checkpoint it had just created.
        return "recon"
    if task.agent_role == "web_asset_intelligence" or task.worker_kind in {
        "passive_recon",
        "dns_ownership",
        "web_surface",
        "technology_waf",
        "attack_correlator",
        "safe_validation",
    }:
        return "recon"
    return "support"


def _role_profile(role_profiles: tuple[Any, ...], role: str) -> Any | None:
    for profile in role_profiles:
        if str(_field(profile, "role") or "") == role:
            return profile
    return None


def _budget(role_profile: Any | None) -> dict[str, Any]:
    profile = _dump(role_profile)
    return {
        "max_context_tokens": profile.get("max_context_tokens"),
        "max_output_tokens": profile.get("max_output_tokens"),
        "per_run_token_budget": profile.get("per_run_token_budget"),
        "max_tool_calls": profile.get("max_tool_calls"),
        "selected_route": profile.get("selected_route"),
    }


def _model_route(role_profile: Any | None) -> str:
    profile = _dump(role_profile)
    provider = str(profile.get("provider") or "unknown")
    model = str(profile.get("model") or "unknown")
    route = str(profile.get("selected_route") or "primary")
    return f"{provider}/{model}:{route}"


def _evidence_refs_from_events(events: tuple[AgentEvent, ...]) -> tuple[str, ...]:
    refs: list[str] = []

    def _collect(value: Any) -> None:
        if isinstance(value, dict):
            evidence_id = value.get("evidence_id")
            if evidence_id:
                refs.append(str(evidence_id))
            for nested in value.values():
                _collect(nested)
            return
        if isinstance(value, (list, tuple)):
            for nested in value:
                _collect(nested)

    for event in events:
        for evidence in event.evidence_refs:
            refs.append(evidence.evidence_id)
        payload = event.payload if isinstance(event.payload, dict) else {}
        # Host target loops keep their proof records in nested tool-result and
        # judge envelopes rather than a top-level evidence_refs list.  Counting
        # only the top-level field left a completed Host run showing the 15
        # reconnaissance refs instead of its full 38 evidence records.
        _collect(payload)
        payload_refs = payload.get("evidence_refs") or ()
        for item in payload_refs or ():
            if isinstance(item, dict) and item.get("evidence_id"):
                refs.append(str(item["evidence_id"]))
            elif isinstance(item, str):
                refs.append(item)
    return tuple(_dedupe(refs)[:64])


def _checkpoint_refs_from_events(events: tuple[AgentEvent, ...]) -> tuple[str, ...]:
    refs: list[str] = []
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        for key in ("checkpoint_path", "latest_checkpoint", "checkpoint"):
            value = payload.get(key)
            if value:
                refs.append(str(value))
    return tuple(_dedupe(refs)[:32])


def _is_conversation_event(event: AgentEvent) -> bool:
    return event.event_type.startswith("operator.") or event.event_type in {
        "operator_intake.planned",
        "operator_intake.committed",
        "llm_turn",
        "agent_message",
        "tool_feedback",
    }


def _session_id(engagement_id: str, role: str, host_run_id: str | None) -> str:
    return runtime_conversation_id(engagement_id, role, host_run_id)


def _context_hash(window: AgentRuntimeContextWindow) -> str:
    """Hash the explicit context-identity whitelist, never presentation fields."""

    encoded = json.dumps(
        {
            "schema_version": window.schema_version,
            "strategy": window.strategy,
            "sections": [
                {
                    field: (
                        list(section.refs)
                        if field == "refs"
                        else getattr(section, field)
                    )
                    for field in _CONTEXT_FINGERPRINT_SECTION_FIELDS
                }
                for section in window.sections
            ],
        },
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


__all__ = [
    "_CONTEXT_FINGERPRINT_SECTION_FIELDS",
    "_PROCESS_STARTED_AT",
    "_PROCESS_STARTED_MONOTONIC",
    "_budget",
    "_checkpoint_refs_from_events",
    "_context_hash",
    "_current_utc_time",
    "_engagement_worker_pool_paused",
    "_evidence_refs_from_events",
    "_is_conversation_event",
    "_model_route",
    "_role_profile",
    "_session_began_at",
    "_session_id",
    "_session_is_explicitly_paused",
    "_session_kind_for_task",
    "_sessions_from_tasks",
    "role_scoped_context_window",
]
