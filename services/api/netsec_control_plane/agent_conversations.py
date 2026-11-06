from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import AgentEvent

from .agent_runtime import AgentRuntimeSession, AgentRuntimeSnapshot, AgentRuntimeTask
from .mission_identity import mission_id_for
from .stage_labels import stage_title as _stage_title


def _conversation_status_for_host_run(run_status: str) -> str:
    settled = str(run_status or "").strip().lower()
    return {
        "succeeded": "completed",
        "budget_exhausted": "budget_exhausted",
        "cancelled": "cancelled",
        "failed": "failed",
    }.get(settled, settled)


class AgentConversationSummary(BaseModel):
    """User-facing projection of a long-running Agent conversation.

    Internal worker sessions remain available in diagnostics. Product
    conversations expose the Stage 1 supervisor mission, explicit forks and
    one isolated Stage 2 Host mission for every approved Host target.
    """

    model_config = ConfigDict(extra="forbid")

    conversation_id: str
    engagement_id: str
    mission_id: str
    mission_type: str
    parent_mission_id: str = ""
    session_id: str
    root_task_id: str
    host_run_id: str = ""
    graph_run_id: str = ""
    conversation_type: str = "primary"
    title: str
    summary: str = ""
    status: str
    current_phase: str
    is_branch: bool = False
    branch_id: str = ""
    source_session_id: str = ""
    source_task_id: str = ""
    report_ready: bool = False
    report_id: str | None = None
    report_status: Literal["draft", "in_review", "final"] | None = None
    report_revision: int = Field(default=0, ge=0)
    pending_action_count: int = Field(default=0, ge=0)
    evidence_count: int = Field(default=0, ge=0)
    archived: bool = False
    created_at: datetime
    updated_at: datetime


class AgentConversationListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    conversations: tuple[AgentConversationSummary, ...] = Field(default_factory=tuple)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AgentRuntimeSessionArchiveResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    session_id: str
    archived: bool
    event: AgentEvent
    snapshot: AgentRuntimeSnapshot


def _renamed_conversation_titles(events: tuple[AgentEvent, ...]) -> dict[str, str]:
    """Operator-renamed conversation titles from ``conversation.renamed`` events."""
    titles: dict[str, str] = {}
    for event in events:
        if event.event_type != "conversation.renamed":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        conversation_id = str(payload.get("conversation_id") or "").strip()
        title = str(payload.get("title") or "").strip()
        if conversation_id and title:
            titles[conversation_id] = title
    return titles


def build_agent_conversation_summaries(
    *,
    engagement: Any,
    snapshot: AgentRuntimeSnapshot,
    events: tuple[AgentEvent, ...],
    host_runs: tuple[Any, ...] = (),
    include_archived: bool = False,
) -> tuple[AgentConversationSummary, ...]:
    tasks_by_id = {task.task_id: task for task in snapshot.tasks}
    host_runs_by_id = {str(getattr(run, "run_id", "")): run for run in host_runs}
    archived_ids = set(snapshot.archived_session_ids)
    fork_sources = _fork_source_sessions(events)
    engagement_title = _engagement_title(engagement, events)
    report_ready = _report_ready(snapshot, host_runs)
    renamed_titles = _renamed_conversation_titles(events)
    conversations: list[AgentConversationSummary] = []

    for session in snapshot.sessions:
        root_task = tasks_by_id.get(session.root_task_id)
        is_branch = _is_user_branch(session, root_task, fork_sources)
        is_main = session.agent_role == "supervisor" and not is_branch
        is_host = session.agent_role == "host_pentest" and bool(session.host_run_id)
        if not (is_main or is_branch or is_host):
            continue
        archived = session.session_id in archived_ids
        if archived and not include_archived:
            continue

        source_session_id = fork_sources.get(session.session_id) or str(
            (root_task.metadata if root_task else {}).get("source_session_id") or ""
        )
        source_task_id = str(root_task.source_task_id or "") if root_task else ""
        session_tasks = tuple(task for task in snapshot.tasks if task.session_id == session.session_id)
        # A user-initiated pause is a session control state, not a new Human
        # Gate.  Keep it visually distinct from actions that actually require
        # an operator decision.
        pending_action_count = (
            0
            if session.status == "paused"
            else sum(1 for task in session_tasks if task.status in {"waiting_user", "blocked"} or bool(task.blockers))
        )
        host_run_id = str(session.host_run_id or (root_task.host_run_id if root_task else "") or "")
        mission_type = "host_pentest" if host_run_id else "web_asset"
        mission_id = mission_id_for(engagement.engagement_id, host_run_id=host_run_id or None)
        parent_mission_id = (
            mission_id_for(engagement.engagement_id)
            if mission_type == "host_pentest"
            else ""
        )
        title = _conversation_title(
            engagement_title=engagement_title,
            root_task=root_task,
            is_branch=is_branch,
            host_run=host_runs_by_id.get(host_run_id),
        )
        title = renamed_titles.get(session.session_id, title)
        summary = _conversation_summary(root_task, snapshot.current_phase)
        # Single projection (see host_phase): the conversation must report where
        # the Host run actually is.  Previously the phase came from whatever phase
        # the root task happened to carry, and the status straight from the runtime
        # session -- so a run whose validation nodes had completed could still
        # render host_context_bootstrap (or "running") on one surface while the
        # task centre showed "paused" on another.
        conversation_phase = root_task.phase if root_task and root_task.phase else snapshot.current_phase
        conversation_status = (
            session.status
            if session.status == "paused"
            else ("waiting_user" if pending_action_count else session.status)
        )
        host_run = host_runs_by_id.get(host_run_id)
        if host_run is not None:
            from .app_helpers import _host_stage_latest_node_execution
            from .host_phase import project_host_run_phase

            latest_node_id, latest_node_status = _host_stage_latest_node_execution(tuple(events))
            run_status = str(getattr(host_run.status, "value", host_run.status) or "")
            conversation_phase, _phase_source = project_host_run_phase(
                run_status=run_status,
                node_tasks=(
                    ({"node_id": latest_node_id, "status": latest_node_status},)
                    if latest_node_id
                    else ()
                ),
                recorded_phase=conversation_phase,
            )
            settled = str(run_status).strip().lower()
            if settled in {"succeeded", "budget_exhausted", "cancelled", "failed"}:
                conversation_status = _conversation_status_for_host_run(settled)
        conversations.append(
            AgentConversationSummary(
                conversation_id=session.session_id,
                engagement_id=session.engagement_id,
                mission_id=mission_id,
                mission_type=mission_type,
                parent_mission_id=parent_mission_id,
                session_id=session.session_id,
                root_task_id=session.root_task_id,
                host_run_id=host_run_id,
                graph_run_id=str(
                    (root_task.metadata if root_task else {}).get("graph_run_id")
                    or (root_task.branch_id if root_task else "")
                ),
                conversation_type="branch" if is_branch else "primary",
                title=title,
                summary=summary,
                status=conversation_status,
                current_phase=conversation_phase,
                is_branch=is_branch,
                branch_id=root_task.branch_id if root_task else "",
                source_session_id=source_session_id,
                source_task_id=source_task_id,
                report_ready=report_ready or bool(session.evidence_refs),
                pending_action_count=pending_action_count,
                evidence_count=len(session.evidence_refs),
                archived=archived,
                created_at=(
                    getattr(engagement, "created_at", session.created_at)
                    if is_main
                    else session.created_at
                ),
                updated_at=(
                    events[-1].created_at
                    if is_main and events
                    else _latest_session_event_at(events, session.session_id) or session.updated_at
                ),
            )
        )

    return tuple(sorted(conversations, key=lambda item: (item.updated_at, item.created_at), reverse=True))


def build_agent_conversation_summaries_from_projection(
    *,
    projection: Any,
    include_archived: bool = False,
) -> tuple[AgentConversationSummary, ...]:
    """Build the product sidebar from the authoritative Mission projection."""

    missions_by_id = {item.mission_id: item for item in projection.missions}
    graph_runs_by_id = {item.graph_run_id: item for item in projection.graph_runs}
    result: list[AgentConversationSummary] = []
    for conversation in projection.conversations:
        if conversation.archived and not include_archived:
            continue
        mission = missions_by_id.get(conversation.mission_id)
        if mission is None:
            continue
        graph_run = graph_runs_by_id.get(conversation.active_graph_run_id or mission.active_graph_run_id or "")
        pending_count = sum(
            1
            for request in projection.action_requests
            if request.conversation_id == conversation.conversation_id
            and _enum_value(request.status) in {"proposed", "waiting_user", "failed"}
        )
        mission_type = _enum_value(mission.mission_type)
        conversation_type = _enum_value(conversation.conversation_type)
        host_run_id = str(
            (getattr(graph_run, "host_run_id", None) if graph_run is not None else "")
            or (mission.host_run_ids[0] if mission.host_run_ids else "")
            or ""
        )
        result.append(
            AgentConversationSummary(
                conversation_id=conversation.conversation_id,
                engagement_id=conversation.engagement_id,
                mission_id=conversation.mission_id,
                mission_type=mission_type,
                parent_mission_id=str(mission.parent_mission_id or ""),
                session_id=conversation.runtime_session_id or conversation.conversation_id,
                root_task_id=str(conversation.root_task_id or ""),
                host_run_id=host_run_id,
                graph_run_id=str(conversation.active_graph_run_id or mission.active_graph_run_id or ""),
                conversation_type=conversation_type,
                title=conversation.title or mission.title,
                summary=mission.objective,
                status=_enum_value(conversation.status),
                current_phase=str(getattr(graph_run, "current_node", None) or _enum_value(mission.status)),
                is_branch=conversation_type == "branch",
                branch_id=str(getattr(graph_run, "branch_id", "") or ""),
                source_session_id=str(conversation.parent_conversation_id or ""),
                source_task_id="",
                report_ready=bool(mission.report_id),
                report_id=mission.report_id,
                report_status=mission.report_status,
                report_revision=mission.report_revision,
                pending_action_count=pending_count,
                evidence_count=len(conversation.evidence_refs),
                archived=conversation.archived,
                created_at=conversation.created_at,
                updated_at=conversation.updated_at,
            )
        )
    return tuple(sorted(result, key=lambda item: (item.updated_at, item.created_at), reverse=True))


def build_agent_conversation_summaries_from_lightweight_missions(
    missions: tuple[Any, ...],
) -> tuple[AgentConversationSummary, ...]:
    """Build the cross-project navigation catalog without runtime projections.

    The global sidebar needs stable Conversation identity and enough display
    state to navigate. It does not need every branch, action request and
    runtime task from every historical project. The selected project keeps the
    authoritative engagement-scoped projection, which overlays this catalog and
    restores branches and exact pending counts for the task being viewed.
    """

    conversations = []
    for mission in missions:
        conversation_id = str(
            getattr(mission, "primary_conversation_id", "") or ""
        ).strip()
        if not conversation_id:
            continue
        status = _enum_value(getattr(mission, "status", ""))
        mission_type = _enum_value(getattr(mission, "mission_type", ""))
        host_run_ids = tuple(getattr(mission, "host_run_ids", ()) or ())
        report_id = getattr(mission, "report_id", None)
        conversations.append(
            AgentConversationSummary(
                conversation_id=conversation_id,
                engagement_id=str(getattr(mission, "engagement_id", "") or ""),
                mission_id=str(getattr(mission, "mission_id", "") or ""),
                mission_type=mission_type,
                parent_mission_id=str(
                    getattr(mission, "parent_mission_id", "") or ""
                ),
                session_id=conversation_id,
                root_task_id="",
                host_run_id=str(host_run_ids[0] if host_run_ids else ""),
                graph_run_id=str(
                    getattr(mission, "active_graph_run_id", "") or ""
                ),
                title=str(getattr(mission, "title", "") or ""),
                summary=str(getattr(mission, "objective", "") or ""),
                status=status,
                current_phase=status,
                report_ready=bool(report_id),
                report_id=report_id,
                report_status=getattr(mission, "report_status", None),
                report_revision=int(
                    getattr(mission, "report_revision", 0) or 0
                ),
                evidence_count=len(
                    tuple(getattr(mission, "evidence_refs", ()) or ())
                ),
                created_at=getattr(mission, "created_at"),
                updated_at=getattr(mission, "updated_at"),
            )
        )
    return tuple(
        sorted(
            conversations,
            key=lambda item: (item.updated_at, item.created_at),
            reverse=True,
        )
    )


def _enum_value(value: Any) -> str:
    return str(getattr(value, "value", value) or "")


def _is_user_branch(
    session: AgentRuntimeSession,
    root_task: AgentRuntimeTask | None,
    fork_sources: dict[str, str],
) -> bool:
    return bool(
        ":fork:" in session.session_id
        or session.session_id in fork_sources
        or (root_task and (root_task.branch_id or root_task.source_task_id))
    )


def _fork_source_sessions(events: tuple[AgentEvent, ...]) -> dict[str, str]:
    sources: dict[str, str] = {}
    for event in events:
        if event.event_type != "agent_runtime.session_forked":
            continue
        session_id = str(event.payload.get("session_id") or "")
        source_session_id = str(event.payload.get("source_session_id") or "")
        if session_id:
            sources[session_id] = source_session_id
    return sources


def _engagement_title(engagement: Any, events: tuple[AgentEvent, ...]) -> str:
    for event in reversed(events):
        if event.event_type != "operator_intake.committed":
            continue
        plan = event.payload.get("plan") if isinstance(event.payload.get("plan"), dict) else {}
        goal = str(plan.get("normalized_goal") or event.payload.get("operator_message") or "").strip()
        if goal:
            return goal
    scope = getattr(engagement, "scope_snapshot", None)
    roots = tuple(getattr(scope, "allowed_roots", ()) or ())
    if roots:
        return " / ".join(str(item) for item in roots[:3])
    return str(getattr(engagement, "engagement_id", "Agent conversation"))


def _conversation_title(
    *,
    engagement_title: str,
    root_task: AgentRuntimeTask | None,
    is_branch: bool,
    host_run: Any | None = None,
) -> str:
    if host_run is not None:
        handoff = getattr(host_run, "handoff", None)
        target = getattr(handoff, "target", None)
        target_label = str(
            getattr(target, "service", None)
            or getattr(target, "url", None)
            or getattr(target, "host", None)
            or getattr(target, "ip", None)
            or getattr(host_run, "run_id", "Host")
        )
        # One source for the stage prefixes (C28): this module used to build the label
        # itself, and the console built its own copy of the same proper nouns.
        base = _stage_title("host_pentest", target_label)
        return f"{base} · Fork" if is_branch else base
    if not is_branch:
        return engagement_title
    if root_task and (root_task.title or root_task.objective):
        title = str(root_task.title or root_task.objective).strip()
        title = title.removeprefix("Fork: ").strip()
        if title.lower() in {"supervisor runtime orchestration", "supervisor"}:
            return engagement_title
        return title or engagement_title
    return engagement_title


def _conversation_summary(root_task: AgentRuntimeTask | None, current_phase: str) -> str:
    if root_task:
        return str(root_task.next_action or root_task.objective or root_task.phase or current_phase).strip()
    return current_phase


def _report_ready(snapshot: AgentRuntimeSnapshot, host_runs: tuple[Any, ...]) -> bool:
    if any(session.agent_role == "supervisor" and session.status == "completed" for session in snapshot.sessions):
        return True
    if any(session.evidence_refs for session in snapshot.sessions):
        return True
    if any(task.evidence_refs for task in snapshot.tasks):
        return True
    if snapshot.current_phase in {
        "stage2_handoff",
        "host_run_start",
        "host_pentest_running",
        "host_run_review",
        "report",
    }:
        return True
    # A prepared Host run means Stage 1 results and a concrete handoff already
    # exist.  The report service can render a useful progress report at this
    # point; the UI should not hide it merely because deep testing has not yet
    # reached a terminal state.
    return bool(host_runs)


def _latest_session_event_at(events: tuple[AgentEvent, ...], session_id: str) -> datetime | None:
    for event in reversed(events):
        payload_session_id = str(event.payload.get("session_id") or "")
        source_session_id = str(event.payload.get("source_session_id") or "")
        if session_id in {payload_session_id, source_session_id}:
            return event.created_at
    return None
