from __future__ import annotations

import json

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import (
    ActionRequest,
    ActionRequestDecision,
    ActionRequestStatus,
    AgentEvent,
    AgentGraphRunRecord,
    ConversationRecord,
    ConversationType,
    GraphRunStatus,
    Mission,
    MissionStatus,
    MissionType,
    TargetBinding,
)

from .agent_runtime import AgentRuntimeSession, AgentRuntimeSnapshot, AgentRuntimeTask
from .event_emitter import emit_control_plane_event
from .host_phase import project_host_event_phase
from .mission_identity import (
    graph_run_id_for,
    graph_thread_id_for,
    host_mission_id,
    runtime_conversation_id,
    stage1_mission_id,
)
from .report_lifecycle import lifecycle_report_payload, project_report_lifecycle
from .stage_labels import stage_title


def _utc_datetime(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _latest_datetime(*values: datetime) -> datetime:
    return max(_utc_datetime(value) for value in values)


class MissionListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    missions: tuple[Mission, ...] = Field(default_factory=tuple)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


LIGHTWEIGHT_MISSION_EVENT_TYPES = (
    "mission.created",
    "mission.renamed",
    "operator_intake.committed",
    "conversation.archived",
    "conversation.restored",
    "report.draft_created",
    "report.review_submitted",
    "report.finalized",
    "report.superseded",
    "report.deleted",
)


def record_primary_lane_creation(
    store: Any,
    *,
    engagement: Any,
    actor: str,
) -> tuple[AgentEvent, ...]:
    """Write the primary lane's creation records: mission, conversation, graph run.

    The Host lane has written these three since it was built, so its start is a *record*.
    The primary (Recon) lane's start was only ever *derived* -- the projection infers the
    mission and the conversation from sessions and task events -- and a derived start has no
    recorded time: measured on the fifth acceptance run, the sidebar showed the Recon
    session as created at 15:52 while the Host session it precedes was created at 13:05,
    because the Recon record only got a timestamp when something first looked at it.

    The ids are the ones the projection derives (``stage1_mission_id`` /
    ``runtime_conversation_id(..., "supervisor")`` / ``graph_run_id_for``), so this records
    the same lane rather than a second one.  Written once; a second call is a no-op.
    """

    engagement_id = str(engagement.engagement_id)
    mission_id = stage1_mission_id(engagement_id)
    conversation_id = runtime_conversation_id(engagement_id, "supervisor")
    graph_run_id = graph_run_id_for(conversation_id)
    thread_id = graph_thread_id_for(conversation_id)
    created_at = engagement.created_at

    existing = store.list_events(engagement_id)
    if any(
        event.event_type == "conversation.created"
        and str((event.payload.get("conversation") or {}).get("conversation_id") or "")
        == conversation_id
        for event in existing
        if isinstance(event.payload, dict)
    ):
        return ()

    entrypoint = "operator_intake"
    try:  # the compiled product graph names its own entrypoint; do not invent one
        from netsec_agent_framework import canonical_graph_spec  # noqa: PLC0415

        entrypoint = str(canonical_graph_spec().entrypoint or entrypoint)
    except Exception:  # noqa: BLE001 - a missing framework must not block creation
        pass

    # The same words the projection would publish for this lane, so a reader cannot tell
    # "recorded at creation" from "derived later" by the text either.
    existing_events = tuple(existing)
    title = stage_title("recon", _engagement_target_label(engagement, existing_events))
    mission = Mission(
        mission_id=mission_id,
        engagement_id=engagement_id,
        mission_type=MissionType.WEB_ASSET,
        title=title,
        objective=_engagement_goal(engagement, existing_events),
        status=MissionStatus.PLANNED,
        scope_snapshot_id=engagement.scope_snapshot.snapshot_id,
        primary_conversation_id=conversation_id,
        active_graph_run_id=graph_run_id,
        parent_mission_id=None,
        created_at=created_at,
        updated_at=created_at,
    )
    conversation = ConversationRecord(
        conversation_id=conversation_id,
        engagement_id=engagement_id,
        mission_id=mission_id,
        conversation_type=ConversationType.PRIMARY,
        title=title,
        status=MissionStatus.PLANNED,
        runtime_session_id=conversation_id,
        graph_thread_id=thread_id,
        active_graph_run_id=graph_run_id,
        created_at=created_at,
        updated_at=created_at,
    )
    graph_record = AgentGraphRunRecord(
        graph_run_id=graph_run_id,
        engagement_id=engagement_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
        thread_id=thread_id,
        status=GraphRunStatus.PLANNED,
        entrypoint=entrypoint,
        branch_id="main",
        current_node=entrypoint,
        created_at=created_at,
        updated_at=created_at,
    )
    events: list[AgentEvent] = []
    for event_type, key, payload in (
        ("mission.created", "mission", mission.model_dump(mode="json")),
        ("conversation.created", "conversation", conversation.model_dump(mode="json")),
        ("graph_run.created", "graph_run", graph_record.model_dump(mode="json")),
    ):
        events.append(
            emit_control_plane_event(store,
                engagement_id,
                event_type=event_type,
                actor=actor,
                mission_id=mission_id,
                conversation_id=conversation_id,
                graph_run_id=graph_run_id,
                payload={
                    "schema_version": "netsec.mission_creation/1",
                    key: payload,
                },
            )
        )
    return tuple(events)


class MissionDetailResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mission: Mission
    conversations: tuple[ConversationRecord, ...] = Field(default_factory=tuple)
    graph_runs: tuple[AgentGraphRunRecord, ...] = Field(default_factory=tuple)
    action_requests: tuple[ActionRequest, ...] = Field(default_factory=tuple)


class ConversationTimelineResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    mission_id: str
    conversation_id: str
    events: tuple["ConversationTimelineEvent", ...] = Field(default_factory=tuple)
    action_requests: tuple[ActionRequest, ...] = Field(default_factory=tuple)
    event_cursor: str = ""


class ConversationTimelineEvent(BaseModel):
    """Lightweight timeline event with identity, safe for read-model endpoints."""

    model_config = ConfigDict(extra="forbid")

    event_id: str
    event_type: str
    actor: str
    created_at: datetime
    payload: dict[str, Any] = Field(default_factory=dict)
    sequence_id: int = 0
    run_id: str = ""
    mission_id: str = ""
    conversation_id: str = ""
    graph_run_id: str = ""


def _timeline_event_view(event: Any) -> ConversationTimelineEvent:
    payload = event.payload if isinstance(event.payload, dict) else {}
    return ConversationTimelineEvent(
        event_id=str(getattr(event, "event_id", "") or ""),
        event_type=str(getattr(event, "event_type", "") or ""),
        actor=str(getattr(event, "actor", "") or ""),
        created_at=getattr(event, "created_at", datetime.now(timezone.utc)),
        payload=payload,
        sequence_id=int(getattr(event, "sequence_id", 0) or 0),
        run_id=str(getattr(event, "run_id", "") or ""),
        mission_id=str(getattr(event, "mission_id", "") or ""),
        conversation_id=str(getattr(event, "conversation_id", "") or ""),
        graph_run_id=str(getattr(event, "graph_run_id", "") or ""),
    )


class ActionRequestListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_requests: tuple[ActionRequest, ...] = Field(default_factory=tuple)
    pending_count: int = Field(default=0, ge=0)


class ActionRequestDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: ActionRequestDecision
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="", max_length=1200)
    resume_payload: dict[str, Any] = Field(default_factory=dict)


class MissionControlProjection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    missions: tuple[Mission, ...]
    conversations: tuple[ConversationRecord, ...]
    graph_runs: tuple[AgentGraphRunRecord, ...]
    action_requests: tuple[ActionRequest, ...]


def _recorded_missions(events: tuple[AgentEvent, ...]) -> dict[str, Mission]:
    recorded: dict[str, Mission] = {}
    for event in events:
        if event.event_type != "mission.created":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        raw = payload.get("mission")
        if not isinstance(raw, dict):
            continue
        try:
            mission = Mission.model_validate(raw)
        except ValueError:
            continue
        recorded[mission.mission_id] = mission
    return recorded


class _LightweightEventIndex:
    """One-pass event index for the global mission catalog."""

    def __init__(self, events: tuple[AgentEvent, ...]) -> None:
        self.recorded = _recorded_missions(events)
        self.renamed = _renamed_mission_titles(events)
        self.intake_event: AgentEvent | None = None
        self.activity_by_key: dict[str, datetime] = {}
        self.lifecycle_by_key: dict[str, tuple[tuple[datetime, str], MissionStatus]] = {}
        self.graph_lifecycle_by_key: dict[
            str, tuple[tuple[datetime, str], MissionStatus]
        ] = {}
        for event in events:
            if event.event_type == "operator_intake.committed":
                self.intake_event = event
            keys = self._keys(event)
            for key in keys:
                current = self.activity_by_key.get(key)
                if current is None or event.created_at > current:
                    self.activity_by_key[key] = event.created_at
                if event.event_type not in {
                    "agent_framework.graph_run",
                    "agent_runtime.task_updated",
                }:
                    continue
                payload = event.payload if isinstance(event.payload, dict) else {}
                if event.event_type == "agent_runtime.task_updated":
                    update = payload.get("update") if isinstance(payload.get("update"), dict) else {}
                    status = _lightweight_task_status(str(update.get("status") or ""))
                else:
                    graph_status = _graph_event_status(str(payload.get("status") or ""))
                    status = {
                        GraphRunStatus.RUNNING: MissionStatus.RUNNING,
                        GraphRunStatus.INTERRUPTED: MissionStatus.PAUSED,
                        GraphRunStatus.PAUSED: MissionStatus.PAUSED,
                        GraphRunStatus.COMPLETED: MissionStatus.COMPLETED,
                        GraphRunStatus.FAILED: MissionStatus.FAILED,
                    }.get(graph_status, MissionStatus.PLANNED)
                marker = (event.created_at, event.event_id)
                if event.event_type == "agent_framework.graph_run":
                    graph_current = self.graph_lifecycle_by_key.get(key)
                    if graph_current is None or marker > graph_current[0]:
                        self.graph_lifecycle_by_key[key] = (marker, status)
                current_lifecycle = self.lifecycle_by_key.get(key)
                if current_lifecycle is None or marker > current_lifecycle[0]:
                    self.lifecycle_by_key[key] = (marker, status)

    @staticmethod
    def _keys(event: AgentEvent) -> tuple[str, ...]:
        return tuple(
            f"{prefix}:{value}"
            for prefix, value in (
                ("mission", event.mission_id),
                ("conversation", event.conversation_id),
                ("graph", event.graph_run_id),
                ("run", event.run_id),
            )
            if value
        )

    def activity(self, *keys: str) -> datetime | None:
        values = [self.activity_by_key.get(key) for key in keys if key in self.activity_by_key]
        return max(values) if values else None

    def lifecycle_status(self, *keys: str, fallback: MissionStatus) -> MissionStatus:
        graph_rows = [
            self.graph_lifecycle_by_key[key]
            for key in keys
            if key in self.graph_lifecycle_by_key
        ]
        if graph_rows:
            _marker, graph_status = max(graph_rows, key=lambda row: row[0])
            if graph_status in {
                MissionStatus.BUDGET_EXHAUSTED,
                MissionStatus.COMPLETED,
                MissionStatus.FAILED,
                MissionStatus.CANCELLED,
            }:
                # A completed graph run is product-terminal. Later cleanup of
                # materialized-but-unused tasks must not rewrite it to planned.
                return graph_status
        rows = [self.lifecycle_by_key[key] for key in keys if key in self.lifecycle_by_key]
        if not rows:
            return fallback
        return max(rows, key=lambda row: row[0])[1]


def _lightweight_task_status(status: str) -> MissionStatus:
    return {
        "waiting_user": MissionStatus.WAITING_USER,
        "running": MissionStatus.RUNNING,
        "ready": MissionStatus.RUNNING,
        "planned": MissionStatus.PLANNED,
        "blocked": MissionStatus.PAUSED,
        "deferred": MissionStatus.PAUSED,
        "paused": MissionStatus.PAUSED,
        "budget_exhausted": MissionStatus.BUDGET_EXHAUSTED,
        "failed": MissionStatus.FAILED,
        "cancelled": MissionStatus.CANCELLED,
        "completed": MissionStatus.COMPLETED,
    }.get(str(status or "").strip().lower(), MissionStatus.PLANNED)


def _lightweight_primary_status(
    events: tuple[AgentEvent, ...],
    *,
    mission_id: str,
    conversation_id: str,
    graph_run_id: str,
    fallback: MissionStatus,
) -> MissionStatus:
    """Read the newest primary-lane lifecycle event without building runtime state."""

    for event in reversed(events):
        if not (
            event.mission_id == mission_id
            or event.conversation_id == conversation_id
            or event.graph_run_id == graph_run_id
        ):
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "agent_framework.graph_run":
            graph_status = _graph_event_status(str(payload.get("status") or ""))
            return {
                GraphRunStatus.RUNNING: MissionStatus.RUNNING,
                GraphRunStatus.INTERRUPTED: MissionStatus.PAUSED,
                GraphRunStatus.PAUSED: MissionStatus.PAUSED,
                GraphRunStatus.COMPLETED: MissionStatus.COMPLETED,
                GraphRunStatus.FAILED: MissionStatus.FAILED,
            }.get(graph_status, MissionStatus.PLANNED)
        if event.event_type == "agent_runtime.task_updated":
            update = payload.get("update") if isinstance(payload.get("update"), dict) else {}
            return _lightweight_task_status(str(update.get("status") or ""))
    return fallback


def _latest_activity(
    events: tuple[AgentEvent, ...],
    *,
    mission_id: str,
    conversation_id: str,
    graph_run_id: str,
    run_ids: set[str],
) -> datetime | None:
    latest: datetime | None = None
    for event in events:
        if not (
            event.mission_id == mission_id
            or event.conversation_id == conversation_id
            or event.graph_run_id == graph_run_id
            or (event.run_id and event.run_id in run_ids)
        ):
            continue
        if latest is None or event.created_at > latest:
            latest = event.created_at
    return latest


def build_lightweight_mission_list(
    *,
    engagement: Any,
    host_runs: tuple[Any, ...],
    events: tuple[AgentEvent, ...],
) -> tuple[Mission, ...]:
    """Build the task-center catalog without full runtime projections.

    The full mission-control projection is necessary for cockpit state, but the
    global task catalog only needs stable identity, title, objective, status and
    lineage. Rebuilding every session/task/graph/action projection for every
    historical project made `/missions` take 14-24s on a cold console.
    """

    index = _LightweightEventIndex(events)
    recorded = index.recorded
    renamed = index.renamed
    intake_events = (index.intake_event,) if index.intake_event is not None else ()
    direct_host_entry = _direct_host_entry(intake_events)
    engagement_id = str(engagement.engagement_id)
    stage1_id = stage1_mission_id(engagement_id)
    missions: list[Mission] = []
    emitted_ids: set[str] = set()

    if not (direct_host_entry and host_runs):
        base = recorded.get(stage1_id)
        conversation_id = (
            base.primary_conversation_id
            if base is not None
            else runtime_conversation_id(engagement_id, "supervisor")
        )
        graph_run_id = (
            base.active_graph_run_id
            if base is not None
            else graph_run_id_for(conversation_id)
        )
        title = renamed.get(
            stage1_id,
            stage_title("recon", _engagement_target_label(engagement, intake_events)),
        )
        primary = base or Mission(
            mission_id=stage1_id,
            engagement_id=engagement_id,
            mission_type=MissionType.WEB_ASSET,
            title=title,
            objective=_engagement_goal(engagement, intake_events),
            status=MissionStatus.PLANNED,
            scope_snapshot_id=engagement.scope_snapshot.snapshot_id,
            primary_conversation_id=conversation_id,
            active_graph_run_id=graph_run_id,
            created_at=getattr(engagement, "created_at", datetime.now(timezone.utc)),
            updated_at=getattr(engagement, "created_at", datetime.now(timezone.utc)),
        )
        primary_keys = (
            f"mission:{stage1_id}",
            f"conversation:{conversation_id}",
            f"graph:{graph_run_id}",
        )
        activity = index.activity(*primary_keys)
        primary_status = index.lifecycle_status(
            *primary_keys,
            fallback=primary.status,
        )
        # Stage 1 is complete once a Host handoff exists. Its supervisor graph
        # may remain at waiting_worker while Stage 2 runs; projecting that
        # handoff cursor as the Recon mission state made a completed first
        # session look "planned" for the entire Host phase.
        if host_runs:
            primary_status = MissionStatus.COMPLETED
        if not _conversation_archived(
            events,
            conversation_id,
            conversation_id,
        ):
            missions.append(
                primary.model_copy(
                    update={
                        "title": title,
                        "status": primary_status,
                        "updated_at": _latest_datetime(
                            primary.updated_at,
                            *(
                                item
                                for item in (activity,)
                                if item is not None
                            ),
                        ),
                        **_mission_report_projection_fields(
                            events,
                            engagement_id=engagement_id,
                            mission_id=stage1_id,
                            conversation_id=conversation_id,
                        ),
                    }
                )
            )
        emitted_ids.add(stage1_id)

    for host_run in host_runs:
        run_id = str(host_run.run_id)
        mission_id = host_run.mission_id or host_mission_id(engagement_id, run_id)
        base = recorded.get(mission_id)
        conversation_id = host_run.conversation_id or runtime_conversation_id(
            engagement_id,
            "host_pentest",
            run_id,
        )
        graph_run_id = host_run.graph_run_id or graph_run_id_for(conversation_id)
        title = renamed.get(
            mission_id,
            stage_title("host_pentest", _host_target_label(host_run)),
        )
        host_mission = base or Mission(
            mission_id=mission_id,
            engagement_id=engagement_id,
            mission_type=MissionType.HOST_PENTEST,
            title=title,
            objective=f"Validate the authorized Host target {_host_target_label(host_run)} through the evidence-backed L1-L5 proof loop.",
            status=MissionStatus.PLANNED,
            scope_snapshot_id=engagement.scope_snapshot.snapshot_id,
            primary_conversation_id=conversation_id,
            active_graph_run_id=graph_run_id,
            parent_mission_id=None if direct_host_entry else stage1_id,
            source_handoff_id=host_run.handoff.handoff_id,
            target=_host_target_binding(host_run),
            host_run_ids=(run_id,),
            created_at=host_run.created_at,
            updated_at=host_run.updated_at,
        )
        host_keys = (
            f"mission:{mission_id}",
            f"conversation:{conversation_id}",
            f"graph:{graph_run_id}",
            f"run:{run_id}",
        )
        activity = index.activity(*host_keys)
        if not _conversation_archived(
            events,
            conversation_id,
            conversation_id,
        ):
            missions.append(
                host_mission.model_copy(
                    update={
                        "title": title,
                        "status": _host_mission_status(host_run, ()),
                        "parent_mission_id": None if direct_host_entry else stage1_id,
                        "source_handoff_id": host_run.handoff.handoff_id,
                        "target": _host_target_binding(host_run),
                        "host_run_ids": (run_id,),
                        "updated_at": _latest_datetime(
                            host_mission.updated_at,
                            host_run.updated_at,
                            *(
                                item
                                for item in (activity,)
                                if item is not None
                            ),
                        ),
                        **_mission_report_projection_fields(
                            events,
                            engagement_id=engagement_id,
                            mission_id=mission_id,
                            conversation_id=conversation_id,
                        ),
                    }
                )
            )
        emitted_ids.add(mission_id)

    for mission in recorded.values():
        if mission.mission_id in emitted_ids:
            continue
        if _conversation_archived(
            events,
            str(mission.primary_conversation_id or ""),
            str(mission.primary_conversation_id or ""),
        ):
            emitted_ids.add(mission.mission_id)
            continue
        missions.append(mission)
        emitted_ids.add(mission.mission_id)

    if host_runs and not direct_host_entry:
        stage1_id = stage1_mission_id(engagement_id)
        missions = [
            mission.model_copy(update={"status": MissionStatus.COMPLETED})
            if mission.mission_id == stage1_id
            and mission.mission_type is MissionType.WEB_ASSET
            else mission
            for mission in missions
        ]

    return tuple(
        sorted(missions, key=lambda item: (item.updated_at, item.created_at), reverse=True)
    )


def _renamed_mission_titles(events: tuple[AgentEvent, ...]) -> dict[str, str]:
    """Operator-renamed mission titles from ``mission.renamed`` events."""
    titles: dict[str, str] = {}
    for event in events:
        if event.event_type != "mission.renamed":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        mission_id = str(payload.get("mission_id") or "").strip()
        title = str(payload.get("title") or "").strip()
        if mission_id and title:
            titles[mission_id] = title
    return titles


def _runtime_loaded_skill_refs(events: tuple[AgentEvent, ...]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Skills actually loaded at runtime via the skill_load tool.

    Context selection events (agent_context.skills_selected) are not always
    emitted, so the product counter must also read tool start events. The
    started event carries arguments_preview.name with the exact skill name and
    an agent_role/task prefix for stage bucketing.
    """
    asm: list[str] = []
    host: list[str] = []
    for event in events:
        if event.event_type in {
            "host.agent_turn.completed",
            "host.tool_batch.completed",
        }:
            payload = event.payload if isinstance(event.payload, dict) else {}
            results = payload.get("recent_results") or payload.get("tool_actions") or ()
            if isinstance(results, (list, tuple)):
                for result in results:
                    if not isinstance(result, dict) or str(result.get("tool_id") or "") != "skill_load":
                        continue
                    arguments = (
                        result.get("request_arguments")
                        or result.get("request_arguments_preview")
                        or {}
                    )
                    names = list(_skill_names_from_arguments(arguments))
                    loaded_skill = result.get("loaded_skill")
                    if isinstance(loaded_skill, dict):
                        names.extend(_skill_names_from_arguments(loaded_skill))
                    for name in names:
                        if name and name not in host:
                            host.append(name)
            continue
        if event.event_type != "agent_runtime.tool_call_started":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("tool_id") or "") != "skill_load":
            continue
        metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
        preview = metadata.get("arguments_preview")
        names = list(_skill_names_from_arguments(preview))
        command_name = _skill_name_from_command(metadata.get("requested_command"))
        if command_name:
            names.append(command_name)
        if not names:
            continue
        task_id = str(payload.get("task_id") or "")
        agent_role = str(payload.get("agent_role") or "")
        is_host = "host_pentest" in task_id or agent_role == "host_pentest"
        bucket = host if is_host else asm
        for name in names:
            if name and name not in bucket:
                bucket.append(name)
    return tuple(asm), tuple(host)


def _skill_names_from_arguments(arguments: Any) -> tuple[str, ...]:
    """Return actual loaded Skill names from common tool argument shapes."""

    if isinstance(arguments, str):
        try:
            parsed = json.loads(arguments)
        except (TypeError, ValueError):
            return ()
        return _skill_names_from_arguments(parsed)
    if not isinstance(arguments, dict):
        return ()
    values: list[str] = []
    for key in ("skill_names", "names", "skills"):
        raw = arguments.get(key)
        if isinstance(raw, (list, tuple)):
            values.extend(str(item).strip() for item in raw if str(item).strip())
        elif str(raw or "").strip():
            values.append(str(raw).strip())
    for key in ("name", "skill_name", "skill_id", "skill"):
        value = str(arguments.get(key) or "").strip()
        if value:
            values.append(value)
    return tuple(dict.fromkeys(value[:120] for value in values))


def _skill_name_from_command(command: Any) -> str:
    if not isinstance(command, (list, tuple)):
        return ""
    for part in command:
        text = str(part)
        if text.startswith("name="):
            return text.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def build_mission_control_projection(
    *,
    engagement: Any,
    snapshot: AgentRuntimeSnapshot,
    host_runs: tuple[Any, ...],
    events: tuple[AgentEvent, ...],
) -> MissionControlProjection:
    tasks_by_id = {task.task_id: task for task in snapshot.tasks}
    renamed_missions = _renamed_mission_titles(events)
    direct_host_entry = _direct_host_entry(events)
    stage1_sessions = tuple(session for session in snapshot.sessions if session.agent_role == "supervisor")
    host_sessions = tuple(
        session for session in snapshot.sessions if session.agent_role == "host_pentest" and session.host_run_id
    )
    host_sessions_by_run: dict[str, list[AgentRuntimeSession]] = {}
    for session in host_sessions:
        host_sessions_by_run.setdefault(str(session.host_run_id), []).append(session)

    missions: list[Mission] = []
    conversations: list[ConversationRecord] = []
    graph_runs: list[AgentGraphRunRecord] = []
    runtime_asm_skills, runtime_host_skills = _runtime_loaded_skill_refs(events)

    primary_stage1 = _primary_session(stage1_sessions)
    # A direct IP/service request becomes a Host mission as soon as its Host
    # run exists. Before that point the supervisor conversation remains the
    # visible planning surface rather than disappearing from the product.
    #
    # Product Mission identity exists from the moment an Engagement exists,
    # even before its first Runtime session/task is materialized. Projecting
    # only Runtime-backed missions made direct API callers observe an empty
    # control plane and then fail every scoped route with ``unknown Mission``.
    # The default Stage-1 lane is therefore product-derived; its Runtime
    # conversation is attached later without changing its canonical ids.
    if not (direct_host_entry and host_runs):
        stage1_id = stage1_mission_id(engagement.engagement_id)
        # User-facing mission title: no internal programme acronym.  The
        # engagement already carries a readable display title, so reuse it and
        # only fall back to the target label.
        stage1_title = (
            # Name the stage after its *target*, exactly like the Host mission.
            # Using the project display title here made the Recon mission read
            # "Recon · <the project name>" -- indistinguishable from the project
            # row in every project/sub-item selector (operator report).  A
            # rename still wins (see `renamed_missions` below).
            stage_title("recon", _engagement_target_label(engagement, events))
        )
        stage1_conversations = tuple(stage1_sessions)
        primary_conversation = _primary_session(stage1_conversations) or primary_stage1
        primary_conversation_id = (
            (primary_conversation.conversation_id or primary_conversation.session_id)
            if primary_conversation is not None
            else runtime_conversation_id(engagement.engagement_id, "supervisor")
        )
        stage1_created_at = getattr(
            engagement,
            "created_at",
            primary_conversation.created_at if primary_conversation is not None else datetime.now(timezone.utc),
        )
        stage1_updated_at = (
            max(
                (_utc_datetime(session.updated_at) for session in stage1_conversations)
            )
            if stage1_conversations
            else _utc_datetime(stage1_created_at)
        )
        stage1_graph_event = _latest_conversation_graph_event(
            events,
            primary_conversation_id,
            graph_run_id_for(primary_conversation_id),
        )
        stage1_graph_payload = (
            stage1_graph_event.payload if stage1_graph_event is not None else {}
        )
        stage1_graph_trace = (
            stage1_graph_payload.get("graph_runtime_trace")
            if isinstance(stage1_graph_payload.get("graph_runtime_trace"), dict)
            else {}
        )
        stage1_checkpoint_ids = tuple(
            str(item)
            for item in stage1_graph_payload.get("checkpoint_ids") or ()
            if str(item)
        )
        if not stage1_checkpoint_ids and str(
            stage1_graph_payload.get("checkpoint_id") or ""
        ):
            stage1_checkpoint_ids = (
                str(stage1_graph_payload.get("checkpoint_id")),
            )
        stage1_graph_backend = str(
            stage1_graph_payload.get("backend") or "pending"
        )
        stage1_graph_run_id = (
            str(stage1_graph_event.graph_run_id or "")
            if stage1_graph_event is not None
            else ""
        ) or graph_run_id_for(primary_conversation_id)
        stage1_thread_id = str(
            stage1_graph_trace.get("effective_thread_id")
            or stage1_graph_payload.get("graph_runtime_effective_thread_id")
            or stage1_graph_payload.get("graph_thread_id")
            or graph_thread_id_for(primary_conversation_id)
        )
        missions.append(
            Mission(
                mission_id=stage1_id,
                engagement_id=engagement.engagement_id,
                mission_type=MissionType.WEB_ASSET,
                title=renamed_missions.get(stage1_id, stage1_title),
                objective=_engagement_goal(engagement, events),
                status=(
                    MissionStatus.COMPLETED
                    if host_runs
                    else _mission_status_from_sessions(stage1_conversations)
                ),
                scope_snapshot_id=engagement.scope_snapshot.snapshot_id,
                primary_conversation_id=primary_conversation_id,
                active_graph_run_id=(
                    primary_conversation.graph_run_id
                    if primary_conversation is not None and primary_conversation.graph_run_id
                    else stage1_graph_run_id
                ),
                knowledge_refs=_selection_refs(
                    events,
                    event_type="agent_context.knowledge_selected",
                    key="knowledge_refs",
                    mission_id=stage1_id,
                    conversation_id=primary_conversation_id,
                ),
                skill_refs=tuple(
                    dict.fromkeys(
                        (
                            *_selection_refs(
                                events,
                                event_type="agent_context.skills_selected",
                                key="skill_refs",
                                mission_id=stage1_id,
                                conversation_id=primary_conversation_id,
                            ),
                            *runtime_asm_skills,
                        )
                    )
                ),
                evidence_refs=_session_evidence_refs(stage1_conversations),
                **_mission_report_projection_fields(
                    events,
                    engagement_id=engagement.engagement_id,
                    mission_id=stage1_id,
                    conversation_id=primary_conversation_id,
                ),
                created_at=stage1_created_at,
                updated_at=stage1_updated_at,
            )
        )
        if stage1_conversations:
            _append_session_records(
                engagement_id=engagement.engagement_id,
                mission_id=stage1_id,
                sessions=stage1_conversations,
                tasks_by_id=tasks_by_id,
                events=events,
                conversations=conversations,
                graph_runs=graph_runs,
                base_conversation_title=stage1_title,
            )
        else:
            # The product lane is addressable before Runtime materializes it.
            # Expose the same canonical Conversation/Graph identity that the
            # first worker will later use, rather than returning a Mission that
            # cannot be opened from the conversation or report surfaces.
            thread_id = stage1_thread_id
            conversations.append(
                ConversationRecord(
                    conversation_id=primary_conversation_id,
                    engagement_id=engagement.engagement_id,
                    mission_id=stage1_id,
                    conversation_type=ConversationType.PRIMARY,
                    title=stage1_title,
                    status=MissionStatus.PLANNED,
                    runtime_session_id=primary_conversation_id,
                    graph_thread_id=thread_id,
                    active_graph_run_id=stage1_graph_run_id,
                    archived=_conversation_archived(
                        events, primary_conversation_id, primary_conversation_id
                    ),
                    created_at=stage1_created_at,
                    updated_at=stage1_updated_at,
                )
            )
            graph_runs.append(
                AgentGraphRunRecord(
                    graph_run_id=stage1_graph_run_id,
                    engagement_id=engagement.engagement_id,
                    mission_id=stage1_id,
                    conversation_id=primary_conversation_id,
                    thread_id=thread_id,
                    backend=stage1_graph_backend,
                    checkpoint_durable=(
                        stage1_graph_backend == "langgraph"
                        and bool(
                            stage1_graph_payload.get(
                                "graph_runtime_checkpointer_active"
                            )
                            or stage1_graph_payload.get("checkpoint_durable")
                            or stage1_checkpoint_ids
                        )
                    ),
                    status=(
                        _graph_event_status(str(stage1_graph_payload.get("status") or ""))
                        if stage1_graph_event is not None
                        else GraphRunStatus.PLANNED
                    ),
                    entrypoint=str(
                        stage1_graph_payload.get("current_node") or "enumerate"
                    ),
                    branch_id="main",
                    checkpoint_namespace=str(
                        stage1_graph_trace.get("checkpoint_namespace") or ""
                    ),
                    checkpoint_id=(
                        stage1_checkpoint_ids[-1]
                        if stage1_checkpoint_ids
                        else None
                    ),
                    current_node=str(
                        stage1_graph_payload.get("current_node") or "enumerate"
                    ),
                    created_at=(
                        stage1_graph_event.created_at
                        if stage1_graph_event is not None
                        else stage1_created_at
                    ),
                    updated_at=(
                        stage1_graph_event.created_at
                        if stage1_graph_event is not None
                        else stage1_updated_at
                    ),
                )
            )

    for host_run in host_runs:
        run_id = str(host_run.run_id)
        mission_id = host_run.mission_id or host_mission_id(engagement.engagement_id, run_id)
        run_sessions = tuple(host_sessions_by_run.get(run_id, ()))
        # HostRun is the product authority for Mission/Conversation/Graph
        # lineage. Runtime sessions are internal execution projections and may
        # use a role-derived session id (notably for direct IP/service entry),
        # so they must not replace the user-visible conversation identity.
        primary_conversation_id = host_run.conversation_id or runtime_conversation_id(
            engagement.engagement_id,
            "host_pentest",
            run_id,
        )
        active_graph_run_id = host_run.graph_run_id or graph_run_id_for(primary_conversation_id)
        product_run_sessions = tuple(
            session
            for session in run_sessions
            if (session.conversation_id or session.session_id) == primary_conversation_id
            or _runtime_session_is_branch_for_mission(session, mission_id, tasks_by_id)
        )
        target = _host_target_binding(host_run)
        parent_mission_id = None if direct_host_entry else stage1_mission_id(engagement.engagement_id)

        missions.append(
            Mission(
                mission_id=mission_id,
                engagement_id=engagement.engagement_id,
                mission_type=MissionType.HOST_PENTEST,
        title=renamed_missions.get(mission_id, stage_title("host_pentest", _host_target_label(host_run))),
                objective=f"Validate the authorized Host target {_host_target_label(host_run)} through the evidence-backed L1-L5 proof loop.",
                status=_host_mission_status(host_run, run_sessions),
                scope_snapshot_id=engagement.scope_snapshot.snapshot_id,
                primary_conversation_id=primary_conversation_id,
                active_graph_run_id=active_graph_run_id,
                parent_mission_id=parent_mission_id,
                source_handoff_id=host_run.handoff.handoff_id,
                target=target,
                host_run_ids=(run_id,),
                knowledge_refs=_selection_refs(
                    events,
                    event_type="agent_context.knowledge_selected",
                    key="knowledge_refs",
                    mission_id=mission_id,
                    conversation_id=primary_conversation_id,
                ),
                skill_refs=tuple(
                    dict.fromkeys(
                        (
                            *host_run.handoff.skill_refs,
                            *_selection_refs(
                                events,
                                event_type="agent_context.skills_selected",
                                key="skill_refs",
                                mission_id=mission_id,
                                conversation_id=primary_conversation_id,
                            ),
                            *runtime_host_skills,
                        )
                    )
                ),
                evidence_refs=tuple(
                    dict.fromkeys(
                        (
                            *_session_evidence_refs(run_sessions),
                            *_runtime_mission_evidence_refs(
                                events,
                                mission_id=mission_id,
                                conversation_id=primary_conversation_id,
                                run_ids={run_id},
                            ),
                        )
                    )
                ),
                **_mission_report_projection_fields(
                    events,
                    engagement_id=engagement.engagement_id,
                    mission_id=mission_id,
                    conversation_id=primary_conversation_id,
                ),
                created_at=host_run.created_at,
                updated_at=(
                    _latest_datetime(
                        host_run.updated_at,
                        *(session.updated_at for session in run_sessions),
                    )
                    if run_sessions
                    else _utc_datetime(host_run.updated_at)
                ),
            )
        )
        if product_run_sessions:
            _append_session_records(
                engagement_id=engagement.engagement_id,
                mission_id=mission_id,
                sessions=product_run_sessions,
                tasks_by_id=tasks_by_id,
                events=events,
                conversations=conversations,
                graph_runs=graph_runs,
        base_conversation_title=stage_title("host_pentest", _host_target_label(host_run)),
            )
        else:
            thread_id = graph_thread_id_for(primary_conversation_id)
            conversations.append(
                ConversationRecord(
                    conversation_id=primary_conversation_id,
                    engagement_id=engagement.engagement_id,
                    mission_id=mission_id,
                    conversation_type=ConversationType.PRIMARY,
            title=stage_title("host_pentest", _host_target_label(host_run)),
                    status=MissionStatus.WAITING_USER,
                    runtime_session_id=primary_conversation_id,
                    graph_thread_id=thread_id,
                    active_graph_run_id=active_graph_run_id,
                    archived=_conversation_archived(events, primary_conversation_id, primary_conversation_id),
                    created_at=host_run.created_at,
                    updated_at=host_run.updated_at,
                )
            )
            graph_runs.append(
                AgentGraphRunRecord(
                    graph_run_id=active_graph_run_id,
                    engagement_id=engagement.engagement_id,
                    mission_id=mission_id,
                    conversation_id=primary_conversation_id,
                    thread_id=thread_id,
                    backend="pending",
                    checkpoint_durable=False,
                    status=GraphRunStatus.PLANNED,
                    entrypoint="host_context_bootstrap",
                    branch_id="main",
                    host_run_id=run_id,
                    current_node="host_context_bootstrap",
                    created_at=host_run.created_at,
                    updated_at=host_run.updated_at,
                )
            )

    action_requests = project_action_requests(
        events=events,
    )
    waiting_mission_ids = {
        item.mission_id
        for item in action_requests
        if item.status in {ActionRequestStatus.PROPOSED, ActionRequestStatus.WAITING_USER, ActionRequestStatus.FAILED}
        and item.gate_type != "skill_publication"
    }
    waiting_conversation_ids = {
        item.conversation_id
        for item in action_requests
        if item.status in {ActionRequestStatus.PROPOSED, ActionRequestStatus.WAITING_USER, ActionRequestStatus.FAILED}
        and item.gate_type != "skill_publication"
    }
    conversations = [
        item.model_copy(update={"status": MissionStatus.WAITING_USER})
        if item.conversation_id in waiting_conversation_ids
        else item
        for item in conversations
    ]
    pending_by_graph_run = {
        item.graph_run_id: item
        for item in action_requests
        if item.status in {ActionRequestStatus.PROPOSED, ActionRequestStatus.WAITING_USER, ActionRequestStatus.FAILED}
        and item.gate_type != "skill_publication"
    }
    graph_runs = [
        item.model_copy(
            update={
                "status": GraphRunStatus.INTERRUPTED,
                "interrupt_action_request_id": pending_by_graph_run[item.graph_run_id].action_request_id,
                "backend": (
                    "langgraph"
                    if pending_by_graph_run[item.graph_run_id].resume_payload.get("checkpoint_id")
                    else item.backend
                ),
                "checkpoint_durable": bool(
                    pending_by_graph_run[item.graph_run_id].resume_payload.get("checkpoint_id")
                ) or item.checkpoint_durable,
                "checkpoint_id": str(
                    pending_by_graph_run[item.graph_run_id].resume_payload.get("checkpoint_id") or ""
                ) or item.checkpoint_id,
                "thread_id": str(
                    pending_by_graph_run[item.graph_run_id].resume_payload.get("source_thread_id") or ""
                ) or item.thread_id,
            }
        )
        if item.graph_run_id in pending_by_graph_run
        else item
        for item in graph_runs
    ]
    graph_run_by_id = {item.graph_run_id: item for item in graph_runs}
    conversations = [
        item.model_copy(
            update={
                "status": _mission_status_from_graph_run(graph_run_by_id[item.active_graph_run_id])
            }
        )
        if item.active_graph_run_id in graph_run_by_id
        and item.status != MissionStatus.WAITING_USER
        else item
        for item in conversations
    ]
    # The Host run is the product authority for Host missions: capture its
    # terminal state before graph/runtime overrides can rewrite it to running.
    host_terminal_by_mission = {
        mission.mission_id: mission.status
        for mission in missions
        if mission.mission_type is MissionType.HOST_PENTEST
        and mission.status in {
            MissionStatus.BUDGET_EXHAUSTED,
            MissionStatus.COMPLETED,
            MissionStatus.FAILED,
            MissionStatus.CANCELLED,
        }
    }
    graph_runs_by_mission: dict[str, list[AgentGraphRunRecord]] = {}
    for graph_run in graph_runs:
        graph_runs_by_mission.setdefault(graph_run.mission_id, []).append(graph_run)
    missions = [
        item.model_copy(
            update={"status": _aggregate_mission_graph_status(tuple(graph_runs_by_mission[item.mission_id]))}
        )
        if item.mission_id in graph_runs_by_mission
        and item.mission_type is not MissionType.HOST_PENTEST
        and item.status != MissionStatus.WAITING_USER
        else item
        for item in missions
    ]
    tasks_by_mission: dict[str, list[AgentRuntimeTask]] = {}
    for task in snapshot.tasks:
        if task.mission_id:
            tasks_by_mission.setdefault(task.mission_id, []).append(task)
    mission_evidence_refs = {
        mission_id: tuple(
            dict.fromkeys(
                ref
                for task in mission_tasks
                for ref in task.evidence_refs
                if ref
            )
        )
        for mission_id, mission_tasks in tasks_by_mission.items()
    }
    missions = [
        item.model_copy(
            update={
                "status": _product_mission_status(
                    item.status,
                    mission_id=item.mission_id,
                    tasks=tuple(tasks_by_mission.get(item.mission_id, ())),
                    host_terminal=host_terminal_by_mission.get(item.mission_id),
                ),
                "evidence_refs": tuple(
                    dict.fromkeys(
                        (
                            *item.evidence_refs,
                            *mission_evidence_refs.get(item.mission_id, ()),
                        )
                    )
                ),
            }
        )
        if item.mission_id in tasks_by_mission
        else item
        for item in missions
    ]
    mission_by_id = {item.mission_id: item for item in missions}
    conversations = [
        item.model_copy(
            update={"evidence_refs": mission_by_id[item.mission_id].evidence_refs}
        )
        if (
            item.mission_id in mission_by_id
            and item.conversation_id
            == mission_by_id[item.mission_id].primary_conversation_id
        )
        else item
        for item in conversations
    ]
    terminal_graph_by_mission = {
        mission_id: aggregate
        for mission_id, aggregate in (
            (
                mission_id,
                _aggregate_mission_graph_status(tuple(mission_graph_runs)),
            )
            for mission_id, mission_graph_runs in graph_runs_by_mission.items()
        )
        if aggregate
        in {
            MissionStatus.BUDGET_EXHAUSTED,
            MissionStatus.COMPLETED,
            MissionStatus.FAILED,
            MissionStatus.CANCELLED,
        }
    }
    # Task cleanup is bookkeeping; a graph that reached a terminal state is
    # the mission's product authority. Without this final guard, late
    # ``task_updated=cancelled`` events rewrote a completed Recon mission to
    # "planned" even though its supervisor session and graph were complete.
    missions = [
        item.model_copy(update={"status": terminal_graph_by_mission[item.mission_id]})
        if item.mission_type is not MissionType.HOST_PENTEST
        and item.mission_id in terminal_graph_by_mission
        and item.status != MissionStatus.WAITING_USER
        else item
        for item in missions
    ]
    if host_runs and not direct_host_entry:
        stage1_id = stage1_mission_id(engagement.engagement_id)
        missions = [
            item.model_copy(update={"status": MissionStatus.COMPLETED})
            if item.mission_id == stage1_id
            and item.mission_type is MissionType.WEB_ASSET
            else item
            for item in missions
        ]
    # A Mission is an aggregate objective. A gate on one branch is surfaced
    # as Mission attention only when no sibling branch is still executing.
    # Conversation status remains the authoritative per-branch state.
    missions = [
        item.model_copy(update={"status": MissionStatus.WAITING_USER})
        if item.mission_id in waiting_mission_ids and item.status != MissionStatus.RUNNING
        else item
        for item in missions
    ]
    mission_status_by_id = {item.mission_id: item.status for item in missions}
    conversation_count_by_mission: dict[str, int] = {}
    for conversation in conversations:
        conversation_count_by_mission[conversation.mission_id] = (
            conversation_count_by_mission.get(conversation.mission_id, 0) + 1
        )
    conversations = [
        item.model_copy(
            update={
                "status": _product_conversation_status(
                    item.status,
                    mission_status_by_id[item.mission_id],
                )
            }
        )
        if item.conversation_type is ConversationType.PRIMARY
        and item.mission_id in mission_status_by_id
        and conversation_count_by_mission.get(item.mission_id, 0) == 1
        else item
        for item in conversations
    ]
    return MissionControlProjection(
        missions=tuple(sorted(missions, key=lambda item: (item.updated_at, item.created_at), reverse=True)),
        conversations=tuple(sorted(conversations, key=lambda item: (item.updated_at, item.created_at), reverse=True)),
        graph_runs=tuple(sorted(graph_runs, key=lambda item: (item.updated_at, item.created_at), reverse=True)),
        action_requests=action_requests,
    )


def action_requests_from_events(events: tuple[AgentEvent, ...]) -> tuple[ActionRequest, ...]:
    requests: dict[str, ActionRequest] = {}
    for event in events:
        if event.event_type == "action_request.created":
            payload = event.payload.get("action_request")
            if isinstance(payload, dict):
                try:
                    request = ActionRequest.model_validate(payload)
                except Exception:
                    continue
                requests[request.action_request_id] = request
        elif event.event_type == "action_request.decided":
            action_request_id = str(event.payload.get("action_request_id") or "")
            current = requests.get(action_request_id)
            if current is None:
                continue
            decision = ActionRequestDecision(str(event.payload.get("decision") or "reject"))
            status = ActionRequestStatus.APPROVED if decision is ActionRequestDecision.APPROVE else ActionRequestStatus.REJECTED
            requests[action_request_id] = current.model_copy(
                update={
                    "status": status,
                    "decision": decision,
                    "decision_reason": str(event.payload.get("reason") or ""),
                    "decided_by": str(event.payload.get("actor_id") or event.actor),
                    "decided_at": event.created_at,
                    # ``resume_payload`` is the immutable interrupt snapshot
                    # created by LangGraph. Keep the operator's current input
                    # separate so a failed execution can safely be retried.
                    "last_requested_resume_payload": dict(
                        event.payload.get("requested_resume_payload") or {}
                    ),
                    "updated_at": event.created_at,
                }
            )
        elif event.event_type == "action_request.execution_started":
            action_request_id = str(event.payload.get("action_request_id") or "")
            current = requests.get(action_request_id)
            if current is not None:
                requests[action_request_id] = current.model_copy(
                    update={
                        "status": ActionRequestStatus.EXECUTING,
                        "execution_attempts": current.execution_attempts + 1,
                        "execution_error": None,
                        "execution_started_at": event.created_at,
                        "execution_failed_at": None,
                        "updated_at": event.created_at,
                    }
                )
        elif event.event_type == "action_request.execution_failed":
            action_request_id = str(event.payload.get("action_request_id") or "")
            current = requests.get(action_request_id)
            if current is not None:
                requests[action_request_id] = current.model_copy(
                    update={
                        "status": ActionRequestStatus.FAILED,
                        "execution_error": str(event.payload.get("error") or "Action execution failed."),
                        "execution_failed_at": event.created_at,
                        "updated_at": event.created_at,
                    }
                )
        elif event.event_type == "action_request.completed":
            action_request_id = str(event.payload.get("action_request_id") or "")
            current = requests.get(action_request_id)
            if current is not None:
                requests[action_request_id] = current.model_copy(
                    update={
                        "status": ActionRequestStatus.COMPLETED,
                        "execution_error": None,
                        "execution_failed_at": None,
                        "updated_at": event.created_at,
                    }
                )
        elif event.event_type == "action_request.superseded":
            action_request_id = str(event.payload.get("action_request_id") or "")
            current = requests.get(action_request_id)
            if current is not None:
                requests[action_request_id] = current.model_copy(
                    update={
                        "status": ActionRequestStatus.SUPERSEDED,
                        "decision_reason": str(
                            event.payload.get("reason")
                            or "Superseded before an operator decision."
                        ),
                        "updated_at": event.created_at,
                    }
                )
    return tuple(sorted(requests.values(), key=lambda item: item.created_at, reverse=True))


def project_action_requests(
    *,
    events: tuple[AgentEvent, ...],
) -> tuple[ActionRequest, ...]:
    requests = {item.action_request_id: item for item in action_requests_from_events(events)}
    return tuple(sorted(requests.values(), key=lambda item: item.created_at, reverse=True))


def conversation_timeline(
    *,
    projection: MissionControlProjection,
    conversation_id: str,
    events: tuple[AgentEvent, ...],
) -> ConversationTimelineResponse:
    conversation = next(item for item in projection.conversations if item.conversation_id == conversation_id)
    graph_run_ids = {
        item.graph_run_id for item in projection.graph_runs if item.conversation_id == conversation.conversation_id
    }
    mission_product_conversation_ids = {
        item.conversation_id for item in projection.conversations if item.mission_id == conversation.mission_id
    }
    aggregate_internal_agent_events = (
        str(getattr(conversation.conversation_type, "value", conversation.conversation_type)) == "primary"
    )

    def belongs_to_timeline(event: AgentEvent) -> bool:
        if event.conversation_id == conversation_id:
            return True
        if event.graph_run_id and event.graph_run_id in graph_run_ids:
            return True
        if (
            not event.conversation_id
            and not event.graph_run_id
            and str(event.payload.get("session_id") or "") == conversation.runtime_session_id
        ):
            return True
        if not aggregate_internal_agent_events or event.mission_id != conversation.mission_id:
            return False
        # Product branches are isolated conversations. Internal worker
        # sessions are not listed as product conversations and are folded into
        # the primary Mission timeline so users can see sub-Agent/tool work.
        return not event.conversation_id or event.conversation_id not in mission_product_conversation_ids

    scoped_events = tuple(
        _timeline_event_view(event)
        for event in events
        if belongs_to_timeline(event)
    )
    requests = tuple(
        item
        for item in projection.action_requests
        if item.conversation_id == conversation.conversation_id
        or (
            aggregate_internal_agent_events
            and item.mission_id == conversation.mission_id
            and (
                not item.conversation_id
                or item.conversation_id not in mission_product_conversation_ids
            )
        )
    )
    return ConversationTimelineResponse(
        engagement_id=conversation.engagement_id,
        mission_id=conversation.mission_id,
        conversation_id=conversation.conversation_id,
        events=scoped_events,
        action_requests=requests,
        event_cursor=scoped_events[-1].event_id if scoped_events else "",
    )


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


def _append_session_records(
    *,
    engagement_id: str,
    mission_id: str,
    sessions: tuple[AgentRuntimeSession, ...],
    tasks_by_id: dict[str, AgentRuntimeTask],
    events: tuple[AgentEvent, ...],
    conversations: list[ConversationRecord],
    graph_runs: list[AgentGraphRunRecord],
    base_conversation_title: str,
) -> None:
    renamed_titles = _renamed_conversation_titles(events)
    for session in sessions:
        root_task = tasks_by_id.get(session.root_task_id)
        is_branch = bool(root_task and (root_task.branch_id or root_task.source_task_id)) or ":fork:" in session.session_id
        conversation_id = session.conversation_id or session.session_id
        graph_run_id = session.graph_run_id or graph_run_id_for(conversation_id, root_task.branch_id if root_task else "")
        graph_event = _latest_conversation_graph_event(events, conversation_id, graph_run_id)
        session_control_event = _latest_session_control_event(events, session.session_id)
        graph_payload = graph_event.payload if graph_event is not None else {}
        runtime_trace = graph_payload.get("graph_runtime_trace") if isinstance(graph_payload.get("graph_runtime_trace"), dict) else {}
        checkpoint_ids = tuple(str(item) for item in graph_payload.get("checkpoint_ids") or () if str(item))
        if not checkpoint_ids and str(graph_payload.get("checkpoint_id") or ""):
            checkpoint_ids = (str(graph_payload.get("checkpoint_id")),)
        graph_backend = str(graph_payload.get("backend") or "pending")
        checkpoint_durable = graph_backend == "langgraph" and bool(
            graph_payload.get("graph_runtime_checkpointer_active")
            or graph_payload.get("checkpoint_durable")
            or checkpoint_ids
        )
        effective_thread_id = str(
            runtime_trace.get("effective_thread_id")
            or graph_payload.get("graph_runtime_effective_thread_id")
            or graph_payload.get("graph_thread_id")
            or graph_thread_id_for(conversation_id)
        )
        conversations.append(
            ConversationRecord(
                conversation_id=conversation_id,
                engagement_id=engagement_id,
                mission_id=mission_id,
                conversation_type=ConversationType.BRANCH if is_branch else ConversationType.PRIMARY,
                title=renamed_titles.get(conversation_id, f"{base_conversation_title} · Branch" if is_branch else base_conversation_title),
                status=_session_mission_status(session),
                runtime_session_id=session.session_id,
                graph_thread_id=effective_thread_id,
                root_task_id=session.root_task_id,
                active_graph_run_id=graph_run_id,
                parent_conversation_id=str((root_task.metadata if root_task else {}).get("source_session_id") or "") or None,
                fork_checkpoint_id=str((root_task.metadata if root_task else {}).get("fork_checkpoint_id") or "") or None,
                evidence_refs=session.evidence_refs,
                archived=_conversation_archived(events, conversation_id, session.session_id),
                created_at=session.created_at,
                updated_at=session.updated_at,
            )
        )
        graph_current_node = (
            project_host_event_phase(
                events,
                run_id=str(session.host_run_id or ""),
                fallback=str(graph_payload.get("current_node") or (root_task.phase if root_task else "")),
            )
            if session.host_run_id
            else str(graph_payload.get("current_node") or (root_task.phase if root_task else ""))
        )
        graph_runs.append(
            AgentGraphRunRecord(
                graph_run_id=graph_run_id,
                engagement_id=engagement_id,
                mission_id=mission_id,
                conversation_id=conversation_id,
                thread_id=effective_thread_id,
                backend=graph_backend,
                checkpoint_durable=checkpoint_durable,
                status=(
                    _graph_run_status(session.status)
                    if session_control_event is not None
                    and (graph_event is None or session_control_event.created_at >= graph_event.created_at)
                    else _graph_event_status(str(graph_payload.get("status") or ""))
                    if graph_event is not None
                    else _graph_run_status(session.status)
                ),
                entrypoint=(root_task.phase if root_task else "operator_intake") or "operator_intake",
                branch_id=str(runtime_trace.get("effective_branch_id") or (root_task.branch_id if root_task else "") or "main"),
                checkpoint_namespace=str(runtime_trace.get("checkpoint_namespace") or ""),
                checkpoint_id=(
                    checkpoint_ids[-1]
                    if checkpoint_ids
                    else session.checkpoint_refs[-1]
                    if session.checkpoint_refs
                    else None
                ),
                parent_graph_run_id=str((root_task.metadata if root_task else {}).get("source_graph_run_id") or "") or None,
                parent_checkpoint_id=str((root_task.metadata if root_task else {}).get("fork_checkpoint_id") or "") or None,
                host_run_id=session.host_run_id,
                current_node=graph_current_node or None,
                started_at=session.created_at,
                completed_at=session.updated_at if session.status in {"completed", "failed"} else None,
                created_at=session.created_at,
                updated_at=session.updated_at,
            )
        )


def _primary_session(sessions: tuple[AgentRuntimeSession, ...]) -> AgentRuntimeSession | None:
    non_branch = tuple(session for session in sessions if ":fork:" not in session.session_id)
    candidates = non_branch or sessions
    return min(
        candidates,
        key=lambda item: _utc_datetime(item.created_at),
    ) if candidates else None


def _latest_session_control_event(
    events: tuple[AgentEvent, ...],
    session_id: str,
) -> AgentEvent | None:
    controls = tuple(
        event
        for event in events
        if event.event_type in {"agent_runtime.session_paused", "agent_runtime.session_continued"}
        and str(event.payload.get("session_id") or "") == session_id
    )
    return max(
        controls,
        key=lambda event: (_utc_datetime(event.created_at), event.event_id),
    ) if controls else None


def _runtime_session_is_branch_for_mission(
    session: AgentRuntimeSession,
    mission_id: str,
    tasks_by_id: dict[str, AgentRuntimeTask],
) -> bool:
    root_task = tasks_by_id.get(session.root_task_id)
    if root_task is None or root_task.mission_id != mission_id:
        return False
    return bool(root_task.branch_id or root_task.source_task_id or ":fork:" in session.session_id)


def _session_mission_status(session: AgentRuntimeSession) -> MissionStatus:
    return {
        "active": MissionStatus.RUNNING,
        "paused": MissionStatus.PAUSED,
        "completed": MissionStatus.COMPLETED,
        "failed": MissionStatus.FAILED,
    }.get(session.status, MissionStatus.PLANNED)


def _mission_status_from_sessions(sessions: tuple[AgentRuntimeSession, ...]) -> MissionStatus:
    statuses = {_session_mission_status(session) for session in sessions}
    for status in (
        MissionStatus.WAITING_USER,
        MissionStatus.RUNNING,
        MissionStatus.PAUSED,
        MissionStatus.BUDGET_EXHAUSTED,
        MissionStatus.FAILED,
        MissionStatus.COMPLETED,
    ):
        if status in statuses:
            return status
    return MissionStatus.PLANNED


def _mission_status_from_runtime_tasks(
    tasks: tuple[AgentRuntimeTask, ...],
    *,
    fallback: MissionStatus,
) -> MissionStatus:
    """Keep product status aligned with production Workers after the graph returns.

    A terminal authoritative state (e.g. a succeeded Host run) must not be
    reverted to running by leftover planned/ready tasks that were materialized
    but never claimed (the graph can skip nodes once evidence is sufficient).
    Only genuinely running work keeps the mission running.
    """

    effective = tuple(
        task
        for task in tasks
        if not (task.worker_kind == "supervisor" and fallback is MissionStatus.COMPLETED)
    )
    if not effective:
        return fallback
    statuses = {task.status for task in effective}
    terminal_fallback = fallback in {
        MissionStatus.COMPLETED,
        MissionStatus.BUDGET_EXHAUSTED,
        MissionStatus.FAILED,
        MissionStatus.CANCELLED,
    }
    if "waiting_user" in statuses:
        return MissionStatus.WAITING_USER
    if "running" in statuses:
        return MissionStatus.RUNNING
    if terminal_fallback:
        if statuses.intersection({"blocked", "deferred"}):
            return MissionStatus.PAUSED
        # planned/ready leftovers must not resurrect a completed host run
        return fallback
    if statuses.intersection({"planned", "ready"}):
        return MissionStatus.RUNNING
    if statuses.intersection({"blocked", "deferred"}):
        return MissionStatus.PAUSED
    if "failed" in statuses:
        return MissionStatus.FAILED
    if statuses.issubset({"completed", "cancelled"}):
        return fallback
    return MissionStatus.PLANNED


def _host_mission_status(host_run: Any, sessions: tuple[AgentRuntimeSession, ...]) -> MissionStatus:
    run_status = str(getattr(getattr(host_run, "status", ""), "value", getattr(host_run, "status", "")))
    if run_status == "running":
        return MissionStatus.RUNNING
    if run_status == "succeeded":
        return MissionStatus.COMPLETED
    if run_status == "failed":
        return MissionStatus.FAILED
    if run_status == "budget_exhausted":
        return MissionStatus.BUDGET_EXHAUSTED
    if run_status == "cancelled":
        return MissionStatus.CANCELLED
    if run_status == "paused":
        return MissionStatus.PAUSED
    if run_status in {"prepared", "queued"}:
        return MissionStatus.PLANNED
    return _mission_status_from_sessions(sessions)


def _graph_run_status(status: str) -> GraphRunStatus:
    return {
        "active": GraphRunStatus.RUNNING,
        "paused": GraphRunStatus.PAUSED,
        "completed": GraphRunStatus.COMPLETED,
        "failed": GraphRunStatus.FAILED,
    }.get(status, GraphRunStatus.PLANNED)


def _mission_status_from_graph_run(graph_run: AgentGraphRunRecord) -> MissionStatus:
    """Project the authoritative LangGraph lifecycle into product status."""

    if graph_run.backend == "dependency_missing":
        return MissionStatus.PAUSED
    if graph_run.backend == "failed":
        return MissionStatus.FAILED
    return {
        GraphRunStatus.RUNNING: MissionStatus.RUNNING,
        GraphRunStatus.INTERRUPTED: MissionStatus.PAUSED,
        GraphRunStatus.PAUSED: MissionStatus.PAUSED,
        GraphRunStatus.COMPLETED: MissionStatus.COMPLETED,
        GraphRunStatus.FAILED: MissionStatus.FAILED,
    }.get(graph_run.status, MissionStatus.PLANNED)


def _product_conversation_status(
    conversation_status: MissionStatus,
    mission_status: MissionStatus,
) -> MissionStatus:
    """Reconcile a mission's sole conversation with its aggregate objective.

    Runtime pause/continue events used to remain sticky on the primary
    conversation after the authoritative Host run was cancelled. A terminal
    mission must win; otherwise a real Human Gate remains visible and a paused
    mission cannot look active.
    """

    terminal = {
        MissionStatus.COMPLETED,
        MissionStatus.BUDGET_EXHAUSTED,
        MissionStatus.FAILED,
        MissionStatus.CANCELLED,
    }
    if mission_status in terminal:
        return mission_status
    if conversation_status is MissionStatus.WAITING_USER:
        return conversation_status
    if mission_status is MissionStatus.WAITING_USER:
        return mission_status
    if mission_status is MissionStatus.PAUSED:
        return mission_status
    return conversation_status


def _aggregate_mission_graph_status(graph_runs: tuple[AgentGraphRunRecord, ...]) -> MissionStatus:
    """Aggregate primary and forked graph threads without losing live branches."""

    statuses = tuple(_mission_status_from_graph_run(item) for item in graph_runs)
    if MissionStatus.RUNNING in statuses:
        return MissionStatus.RUNNING
    if MissionStatus.PAUSED in statuses:
        return MissionStatus.PAUSED
    if statuses and all(item is MissionStatus.COMPLETED for item in statuses):
        return MissionStatus.COMPLETED
    if MissionStatus.FAILED in statuses:
        return MissionStatus.FAILED
    if MissionStatus.COMPLETED in statuses:
        return MissionStatus.COMPLETED
    return MissionStatus.PLANNED


def _graph_event_status(status: str) -> GraphRunStatus:
    return {
        "completed": GraphRunStatus.COMPLETED,
        "interrupted": GraphRunStatus.INTERRUPTED,
        "blocked": GraphRunStatus.PAUSED,
        # An advance that spent its whole step budget is unfinished, not stuck -- the
        # same mission reading as ``blocked``.  Without this entry the dict's default
        # would silently file it as PLANNED ("not started"), which is the one thing it
        # is not (2026-09-20, C.120).
        "step_budget_reached": GraphRunStatus.PAUSED,
        "failed": GraphRunStatus.FAILED,
    }.get(status, GraphRunStatus.PLANNED)


def _latest_conversation_graph_event(
    events: tuple[AgentEvent, ...],
    conversation_id: str,
    graph_run_id: str,
) -> AgentEvent | None:
    candidates = tuple(
        event
        for event in events
        if event.event_type in {
            "agent_framework.graph_run",
            "agent_framework.graph_dry_run",
            "agent_runtime.host_graph_forked",
        }
        and (
            event.graph_run_id == graph_run_id
            or event.conversation_id == conversation_id
            or str((event.payload.get("final_state") or {}).get("conversation_id") or "") == conversation_id
        )
    )
    return max(
        candidates,
        key=lambda item: (_utc_datetime(item.created_at), item.event_id),
    ) if candidates else None


def _host_target_binding(host_run: Any) -> TargetBinding:
    target = host_run.handoff.target
    return TargetBinding(
        asset_id=target.asset_id,
        domain=target.host,
        ip=target.ip,
        url=target.url,
        service=target.service,
        port=target.port,
        run_id=host_run.run_id,
    )


def _host_target_label(host_run: Any) -> str:
    target = host_run.handoff.target
    base = target.url or target.host or target.ip or target.asset_id
    return f"{base}:{target.port}" if target.port and f":{target.port}" not in str(base) else str(base)


def _engagement_goal(engagement: Any, events: tuple[AgentEvent, ...]) -> str:
    for event in reversed(events):
        if event.event_type != "operator_intake.committed":
            continue
        plan = event.payload.get("plan") if isinstance(event.payload.get("plan"), dict) else {}
        goal = str(plan.get("normalized_goal") or event.payload.get("operator_message") or "").strip()
        if goal:
            return goal
    roots = tuple(getattr(engagement.scope_snapshot, "allowed_roots", ()) or ())
    return f"Assess the authorized scope: {', '.join(roots)}"


def _engagement_title(engagement: Any, events: tuple[AgentEvent, ...]) -> str:
    goal = _engagement_goal(engagement, events)
    return goal if len(goal) <= 120 else f"{goal[:117]}..."


def _engagement_target_label(engagement: Any, events: tuple[AgentEvent, ...]) -> str:
    for event in reversed(events):
        if event.event_type != "operator_intake.committed":
            continue
        plan = event.payload.get("plan") if isinstance(event.payload.get("plan"), dict) else {}
        targets = plan.get("targets") if isinstance(plan.get("targets"), list) else []
        for target in targets:
            if not isinstance(target, dict):
                continue
            value = str(target.get("value") or target.get("host") or target.get("url") or "").strip()
            if value:
                port = str(target.get("port") or "").strip()
                return f"{value}:{port}" if port and f":{port}" not in value else value
    roots = tuple(getattr(engagement.scope_snapshot, "allowed_roots", ()) or ())
    return str(roots[0]) if roots else str(getattr(engagement, "engagement_id", "Agent"))


def _direct_host_entry(events: tuple[AgentEvent, ...]) -> bool:
    for event in reversed(events):
        if event.event_type != "operator_intake.committed":
            continue
        plan = event.payload.get("plan") if isinstance(event.payload.get("plan"), dict) else {}
        phase = str(plan.get("start_phase") or "").lower()
        return "host" in phase
    return False


def _selection_refs(
    events: tuple[AgentEvent, ...],
    *,
    event_type: str,
    key: str,
    mission_id: str,
    conversation_id: str,
) -> tuple[str, ...]:
    """Return the latest complete context selection for one Conversation branch."""

    for event in reversed(events):
        if event.event_type != event_type:
            continue
        if event.mission_id != mission_id or event.conversation_id != conversation_id:
            continue
        value = event.payload.get(key)
        if not isinstance(value, (list, tuple)):
            return ()
        return tuple(dict.fromkeys(str(item).strip() for item in value if str(item).strip()))
    return ()


def _conversation_archived(events: tuple[AgentEvent, ...], conversation_id: str, runtime_session_id: str) -> bool:
    for event in reversed(events):
        if event.event_type not in {
            "conversation.archived",
            "conversation.restored",
            "agent_runtime.session_archived",
        }:
            continue
        payload_conversation_id = str(event.payload.get("conversation_id") or event.conversation_id or "")
        payload_session_id = str(event.payload.get("session_id") or "")
        if conversation_id and payload_conversation_id == conversation_id:
            return event.event_type != "conversation.restored"
        if runtime_session_id and payload_session_id == runtime_session_id:
            return event.event_type != "conversation.restored"
    return False


def _session_evidence_refs(sessions: tuple[AgentRuntimeSession, ...]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(ref for session in sessions for ref in session.evidence_refs))


def _runtime_mission_evidence_refs(
    events: tuple[AgentEvent, ...],
    *,
    mission_id: str,
    conversation_id: str,
    run_ids: set[str],
) -> tuple[str, ...]:
    """Union every target-session evidence reference for one Mission.

    ``AgentRuntimeSession.evidence_refs`` is deliberately capped for lightweight
    session rows. A completed Host mission with 232 evidence refs therefore
    appeared as 64 in Mission detail. The full mission projection already holds
    the event stream, so it can derive the exact set without another store read.
    """

    refs: dict[str, None] = {}
    for event in events:
        if not (
            event.mission_id == mission_id
            or event.conversation_id == conversation_id
            or (event.run_id and event.run_id in run_ids)
        ):
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        candidates: list[Any] = [*event.evidence_refs, *(payload.get("evidence_refs") or ())]
        for result in (
            payload.get("recent_results")
            or payload.get("tool_actions")
            or ()
        ):
            if isinstance(result, dict):
                candidates.extend(result.get("evidence_refs") or ())
        for ref in candidates:
            if hasattr(ref, "evidence_id"):
                ref_id = str(getattr(ref, "evidence_id", "") or "")
            elif isinstance(ref, dict):
                ref_id = str(ref.get("evidence_id") or ref.get("id") or "")
            else:
                ref_id = str(ref or "")
            if ref_id:
                refs[ref_id] = None
    return tuple(refs)


def _mission_report_projection_fields(
    events: tuple[AgentEvent, ...],
    *,
    engagement_id: str,
    mission_id: str,
    conversation_id: str,
) -> dict[str, Any]:
    lifecycle = project_report_lifecycle(
        events,
        engagement_id=engagement_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
    )
    # Conversation rows describe the operator's result deliverable. Audit
    # reports are a separate document kind and may be newer; letting them win
    # here made the task card point at an audit document while the Reports page
    # opened the results document (R84: 48ce audit vs f164 results).
    results_revisions = tuple(
        revision
        for revision in lifecycle.revisions
        if str(
            (lifecycle_report_payload(events, revision.report_id) or {}).get(
                "report_kind"
            )
            or "results"
        )
        == "results"
    )
    current = next(
        (
            revision
            for revision in results_revisions
            if revision.status not in {"superseded", "deleted"}
        ),
        results_revisions[0] if results_revisions else lifecycle.latest,
    )
    if current is None or current.status == "superseded":
        return {"report_id": None, "report_status": None, "report_revision": 0}
    return {
        "report_id": current.report_id,
        "report_status": current.status,
        "report_revision": current.revision,
    }

def _mission_has_live_runtime_task(tasks: tuple[AgentRuntimeTask, ...]) -> bool:
    return any(str(getattr(task, "status", "") or "") == "running" for task in tasks)


def _product_mission_status(
    current: MissionStatus,
    *,
    mission_id: str,
    tasks: tuple[AgentRuntimeTask, ...],
    host_terminal: MissionStatus | None,
) -> MissionStatus:
    """Resolve the final product status after graph/runtime overrides.

    A terminal Host run is the product authority: leftover planned/ready tasks
    or an idle graph continuation must not resurrect a completed Host mission
    into running. Only a genuinely running runtime task keeps it running.
    """
    if current in {MissionStatus.WAITING_USER, MissionStatus.PAUSED}:
        return current
    if current is MissionStatus.RUNNING:
        if host_terminal is not None and not _mission_has_live_runtime_task(tasks):
            return _mission_status_from_runtime_tasks(tasks, fallback=host_terminal)
        return current
    if host_terminal is not None:
        return _mission_status_from_runtime_tasks(tasks, fallback=host_terminal)
    return _mission_status_from_runtime_tasks(tasks, fallback=current)
