from __future__ import annotations

from datetime import datetime, timezone

from netsec_v2_contracts import AgentEvent

from netsec_control_plane.agent_graph import (
    build_agent_graph_snapshot,
    render_graph_text,
)
from netsec_control_plane.agent_runtime import (
    AgentRuntimeContextWindow,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    AgentRuntimeTaskClaimRequest,
    claimable_task_from_snapshot,
)


def _event(
    event_id: str,
    event_type: str,
    payload: dict[str, object],
    *,
    actor: str = "test",
) -> AgentEvent:
    return AgentEvent(
        event_id=event_id,
        engagement_id="eng-graph",
        event_type=event_type,
        actor=actor,
        payload=payload,
        created_at=datetime.now(timezone.utc),
    )


def _runtime_task(
    *,
    task_id: str,
    status: str,
    metadata: dict[str, object] | None = None,
) -> AgentRuntimeTask:
    return AgentRuntimeTask(
        task_id=task_id,
        engagement_id="eng-graph",
        mission_id="",
        conversation_id=f"conv-{task_id}",
        graph_run_id="",
        agent_role="web_asset_intelligence",
        title=task_id,
        objective="test objective",
        status=status,
        phase="subagent",
        worker_kind="subagent",
        session_id=f"conv-{task_id}",
        metadata=dict(metadata or {}),
    )


def _runtime_snapshot(tasks: tuple[AgentRuntimeTask, ...]) -> AgentRuntimeSnapshot:
    return AgentRuntimeSnapshot(
        engagement_id="eng-graph",
        current_phase="subagent",
        current_task_id=tasks[0].task_id if tasks else "",
        sessions=(),
        tasks=tasks,
        workers=(),
        context_window=AgentRuntimeContextWindow(strategy="test"),
        metrics={},
        warnings=(),
        recommended_actions=(),
    )


def test_agent_graph_projection_tracks_spawn_message_finish_and_stop() -> None:
    events = (
        _event(
            "e1",
            "agent_graph.registered",
            {
                "agent_id": "subagent_abc",
                "parent_id": "task.parent",
                "name": "SQLi Validator",
                "role": "subagent",
                "worker_kind": "subagent",
                "task_id": "task.sub",
                "skills": ["sql_injection"],
                "objective": "validate candidate SQLi channels",
            },
        ),
        _event(
            "e2",
            "agent_graph.completed",
            {
                "agent_id": "subagent_abc",
                "task_id": "task.sub",
                "success": True,
                "result_summary": "Confirmed one reflected SQLi channel on /search?id=",
                "findings": ["/search?id= param is injectable"],
                "final_recommendations": ["hand off to Stage 2 validation"],
                "report_to_parent": True,
            },
        ),
        _event(
            "e3",
            "agent_graph.stopped",
            {"agent_id": "subagent_abc", "cascade": True, "reason": "already completed"},
        ),
    )
    snapshot = build_agent_graph_snapshot(engagement_id="eng-graph", events=events)
    agents_by_id = {agent.agent_id: agent for agent in snapshot.agents}
    assert "subagent_abc" in agents_by_id
    assert agents_by_id["subagent_abc"].parent_id == "task.parent"
    assert agents_by_id["subagent_abc"].status == "stopped"
    assert agents_by_id["subagent_abc"].message_count == 1
    assert agents_by_id["subagent_abc"].pending_message_count == 0
    assert agents_by_id["subagent_abc"].metadata.get("completion_summary", "").startswith(
        "Confirmed one reflected"
    )
    assert snapshot.summary["total"] == 1
    assert "subagent_abc" in render_graph_text(snapshot)


def test_agent_message_delivery_marks_pending_and_consumption_clears_it() -> None:
    events = (
        _event(
            "e1",
            "agent_graph.registered",
            {
                "agent_id": "subagent_abc",
                "parent_id": "task.parent",
                "name": "Child",
                "role": "subagent",
                "worker_kind": "subagent",
                "task_id": "task.sub",
            },
        ),
        _event(
            "e2",
            "agent_graph.message_delivered",
            {
                "message_id": "msg_1",
                "target_agent_id": "subagent_abc",
                "from_agent_id": "task.parent",
                "message_type": "instruction",
                "priority": "high",
                "content": "Please also check the JSON body channel.",
            },
        ),
    )
    snapshot = build_agent_graph_snapshot(engagement_id="eng-graph", events=events)
    agent = next(item for item in snapshot.agents if item.agent_id == "subagent_abc")
    assert agent.pending_message_count == 1
    assert snapshot.messages[0].message_type == "instruction"

    consumed = build_agent_graph_snapshot(
        engagement_id="eng-graph",
        events=(
            *events,
            _event(
                "e3",
                "agent_graph.message_consumed",
                {"message_id": "msg_1", "target_agent_id": "subagent_abc"},
            ),
        ),
    )
    agent = next(item for item in consumed.agents if item.agent_id == "subagent_abc")
    assert agent.pending_message_count == 0
    assert consumed.messages[0].consumed_at is not None


def test_waiting_agent_task_is_claimable_only_when_inbox_has_messages() -> None:
    parked_empty = _runtime_task(
        task_id="task.parent",
        status="waiting_agent",
        metadata={"agent_wait_state": "parked", "agent_pending_messages": 0},
    )
    claim = AgentRuntimeTaskClaimRequest(
        agent_role="web_asset_intelligence",
        worker_kind="subagent",
        execution_owner="agent_worker",
        worker_id="worker-1",
        holder_id="holder-1",
        ttl_seconds=1800,
        actor_id="test",
    )
    claimed, skipped, reason = claimable_task_from_snapshot(
        _runtime_snapshot((parked_empty,)),
        claim,
    )
    assert claimed is None
    assert skipped == ("task.parent",)
    assert "no ready runtime task" in reason

    parked_with_inbox = _runtime_task(
        task_id="task.parent",
        status="waiting_agent",
        metadata={
            "agent_wait_state": "parked",
            "agent_pending_messages": 1,
            "agent_inbox_messages": ["[Message msg_1 | from subagent_abc | type=completion]"],
        },
    )
    claimed, skipped, reason = claimable_task_from_snapshot(
        _runtime_snapshot((parked_with_inbox,)),
        claim,
    )
    assert claimed is not None
    assert claimed.task_id == "task.parent"
    assert skipped == ()


def test_agent_spawn_task_keeps_parent_lineage_and_normal_claimability() -> None:
    child = _runtime_task(task_id="task.sub", status="ready")
    child = child.model_copy(
        update={
            "parent_task_id": "task.parent",
            "metadata": {
                "source": "agent_spawn",
                "agent_graph_parent": "task.parent",
                "skills": ["sql_injection"],
            },
        }
    )
    claim = AgentRuntimeTaskClaimRequest(
        agent_role="web_asset_intelligence",
        worker_kind="subagent",
        execution_owner="agent_worker",
        worker_id="worker-1",
        holder_id="holder-1",
        ttl_seconds=1800,
        actor_id="test",
    )
    claimed, _skipped, _reason = claimable_task_from_snapshot(
        _runtime_snapshot((child,)),
        claim,
    )
    assert claimed is not None
    assert claimed.parent_task_id == "task.parent"
