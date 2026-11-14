"""G28: incremental explicit-task projection stays identical to full replay."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.agent_runtime import (
    AgentRuntimeContextWindow,
    AgentRuntimeTaskCreateRequest,
    build_runtime_explicit_tasks,
    task_from_create_request,
)


def _window() -> AgentRuntimeContextWindow:
    return AgentRuntimeContextWindow(
        schema_version="netsec.agent_context_window/1",
        strategy="lightweight",
        max_context_tokens=1,
        estimated_input_tokens=0,
        retained_tokens=0,
        compressed_tokens=0,
        raw_item_count=0,
        retained_item_count=0,
        compressed_item_count=0,
        overflow_state="ok",
        pinned_refs=(),
        sections=(),
    )


def _events(store, engagement_id: str, count: int):
    events = []
    for index in range(count):
        created = task_from_create_request(
            engagement_id=engagement_id,
            current_phase="subagent",
            request=AgentRuntimeTaskCreateRequest(
                agent_role="subagent",
                status="ready",
                mission_id="",
                conversation_id=f"conv-{index}",
                graph_run_id="",
                parent_mission_id="",
                title=f"task-{index}",
                objective=f"objective {index}",
                phase="subagent",
                worker_kind="subagent",
                parent_task_id=None,
                target_asset_ids=(),
                host_run_id=None,
                context_fingerprint="",
                priority=50,
                actor_id="agent_worker",
                metadata={"source": "test", "seq": index},
            ),
        )
        event = store.append_event(
            engagement_id,
            event_type="agent_runtime.task_created",
            actor="agent_worker",
            payload={"task": created.model_dump(mode="json"), "source": "test"},
        )
        events.append(event)
        updated = store.append_event(
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor="agent_worker",
            payload={
                "task_id": created.task_id,
                "update": {
                    "status": "completed",
                    "summary": f"done {index}",
                    "metadata": {"seq": index},
                },
            },
        )
        events.append(updated)
    return tuple(events)


def test_cold_projection_rebuilds_from_full_events_beyond_600_window() -> None:
    """A process restart loses the in-memory projection; the rebuild must NOT
    use only the 600-event recent window, or early task_created events for
    persistent run agents fall outside it and the daemon deadlocks."""
    from netsec_control_plane import InMemoryControlPlaneStore
    from netsec_control_plane.engagements import EngagementCreateRequest

    store = InMemoryControlPlaneStore()
    engagement_id = "eng-proj-cold-1"
    store.create_engagement(
        EngagementCreateRequest(engagement_id=engagement_id, root_domains=("example.test",))
    )
    # A run-agent style task created FIRST, well outside any 600-event window.
    run_agent = task_from_create_request(
        engagement_id=engagement_id,
        current_phase="host_context_bootstrap",
        request=AgentRuntimeTaskCreateRequest(
            agent_role="host_pentest",
            status="ready",
            mission_id="mission-1",
            conversation_id="conv-run-agent",
            graph_run_id="graph-1",
            parent_mission_id="",
            title="Coordinate Host Pentest proof-loop",
            objective="Drive Stage 2",
            phase="host_context_bootstrap",
            worker_kind="host_pentest",
            parent_task_id=None,
            target_asset_ids=("asset-1",),
            host_run_id="host-run-1",
            context_fingerprint="",
            priority=92,
            actor_id="agent_worker",
            metadata={
                "target_agent_task": True,
                "execution_owner": "agent_worker",
                "source": "agent_framework_service_handler",
            },
        ),
    )
    store.append_event(
        engagement_id,
        event_type="agent_runtime.task_created",
        actor="agent_worker",
        payload={"task": run_agent.model_dump(mode="json"), "source": "agent_framework_service_handler"},
    )
    # 700 filler task events push the run-agent creation far outside a
    # 600-event window.
    _events(store, engagement_id, 700)
    from fastapi.testclient import TestClient

    from netsec_control_plane import create_app

    client = TestClient(create_app(store=store))
    resp = client.get(f"/engagements/{engagement_id}/agent-runtime")
    assert resp.status_code == 200
    tasks = resp.json()["tasks"]
    run_agents = [
        task
        for task in tasks
        if (task.get("metadata") or {}).get("target_agent_task") is True
    ]
    assert len(run_agents) == 1, [t.get("task_id") for t in tasks if t.get("metadata", {}).get("execution_owner") == "agent_worker"]
    assert run_agents[0]["task_id"] == run_agent.task_id
    assert run_agents[0]["status"] == "ready"


def test_incremental_projection_matches_full_replay() -> None:
    from netsec_control_plane import InMemoryControlPlaneStore
    from netsec_control_plane.engagements import EngagementCreateRequest

    store = InMemoryControlPlaneStore()
    engagement_id = "eng-proj-1"
    store.create_engagement(
        EngagementCreateRequest(engagement_id=engagement_id, root_domains=("example.test",))
    )
    events = _events(store, engagement_id, 3)

    full = build_runtime_explicit_tasks(
        engagement_id=engagement_id,
        events=events,
        current_phase="subagent",
        context_window=_window(),
    )
    assert len(full) == 3
    assert all(task.status == "completed" for task in full)

    # Simulate a warm projection that already saw the first two tasks, then
    # apply only the third task's events incrementally.
    def _event_task_id(event):
        payload = event.payload if isinstance(event.payload, dict) else {}
        if payload.get("task_id"):
            return str(payload["task_id"])
        task = payload.get("task")
        if isinstance(task, dict) and task.get("task_id"):
            return str(task["task_id"])
        return ""

    first_two = [event for event in events if _event_task_id(event) in {full[0].task_id, full[1].task_id}]
    base = build_runtime_explicit_tasks(
        engagement_id=engagement_id,
        events=tuple(first_two),
        current_phase="subagent",
        context_window=_window(),
    )
    remaining = tuple(event for event in events if _event_task_id(event) not in {full[0].task_id, full[1].task_id})
    incremental = build_runtime_explicit_tasks(
        engagement_id=engagement_id,
        events=remaining,
        current_phase="subagent",
        context_window=_window(),
        base_tasks=base,
    )
    assert {task.task_id for task in incremental} == {task.task_id for task in full}
    for task in incremental:
        match = next(item for item in full if item.task_id == task.task_id)
        assert task.status == match.status == "completed"
        assert task.metadata.get("seq") == match.metadata.get("seq")
        assert task.metadata.get("last_summary") == match.metadata.get("last_summary")


def test_projection_does_not_replay_a_terminal_task_into_open_state() -> None:
    from netsec_control_plane import InMemoryControlPlaneStore
    from netsec_control_plane.engagements import EngagementCreateRequest

    store = InMemoryControlPlaneStore()
    engagement_id = "eng-projection-terminal-1"
    store.create_engagement(
        EngagementCreateRequest(engagement_id=engagement_id, root_domains=("example.test",))
    )
    created = task_from_create_request(
        engagement_id=engagement_id,
        current_phase="host_pentest",
        request=AgentRuntimeTaskCreateRequest(
            agent_role="host_pentest",
            status="ready",
            mission_id="",
            conversation_id="conversation-terminal",
            graph_run_id="",
            parent_mission_id="",
            title="Terminal projection task",
            objective="Remain terminal even if stale events arrive later.",
            phase="host_pentest",
            worker_kind="host_pentest",
            parent_task_id=None,
            target_asset_ids=(),
            host_run_id="host-run",
            context_fingerprint="",
            priority=80,
            actor_id="agent_worker",
            metadata={"source": "test"},
        ),
    )
    events = [
        store.append_event(
            engagement_id,
            event_type="agent_runtime.task_created",
            actor="agent_worker",
            payload={"task": created.model_dump(mode="json")},
        ),
        store.append_event(
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor="agent_worker",
            payload={
                "task_id": created.task_id,
                "update": {"status": "cancelled", "summary": "operator cancelled"},
            },
        ),
        store.append_event(
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor="agent_worker",
            payload={
                "task_id": created.task_id,
                "update": {"status": "ready", "summary": "stale revive"},
            },
        ),
        store.append_event(
            engagement_id,
            event_type="agent_runtime.task_released",
            actor="agent_worker",
            payload={
                "task_id": created.task_id,
                "status": "failed",
                "reason": "stale fallback release",
            },
        ),
    ]

    tasks = build_runtime_explicit_tasks(
        engagement_id=engagement_id,
        events=tuple(events),
        current_phase="host_pentest",
        context_window=_window(),
    )
    task = next(item for item in tasks if item.task_id == created.task_id)

    assert task.status == "cancelled"


def test_control_plane_host_rearm_can_reopen_a_failed_target_agent_task() -> None:
    from netsec_control_plane import InMemoryControlPlaneStore
    from netsec_control_plane.engagements import EngagementCreateRequest

    store = InMemoryControlPlaneStore()
    engagement_id = "eng-projection-host-rearm-1"
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id=engagement_id,
            root_domains=("example.test",),
        )
    )
    created = task_from_create_request(
        engagement_id=engagement_id,
        current_phase="host_pentest",
        request=AgentRuntimeTaskCreateRequest(
            agent_role="host_pentest",
            status="ready",
            mission_id="",
            conversation_id="host-conversation",
            graph_run_id="host-graph",
            parent_mission_id="",
            title="Host target run agent",
            objective="continue host target loop",
            phase="host_pentest",
            worker_kind="host_pentest",
            parent_task_id=None,
            target_asset_ids=(),
            host_run_id="host-run-1",
            context_fingerprint="",
            priority=50,
            actor_id="agent_worker",
            metadata={
                "source": "host_target_loop_bootstrap",
                "target_agent_task": True,
                "host_target_loop": True,
                "agent_loop": "host_target_session_v1",
            },
        ),
    )
    events = [
        store.append_event(
            engagement_id,
            event_type="agent_runtime.task_created",
            actor="agent_worker",
            payload={"task": created.model_dump(mode="json")},
        ),
        store.append_event(
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor="agent_worker",
            payload={
                "task_id": created.task_id,
                "update": {
                    "status": "failed",
                    "metadata": {"failure_category": "contract_repair_exhausted"},
                },
            },
        ),
        store.append_event(
            engagement_id,
            event_type="agent_runtime.task_updated",
            actor="operator",
            payload={
                "authority": "control_plane_host_stage_sync",
                "task_id": created.task_id,
                "update": {
                    "status": "ready",
                    "blockers": [],
                    "next_action": "start_host_target_goal_loop",
                    "metadata": {
                        "failure_category": "",
                        "host_target_rearm_reason": "activate_host_mission_graph",
                    },
                },
            },
        ),
    ]

    tasks = build_runtime_explicit_tasks(
        engagement_id=engagement_id,
        events=tuple(events),
        current_phase="host_pentest",
        context_window=_window(),
    )
    task = next(item for item in tasks if item.task_id == created.task_id)

    assert task.status == "ready"
    assert task.next_action == "start_host_target_goal_loop"
    assert task.metadata["failure_category"] == ""
    assert task.metadata["host_target_rearm_reason"] == (
        "activate_host_mission_graph"
    )


def test_api_runtime_snapshot_consistent_across_projection_warmup() -> None:
    """First call rebuilds the projection; second call must return identical tasks."""
    from fastapi.testclient import TestClient

    from netsec_control_plane import create_app

    client = TestClient(create_app())
    engagement_id = "eng-proj-api-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "subagent",
            "worker_kind": "subagent",
            "title": "probe",
            "objective": "probe channel",
            "actor_id": "agent_worker",
        },
    )
    assert created.status_code == 200
    first = client.get(f"/engagements/{engagement_id}/agent-runtime?lightweight=1").json()
    second = client.get(f"/engagements/{engagement_id}/agent-runtime?lightweight=1").json()
    assert first["tasks"] == second["tasks"]
    assert any(task["title"] == "probe" for task in first["tasks"])
