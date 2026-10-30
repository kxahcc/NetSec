from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.app import (  # noqa: E402
    _run_control_plane_global_graph_continuation,
    _run_control_plane_host_graph_continuation,
    _schedule_control_plane_graph_continuation,
)
from netsec_control_plane.engagements import EngagementCreateRequest  # noqa: E402
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402


def _response(status: str = "waiting_worker", executed: int = 1) -> SimpleNamespace:
    return SimpleNamespace(
        status=status,
        metrics={"executed_node_count": executed},
        state=SimpleNamespace(
            state=SimpleNamespace(
                mission_id="mission-1",
                conversation_id="conversation-1",
                graph_run_id="graph-run-1",
            )
        ),
    )


def test_control_plane_continuation_is_bounded(monkeypatch) -> None:
    from netsec_control_plane import app as app_module

    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-continuation", root_domains=("example.test",))
    )
    calls: list[dict[str, object]] = []

    def fake_run_host_stage_framework(**kwargs: object) -> SimpleNamespace:
        calls.append(dict(kwargs))
        return _response(status="running", executed=1)

    monkeypatch.setattr(
        app_module,
        "_run_host_stage_framework",
        fake_run_host_stage_framework,
    )

    _run_control_plane_host_graph_continuation(
        engagement_id="eng-continuation",
        run_id="run-continuation",
        actor_id="worker",
        report_id="report-1",
        runtime=SimpleNamespace(active_store=store),
    )

    assert len(calls) == 3
    assert all(call["run_id"] == "run-continuation" for call in calls)
    assert [
        event.event_type
        for event in store.list_events("eng-continuation")
        if event.event_type == "agent_runtime.graph_continuation_completed"
    ] == ["agent_runtime.graph_continuation_completed"] * 3


def test_worker_report_schedules_projection_continuation_once() -> None:
    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-continuation", root_domains=("example.test",))
    )
    submitted: list[object] = []
    runtime = SimpleNamespace(
        active_settings=SimpleNamespace(agent_worker_execution_mode="projection"),
        active_store=store,
        graph_continuation_in_flight=set(),
        graph_continuation_lock=__import__("threading").RLock(),
        graph_continuation_executor=SimpleNamespace(submit=submitted.append),
    )
    task = SimpleNamespace(
        task_id="task-run-agent",
        host_run_id="run-continuation",
        mission_id="mission-1",
        conversation_id="conversation-1",
        graph_run_id="graph-run-1",
        metadata={"host_stage_run_agent": True},
    )

    _schedule_control_plane_graph_continuation(
        engagement_id="eng-continuation",
        task=task,
        actor_id="worker",
        report_id="report-1",
        runtime=runtime,
    )
    _schedule_control_plane_graph_continuation(
        engagement_id="eng-continuation",
        task=task,
        actor_id="worker",
        report_id="report-2",
        runtime=runtime,
    )

    assert len(submitted) == 1
    scheduled = [
        event
        for event in store.list_events("eng-continuation")
        if event.event_type == "agent_runtime.graph_continuation_scheduled"
    ]
    assert len(scheduled) == 1
    assert scheduled[0].payload["report_id"] == "report-1"
    assert runtime.graph_continuation_in_flight == {("eng-continuation", "run-continuation")}


def test_execution_mode_daemon_does_not_schedule_control_plane_continuation() -> None:
    submitted: list[object] = []
    runtime = SimpleNamespace(
        active_settings=SimpleNamespace(agent_worker_execution_mode="execution"),
        active_store=InMemoryControlPlaneStore(),
        graph_continuation_in_flight=set(),
        graph_continuation_lock=__import__("threading").RLock(),
        graph_continuation_executor=SimpleNamespace(submit=submitted.append),
    )
    task = SimpleNamespace(
        task_id="task-run-agent",
        host_run_id="run-continuation",
        mission_id="mission-1",
        conversation_id="conversation-1",
        graph_run_id="graph-run-1",
        metadata={"host_stage_run_agent": True},
    )

    _schedule_control_plane_graph_continuation(
        engagement_id="eng-continuation",
        task=task,
        actor_id="worker",
        report_id="report-1",
        runtime=runtime,
    )

    assert submitted == []


def test_control_plane_global_continuation_runs_product_graph(monkeypatch) -> None:
    from netsec_control_plane import app as app_module

    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-global", root_domains=("example.test",))
    )
    calls: list[dict[str, object]] = []

    def fake_execute_engagement_agent_graph(*args: object, **kwargs: object) -> SimpleNamespace:
        calls.append({"args": args, **kwargs})
        return SimpleNamespace(
            graph_run=SimpleNamespace(status="waiting_worker"),
            state=SimpleNamespace(
                global_state=SimpleNamespace(
                    mission_id="mission-global",
                    conversation_id="conversation-global",
                    graph_run_id="graph-run-global",
                )
            ),
        )

    monkeypatch.setattr(
        app_module,
        "_execute_engagement_agent_graph",
        fake_execute_engagement_agent_graph,
    )

    _run_control_plane_global_graph_continuation(
        engagement_id="eng-global",
        actor_id="worker",
        report_id="report-global",
        runtime=SimpleNamespace(active_store=store),
    )

    assert len(calls) == 1
    assert calls[0]["args"][0] == "eng-global"
    completed = [
        event
        for event in store.list_events("eng-global")
        if event.event_type == "agent_runtime.graph_continuation_completed"
    ]
    assert len(completed) == 1
    assert completed[0].payload["scope"] == "global"


def test_worker_report_schedules_global_continuation_when_generation_is_ready(
    monkeypatch,
) -> None:
    from netsec_control_plane import app as app_module

    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-global", root_domains=("example.test",))
    )
    task = SimpleNamespace(
        task_id="task-global",
        host_run_id=None,
        mission_id="mission-global",
        conversation_id="conversation-global",
        graph_run_id="graph-run-global",
        status="completed",
        metadata={
            "source": "agent_framework_service_handler",
            "graph_node_id": "web_surface_assessment",
        },
    )
    monkeypatch.setattr(
        app_module,
        "current_engagement_agent_runtime",
        lambda *_args, **_kwargs: SimpleNamespace(tasks=(task,)),
    )
    submitted: list[object] = []
    runtime = SimpleNamespace(
        active_settings=SimpleNamespace(agent_worker_execution_mode="projection"),
        active_model_config_store=None,
        active_store=store,
        graph_continuation_in_flight=set(),
        graph_continuation_lock=__import__("threading").RLock(),
        graph_continuation_executor=SimpleNamespace(submit=submitted.append),
    )

    _schedule_control_plane_graph_continuation(
        engagement_id="eng-global",
        task=task,
        actor_id="worker",
        report_id="report-global",
        runtime=runtime,
    )

    assert len(submitted) == 1
    scheduled = [
        event
        for event in store.list_events("eng-global")
        if event.event_type == "agent_runtime.graph_continuation_scheduled"
    ]
    assert len(scheduled) == 1
    assert scheduled[0].payload["scope"] == "global"
