from __future__ import annotations

import sys
import time
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.app import (  # noqa: E402
    _run_control_plane_global_graph_continuation,
    _run_control_plane_host_graph_continuation,
    _schedule_control_plane_graph_continuation,
    _schedule_control_plane_worker_after_graph,
)
from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.engagements import EngagementCreateRequest  # noqa: E402
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
)
from netsec_control_plane.server import ServerSettings  # noqa: E402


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


def test_worker_report_runs_projection_host_continuation_inline(monkeypatch) -> None:
    from netsec_control_plane import app as app_module

    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-continuation", root_domains=("example.test",))
    )
    continuation_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        app_module,
        "_run_control_plane_host_graph_continuation",
        lambda **kwargs: continuation_calls.append(dict(kwargs)),
    )
    runtime = SimpleNamespace(
        active_settings=SimpleNamespace(agent_worker_execution_mode="projection"),
        active_store=store,
        graph_continuation_in_flight=set(),
        graph_continuation_lock=__import__("threading").RLock(),
        graph_continuation_executor=SimpleNamespace(submit=lambda *_args: None),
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
        report_id="report-2",
        runtime=runtime,
    )

    assert len(continuation_calls) == 1
    assert continuation_calls[0]["run_id"] == "run-continuation"
    scheduled = [
        event
        for event in store.list_events("eng-continuation")
        if event.event_type == "agent_runtime.graph_continuation_scheduled"
    ]
    assert len(scheduled) == 1
    assert scheduled[0].payload["report_id"] == "report-2"
    assert runtime.graph_continuation_in_flight == set()


def test_persistent_target_loop_owns_its_graph_without_legacy_continuation(
    monkeypatch,
) -> None:
    from netsec_control_plane import app as app_module

    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-target-loop",
            root_domains=("example.test",),
        )
    )
    continuation_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        app_module,
        "_run_control_plane_host_graph_continuation",
        lambda **kwargs: continuation_calls.append(dict(kwargs)),
    )
    runtime = SimpleNamespace(
        active_settings=SimpleNamespace(agent_worker_execution_mode="projection"),
        active_store=store,
        graph_continuation_in_flight=set(),
        graph_continuation_lock=__import__("threading").RLock(),
        graph_continuation_executor=SimpleNamespace(submit=lambda *_args: None),
    )
    task = SimpleNamespace(
        task_id="task-target-loop",
        host_run_id="run-target-loop",
        mission_id="mission-1",
        conversation_id="conversation-1",
        graph_run_id="graph-run-1",
        metadata={"host_target_loop": True},
    )

    _schedule_control_plane_graph_continuation(
        engagement_id="eng-target-loop",
        task=task,
        actor_id="worker",
        report_id="report-target",
        runtime=runtime,
    )

    assert continuation_calls == []
    assert not any(
        event.event_type == "agent_runtime.graph_continuation_scheduled"
        for event in store.list_events("eng-target-loop")
    )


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
    continuation_calls: list[dict[str, object]] = []
    monkeypatch.setattr(
        app_module,
        "_run_control_plane_global_graph_continuation",
        lambda **kwargs: continuation_calls.append(dict(kwargs)),
    )
    runtime = SimpleNamespace(
        active_settings=SimpleNamespace(agent_worker_execution_mode="projection"),
        active_model_config_store=None,
        active_store=store,
        graph_continuation_in_flight=set(),
        graph_continuation_lock=__import__("threading").RLock(),
        graph_continuation_executor=SimpleNamespace(submit=lambda *_args: None),
    )

    _schedule_control_plane_graph_continuation(
        engagement_id="eng-global",
        task=task,
        actor_id="worker",
        report_id="report-global",
        runtime=runtime,
    )

    assert len(continuation_calls) == 1
    assert continuation_calls[0]["engagement_id"] == "eng-global"
    scheduled = [
        event
        for event in store.list_events("eng-global")
        if event.event_type == "agent_runtime.graph_continuation_scheduled"
    ]
    assert len(scheduled) == 1
    assert scheduled[0].payload["scope"] == "global"


def test_projection_graph_pass_schedules_one_control_plane_worker(monkeypatch) -> None:
    from netsec_control_plane import app as app_module

    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-worker", root_domains=("example.test",))
    )
    task = SimpleNamespace(
        task_id="task-ready",
        host_run_id="run-worker",
        mission_id="mission-worker",
        conversation_id="conversation-worker",
        graph_run_id="graph-run-worker",
        status="ready",
        worker_kind="host_pentest",
        metadata={"execution_owner": "agent_worker"},
    )
    monkeypatch.setattr(
        app_module,
        "current_engagement_agent_runtime",
        lambda *_args, **_kwargs: SimpleNamespace(tasks=(task,)),
    )
    runner_configs: list[object] = []

    def fake_run_agent_worker_runner(config: object, **_kwargs: object) -> SimpleNamespace:
        runner_configs.append(config)
        return SimpleNamespace(
            claimed_count=1,
            completed_count=1,
            failed_count=0,
            stop_reason="completed",
        )

    monkeypatch.setattr(
        app_module,
        "run_agent_worker_runner",
        fake_run_agent_worker_runner,
    )
    submitted: list[object] = []
    runtime = SimpleNamespace(
        active_settings=SimpleNamespace(
            agent_worker_execution_mode="projection",
            port=8000,
            runtime_config_path="configs/runtime.defaults.yaml",
            tools_path="configs/tool-registry.yaml",
            agent_worker_max_turns_per_task=24,
            agent_worker_max_total_turns_per_task=360,
            agent_worker_execute_tools=True,
        ),
        active_model_config_store=SimpleNamespace(secret_path="runtime/secrets/model-provider.env"),
        active_mcp_connector_store=SimpleNamespace(catalog_path=lambda: "runtime/config/mcp-connectors.yaml"),
        active_store=store,
        graph_continuation_lock=__import__("threading").RLock(),
        graph_continuation_executor=SimpleNamespace(submit=submitted.append),
        control_plane_worker_in_flight=set(),
        control_plane_worker_stop=__import__("threading").Event(),
    )

    _schedule_control_plane_worker_after_graph(
        engagement_id="eng-worker",
        actor_id="control_plane",
        source="host_graph",
        runtime=runtime,
    )
    _schedule_control_plane_worker_after_graph(
        engagement_id="eng-worker",
        actor_id="control_plane",
        source="host_graph",
        runtime=runtime,
    )

    assert len(submitted) == 1
    assert runtime.control_plane_worker_in_flight == {("eng-worker", "task-ready")}
    submitted[0]()
    assert len(runner_configs) == 1
    runner_config = runner_configs[0]
    assert runner_config.engagement_id == "eng-worker"
    assert runner_config.max_tasks == 1
    assert runner_config.control_plane_url == "http://127.0.0.1:8000"
    # The graph pass itself scheduled exactly one worker.  Executing it may
    # schedule a follow-up only because this fixture's snapshot still reports
    # the task as ready; that is the completion-boundary retry path, not a
    # second graph-pass submission.
    assert len(submitted) == 2
    assert runtime.control_plane_worker_in_flight == {("eng-worker", "task-ready")}
    event_types = [event.event_type for event in store.list_events("eng-worker")]
    assert "agent_runtime.control_plane_worker_scheduled" in event_types
    assert "agent_runtime.control_plane_worker_completed" in event_types


def test_execution_mode_daemon_does_not_schedule_control_plane_worker(monkeypatch) -> None:
    from netsec_control_plane import app as app_module

    monkeypatch.setattr(
        app_module,
        "current_engagement_agent_runtime",
        lambda *_args, **_kwargs: SimpleNamespace(tasks=()),
    )
    submitted: list[object] = []
    runtime = SimpleNamespace(
        active_settings=SimpleNamespace(agent_worker_execution_mode="execution"),
        active_model_config_store=None,
        active_store=InMemoryControlPlaneStore(),
        graph_continuation_lock=__import__("threading").RLock(),
        graph_continuation_executor=SimpleNamespace(submit=submitted.append),
        control_plane_worker_in_flight=set(),
        control_plane_worker_stop=__import__("threading").Event(),
    )

    _schedule_control_plane_worker_after_graph(
        engagement_id="eng-worker",
        actor_id="control_plane",
        source="host_graph",
        runtime=runtime,
    )

    assert submitted == []


def test_projection_mode_cycles_worker_report_into_graph_continuation(
    tmp_path,
    monkeypatch,
) -> None:
    from netsec_control_plane import app as app_module

    store = InMemoryControlPlaneStore()
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    client = TestClient(
        create_app(
            store=store,
            model_config_store=model_store,
            settings=ServerSettings(
                host="127.0.0.1",
                port=8000,
                agent_worker_execution_mode="projection",
            ),
        )
    )
    engagement_id = "eng-projection-cycle"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "title": "Projection cycle worker",
            "objective": "Exercise the projection execution cycle.",
            "worker_kind": "web_surface",
            "priority": 90,
            "actor_id": "operator",
            "metadata": {
                "source": "agent_framework_service_handler",
                "graph_node_id": "web_surface_assessment",
                "execution_owner": "agent_worker",
            },
        },
    )
    assert created.status_code == 200, created.text

    class TestClientJson:
        def get_json(self, path: str) -> dict[str, object]:
            response = client.get(path)
            assert response.status_code < 400, response.text
            return response.json()

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            response = client.post(path, json=payload)
            assert response.status_code < 400, response.text
            return response.json()

    runtime = client.app.state.runtime
    runtime.control_plane_worker_client = TestClientJson()
    runtime.control_plane_execution_enabled = True
    graph_calls: list[dict[str, object]] = []

    def fake_execute_engagement_agent_graph(*args: object, **kwargs: object) -> SimpleNamespace:
        graph_calls.append({"args": args, **kwargs})
        return SimpleNamespace(
            graph_run=SimpleNamespace(status="waiting_worker"),
            state=SimpleNamespace(
                global_state=SimpleNamespace(
                    mission_id="mission-cycle",
                    conversation_id="conversation-cycle",
                    graph_run_id="graph-run-cycle",
                )
            ),
        )

    monkeypatch.setattr(
        app_module,
        "_execute_engagement_agent_graph",
        fake_execute_engagement_agent_graph,
    )

    def fake_run_agent_worker_runner(config: object, **kwargs: object) -> SimpleNamespace:
        worker_client = kwargs["client"]
        claim = worker_client.post_json(
            f"/engagements/{config.engagement_id}/agent-runtime/tasks:claim-next",
            {
                "execution_owner": "agent_worker",
                "worker_id": "projection-worker",
                "holder_id": "projection-holder",
                "actor_id": "control_plane_execution_driver",
                "note": "projection cycle smoke claim",
            },
        )
        assert claim["claimed"] is True
        task = claim["task"]
        report = worker_client.post_json(
            f"/engagements/{config.engagement_id}/agent-runtime/tasks/{task['task_id']}:worker-report",
            {
                "actor_id": "control_plane_execution_driver",
                "worker_id": "projection-worker",
                "holder_id": "projection-holder",
                "lease_id": task["lease"]["lease_id"],
                "status": "completed",
                "summary": "Projection cycle worker completed.",
                "next_action": "Continue the authoritative graph.",
                "release_lease": True,
            },
        )
        assert report["task"]["status"] == "completed"
        return SimpleNamespace(
            claimed_count=1,
            completed_count=1,
            failed_count=0,
            stop_reason="completed",
        )

    monkeypatch.setattr(
        app_module,
        "run_agent_worker_runner",
        fake_run_agent_worker_runner,
    )

    app_module._schedule_control_plane_worker_after_graph(
        engagement_id=engagement_id,
        actor_id="control_plane",
        source="global_graph",
        runtime=runtime,
    )

    deadline = time.monotonic() + 5.0
    while not graph_calls and time.monotonic() < deadline:
        time.sleep(0.02)

    assert len(graph_calls) == 1
    assert graph_calls[0]["args"][0] == engagement_id
    event_types = [event.event_type for event in store.list_events(engagement_id)]
    assert "agent_runtime.control_plane_worker_scheduled" in event_types
    assert "agent_runtime.worker_reported" in event_types
    assert "agent_runtime.graph_continuation_scheduled" in event_types
    assert "agent_runtime.graph_continuation_completed" in event_types


def test_projection_worker_completion_reschedules_auto_retry(
    tmp_path,
    monkeypatch,
) -> None:
    """A ready-for-retry report must not strand work behind the in-flight guard."""

    from netsec_control_plane import app as app_module

    store = InMemoryControlPlaneStore()
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    client = TestClient(
        create_app(
            store=store,
            model_config_store=model_store,
            settings=ServerSettings(
                host="127.0.0.1",
                port=8000,
                agent_worker_execution_mode="projection",
            ),
        )
    )
    engagement_id = "eng-projection-auto-retry"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "title": "Projection auto-retry worker",
            "objective": "Exercise the projection retry cycle.",
            "worker_kind": "web_surface",
            "priority": 90,
            "actor_id": "operator",
            "metadata": {
                "source": "agent_framework_service_handler",
                "graph_node_id": "web_surface_assessment",
                "execution_owner": "agent_worker",
            },
        },
    )
    assert created.status_code == 200, created.text

    class TestClientJson:
        def get_json(self, path: str) -> dict[str, object]:
            response = client.get(path)
            assert response.status_code < 400, response.text
            return response.json()

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            response = client.post(path, json=payload)
            assert response.status_code < 400, response.text
            return response.json()

    runtime = client.app.state.runtime
    runtime.control_plane_worker_client = TestClientJson()
    runtime.control_plane_execution_enabled = True
    graph_calls: list[dict[str, object]] = []

    def fake_execute_engagement_agent_graph(*args: object, **kwargs: object) -> SimpleNamespace:
        graph_calls.append({"args": args, **kwargs})
        return SimpleNamespace(
            graph_run=SimpleNamespace(status="completed"),
            state=SimpleNamespace(
                global_state=SimpleNamespace(
                    mission_id="mission-auto-retry",
                    conversation_id="conversation-auto-retry",
                    graph_run_id="graph-run-auto-retry",
                )
            ),
        )

    monkeypatch.setattr(
        app_module,
        "_execute_engagement_agent_graph",
        fake_execute_engagement_agent_graph,
    )

    worker_runs: list[int] = []

    def fake_run_agent_worker_runner(config: object, **kwargs: object) -> SimpleNamespace:
        worker_runs.append(len(worker_runs) + 1)
        worker_client = kwargs["client"]
        claim = worker_client.post_json(
            f"/engagements/{config.engagement_id}/agent-runtime/tasks:claim-next",
            {
                "execution_owner": "agent_worker",
                "worker_id": f"projection-worker-{len(worker_runs)}",
                "holder_id": f"projection-holder-{len(worker_runs)}",
                "actor_id": "control_plane_execution_driver",
                "note": "projection auto-retry smoke claim",
            },
        )
        assert claim["claimed"] is True
        task = claim["task"]
        report = worker_client.post_json(
            f"/engagements/{config.engagement_id}/agent-runtime/tasks/{task['task_id']}:worker-report",
            {
                "actor_id": "control_plane_execution_driver",
                "worker_id": f"projection-worker-{len(worker_runs)}",
                "holder_id": f"projection-holder-{len(worker_runs)}",
                "lease_id": task["lease"]["lease_id"],
                "status": "ready" if len(worker_runs) == 1 else "completed",
                "summary": "Projection retry worker report.",
                "next_action": "Continue the authoritative graph.",
                "release_lease": True,
            },
        )
        expected_status = "ready" if len(worker_runs) == 1 else "completed"
        assert report["task"]["status"] == expected_status
        return SimpleNamespace(
            claimed_count=1,
            completed_count=0 if len(worker_runs) == 1 else 1,
            failed_count=0 if len(worker_runs) == 1 else 0,
            stop_reason="max_tasks_reached",
        )

    monkeypatch.setattr(
        app_module,
        "run_agent_worker_runner",
        fake_run_agent_worker_runner,
    )

    app_module._schedule_control_plane_worker_after_graph(
        engagement_id=engagement_id,
        actor_id="control_plane",
        source="global_graph",
        runtime=runtime,
    )

    deadline = time.monotonic() + 5.0
    while (len(worker_runs) < 2 or not graph_calls) and time.monotonic() < deadline:
        time.sleep(0.02)

    assert len(worker_runs) == 2
    assert len(graph_calls) == 1
    events = store.list_events(engagement_id)
    scheduled_sources = [
        str(event.payload.get("source"))
        for event in events
        if event.event_type == "agent_runtime.control_plane_worker_scheduled"
    ]
    assert scheduled_sources == ["global_graph", "worker_completion"]
    assert "agent_runtime.graph_continuation_completed" in {
        event.event_type for event in events
    }
