from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from types import SimpleNamespace

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import app as control_plane_app
from netsec_control_plane import InMemoryControlPlaneStore, create_app
from netsec_control_plane.agent_worker_runner import (
    _report_task_failure,
    AgentWorkerRunnerConfig,
)
from netsec_control_plane.agent_runtime import (
    AgentRuntimeContextWindow,
    AgentRuntimeTaskLease,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    AgentRuntimeWorkerReportRequest,
)
from netsec_v2_contracts import AgentEvent  # noqa: E402


def _task() -> AgentRuntimeTask:
    return AgentRuntimeTask(
        task_id="task-run-agent",
        engagement_id="eng",
        agent_role="host_pentest",
        title="Host run agent",
        objective="Validate target",
        status="running",
        phase="host_pentest",
        worker_kind="host_pentest",
        host_run_id="host-run",
    )


def test_worker_report_cannot_revive_cancelled_host_run(monkeypatch) -> None:
    task = _task()
    snapshot = AgentRuntimeSnapshot(
        engagement_id="eng",
        current_phase="host_pentest",
        current_task_id=task.task_id,
        tasks=(task,),
        context_window=AgentRuntimeContextWindow(strategy="test"),
    )

    class Store:
        def __init__(self) -> None:
            self.calls: list[dict[str, object]] = []

        def get_host_run(self, engagement_id: str, run_id: str) -> SimpleNamespace:
            return SimpleNamespace(status="cancelled")

        def append_event(self, *args: object, **kwargs: object) -> AgentEvent:
            self.calls.append({"args": args, **kwargs})
            return AgentEvent(
                event_id="event-rejected",
                engagement_id="eng",
                event_type="agent_runtime.worker_report_rejected",
                actor="worker",
                payload=dict(kwargs.get("payload") or {}),
                created_at=datetime.now(timezone.utc),
            )

    monkeypatch.setattr(
        control_plane_app,
        "current_engagement_agent_runtime",
        lambda *args, **kwargs: snapshot,
    )
    store = Store()
    response = control_plane_app._apply_worker_report(
        "eng",
        task.task_id,
        AgentRuntimeWorkerReportRequest(
            status="ready",
            summary="late report raced with host cancellation",
        ),
        runtime=SimpleNamespace(active_model_config_store=None, active_store=store),
    )

    assert response.task.status == "running"
    assert response.events[0].payload["reason"] == "host_run_cancelled"
    assert store.calls[0]["payload"]["reason"] == "host_run_cancelled"


def test_cancelling_host_run_interrupts_and_releases_active_lease(monkeypatch) -> None:
    task = _task().model_copy(
        update={
            "lease": AgentRuntimeTaskLease(
                lease_id="lease-1",
                task_id="task-run-agent",
                worker_id="worker-1",
                holder_id="worker-1",
                status="active",
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
            )
        }
    )
    snapshot = AgentRuntimeSnapshot(
        engagement_id="eng",
        current_phase="host_pentest",
        current_task_id=task.task_id,
        tasks=(task,),
        context_window=AgentRuntimeContextWindow(strategy="test"),
    )
    interrupts: list[tuple[str, str]] = []

    class Store:
        def __init__(self) -> None:
            self.calls: list[dict[str, object]] = []

        def persist_runtime_lease(self, *args: object, **kwargs: object) -> object:
            # Durable lease persistence is covered by the runtime-authority
            # suite; this test isolates cancellation event/lease ordering.
            return kwargs.get("lease") or (args[2] if len(args) > 2 else None)

        def append_event(self, *args: object, **kwargs: object) -> AgentEvent:
            self.calls.append({"args": args, **kwargs})
            return AgentEvent(
                event_id=f"event-{len(self.calls)}",
                engagement_id="eng",
                event_type=str(kwargs.get("event_type")),
                actor=str(kwargs.get("actor") or "operator"),
                payload=dict(kwargs.get("payload") or {}),
                created_at=datetime.now(timezone.utc),
            )

    monkeypatch.setattr(
        control_plane_app,
        "current_engagement_agent_runtime",
        lambda *args, **kwargs: snapshot,
    )
    monkeypatch.setattr(
        control_plane_app,
        "signal_agent_task_interrupt",
        lambda engagement_id, task_id, reason="agent_message": interrupts.append(
            (task_id, reason)
        ),
    )
    store = Store()

    cancelled_ids = control_plane_app._cancel_host_runtime_tasks(
        SimpleNamespace(engagement_id="eng", run_id="host-run"),
        actor_id="operator",
        reason="operator cancelled Host run",
        active_model_config_store=None,
        active_store=store,
    )

    assert cancelled_ids == ("task-run-agent",)
    assert interrupts == [("task-run-agent", "operator cancelled Host run")]
    release = next(
        call["payload"]
        for call in store.calls
        if call.get("event_type") == "agent_runtime.task_released"
    )
    assert release["status"] == "cancelled"
    assert release["lease"]["status"] == "released"
    assert release["reason"] == "operator cancelled Host run"


def test_terminal_host_run_cannot_be_revived_by_run_agent_sync(monkeypatch) -> None:
    class Store:
        def get_host_run(self, engagement_id: str, run_id: str) -> SimpleNamespace:
            return SimpleNamespace(status="cancelled")

        def append_event(self, *args: object, **kwargs: object) -> AgentEvent:
            raise AssertionError("terminal Host run must not append a run-agent update")

    monkeypatch.setattr(
        control_plane_app,
        "_build_host_stage_framework_state",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("terminal Host run must not rebuild framework state")
        ),
    )

    event = control_plane_app._sync_host_stage_run_agent_after_graph(
        engagement_id="eng",
        run_id="host-run",
        actor_id="embedded_agent_worker",
        active_model_config_store=None,
        active_store=Store(),
    )

    assert event is None


def test_late_worker_failure_report_rejection_preserves_cancelled_state() -> None:
    class Client:
        def get_json(self, path: str) -> dict[str, object]:
            assert path.endswith("/tool-loop?limit=50")
            return {"turns": []}

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            if path.endswith("/tool-loop:turn"):
                raise RuntimeError('Bad Request: {"detail":"host_run_cancelled"}')
            raise AssertionError("a cancelled task must not receive a fallback release")

    task = {
        "task_id": "task-run-agent",
        "agent_role": "host_pentest",
        "worker_kind": "host_pentest",
        "host_run_id": "host-run",
        "mission_id": "mission",
        "conversation_id": "conversation",
        "graph_run_id": "graph-run",
        "lease": {
            "lease_id": "lease-1",
            "worker_id": "worker-1",
            "holder_id": "worker-1",
        },
    }

    summary = _report_task_failure(
        Client(),
        AgentWorkerRunnerConfig(
            control_plane_url="http://127.0.0.1:8000",
            engagement_id="eng",
            actor_id="worker",
        ),
        task=task,
        runner_id="runner-1",
        exc=RuntimeError('worker failed before cancellation'),
    )

    assert summary.status == "cancelled"
    assert summary.blocker == "host_run_cancelled"


def test_terminal_task_update_cannot_revive_the_task() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-terminal-task-update-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "worker_kind": "host_pentest",
            "title": "Terminal task",
            "objective": "Remain terminal.",
            "actor_id": "operator",
        },
    ).json()["task"]
    completed = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{created['task_id']}:update",
        json={"status": "completed", "summary": "done", "actor_id": "operator"},
    )
    revived = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{created['task_id']}:update",
        json={"status": "ready", "summary": "late revive", "actor_id": "operator"},
    )

    assert completed.status_code == 200
    assert revived.status_code == 400
    assert "already terminal" in revived.json()["detail"]
    runtime = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    task = next(item for item in runtime["tasks"] if item["task_id"] == created["task_id"])
    assert task["status"] == "completed"


def test_worker_writes_cannot_revive_a_cancelled_task() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-worker-cancel-write-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "worker_kind": "host_pentest",
            "title": "Host run agent",
            "objective": "Validate target",
        },
    )
    assert created.status_code == 200
    task_id = created.json()["task"]["task_id"]
    leased = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:lease",
        json={"holder_id": "worker", "actor_id": "worker", "ttl_seconds": 1800},
    )
    assert leased.status_code == 200
    lease_id = leased.json()["task"]["lease"]["lease_id"]
    events_before_envelope = client.get(
        f"/engagements/{engagement_id}/events?limit=1"
    ).json()["total_event_count"]
    envelope_read = client.get(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/execution-envelope"
    )
    events_after_read = client.get(
        f"/engagements/{engagement_id}/events?limit=1"
    ).json()["total_event_count"]
    envelope_loaded = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/execution-envelope:load",
        json={"actor_id": "worker"},
    )
    events_after_envelope = client.get(
        f"/engagements/{engagement_id}/events?limit=1"
    ).json()["total_event_count"]
    store.append_event(
        engagement_id,
        event_type="agent_runtime.task_updated",
        actor="operator",
        payload={
            "task_id": task_id,
            "update": {"status": "cancelled", "next_action": "host_mission_cancelled"},
        },
    )

    heartbeat = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:heartbeat",
        json={"lease_id": lease_id, "holder_id": "worker", "actor_id": "worker"},
    )
    model_call = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/model-call:record",
        json={"status": "started", "summary": "late model call"},
    )
    lease_attempt = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:lease",
        json={"holder_id": "worker", "actor_id": "worker"},
    )
    task = next(
        item
        for item in client.get(f"/engagements/{engagement_id}/agent-runtime").json()["tasks"]
        if item["task_id"] == task_id
    )

    assert heartbeat.status_code == 400
    assert "task_cancelled" in heartbeat.text
    assert model_call.status_code == 400
    assert "task_cancelled" in model_call.text
    assert lease_attempt.status_code == 400
    assert "cancelled tasks cannot be leased" in lease_attempt.text
    assert task["status"] == "cancelled"
    assert envelope_read.status_code == 200
    assert envelope_read.json()["event"] is None
    assert events_after_read == events_before_envelope
    assert events_after_envelope > events_before_envelope
    assert envelope_loaded.status_code == 200
    assert envelope_loaded.json()["event"] is not None
