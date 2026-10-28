from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import app as control_plane_app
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
    interrupts: list[str] = []

    class Store:
        def __init__(self) -> None:
            self.calls: list[dict[str, object]] = []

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
        lambda engagement_id, task_id: interrupts.append(task_id),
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
    assert interrupts == ["task-run-agent"]
    release = next(
        call["payload"]
        for call in store.calls
        if call.get("event_type") == "agent_runtime.task_released"
    )
    assert release["status"] == "cancelled"
    assert release["lease"]["status"] == "released"
    assert release["reason"] == "operator cancelled Host run"
