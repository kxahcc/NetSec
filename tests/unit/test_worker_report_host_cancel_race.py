from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import app as control_plane_app
from netsec_control_plane.agent_runtime import (
    AgentRuntimeContextWindow,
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
