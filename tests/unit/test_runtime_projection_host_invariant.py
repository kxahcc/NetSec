from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeContextWindow,
    AgentRuntimeTask,
    _annotate_task_lifecycle,
    _apply_task_runtime_events,
    _current_task_id,
    _runtime_lifecycle_violations,
    _sessions_from_tasks,
)
from netsec_control_plane.app_helpers import (  # noqa: E402
    _stateful_event_signature,
    _runtime_projection_has_required_host_tasks,
)
from netsec_v2_contracts import AgentEvent  # noqa: E402
from datetime import datetime, timezone  # noqa: E402


def _host_run(run_id: str, status: str = "running") -> SimpleNamespace:
    return SimpleNamespace(run_id=run_id, status=SimpleNamespace(value=status))


def _task(task_id: str, run_id: str, *, run_agent: bool = False) -> AgentRuntimeTask:
    return AgentRuntimeTask(
        task_id=task_id,
        engagement_id="eng-1",
        agent_role="host_pentest",
        title=task_id,
        objective="test projection invariant",
        status="ready",
        phase="web_access_validation",
        worker_kind="host_pentest",
        host_run_id=run_id,
        metadata={
            "target_agent_task": run_agent,
            "host_target_loop": run_agent,
        },
    )


def test_live_host_run_requires_a_run_agent_in_projection() -> None:
    assert (
        _runtime_projection_has_required_host_tasks(
            (_task("node-task", "host-1"),),
            (_host_run("host-1"),),
        )
        is False
    )
    assert (
        _runtime_projection_has_required_host_tasks(
            (_task("node-task", "host-1"), _task("run-agent", "host-1", run_agent=True)),
            (_host_run("host-1"),),
        )
        is True
    )


def test_terminal_host_run_does_not_force_full_rebuild() -> None:
    assert (
        _runtime_projection_has_required_host_tasks(
            (),
            (_host_run("host-1", "succeeded"),),
        )
        is True
    )


def test_background_report_writer_does_not_steal_current_task() -> None:
    host = _task("host-task", "host-1").model_copy(update={"status": "cancelled"})
    writer = _annotate_task_lifecycle(
        AgentRuntimeTask(
            task_id="report-writer",
            engagement_id="eng-1",
            agent_role="report_writer",
            title="Report Writer",
            objective="author report",
            status="running",
            phase="report_writer",
            worker_kind="report_writer",
            metadata={"report_writer": True},
        )
    )
    host = _annotate_task_lifecycle(host)

    assert _current_task_id((host, writer), "host_pentest_running") == "host-task"
    assert writer.execution_class == "maintenance"
    assert writer.operator_visible is False


def test_report_writer_completion_event_closes_a_stale_running_projection() -> None:
    task = AgentRuntimeTask(
        task_id="task.report.writer.eng-1.revision",
        engagement_id="eng-1",
        agent_role="report_writer",
        title="Report Writer",
        objective="author report",
        status="running",
        phase="report_writer",
        worker_kind="report_writer",
        updated_at=datetime(2026, 10, 26, 10, 0, tzinfo=timezone.utc),
        metadata={"report_writer": True, "report_writer_direct_launch": True},
    )
    completion = AgentEvent(
        event_id="report-writer-completed",
        engagement_id="eng-1",
        event_type="agent_runtime.report_writer_completed",
        actor="report_writer",
        payload={
            "results_report_id": "results:r1",
            "audit_report_id": "audit:r1",
        },
        created_at=datetime(2026, 10, 26, 10, 5, tzinfo=timezone.utc),
    )

    projected = _apply_task_runtime_events((task,), events=(completion,))

    assert projected[0].status == "completed"
    assert projected[0].metadata["report_writer_completed"] is True


def test_budget_exhausted_host_status_survives_session_projection() -> None:
    task = _annotate_task_lifecycle(
        _task("host-task", "host-1", run_agent=True).model_copy(
            update={"status": "cancelled"}
        )
    )
    sessions = _sessions_from_tasks(
        engagement_id="eng-1",
        tasks=(task,),
        host_runs=(_host_run("host-1", "budget_exhausted"),),
        events=(),
        role_profiles=(),
        context_window=AgentRuntimeContextWindow(strategy="test"),
    )

    assert len(sessions) == 1
    assert sessions[0].status == "budget_exhausted"
    assert sessions[0].session_kind == "target"
    assert sessions[0].operator_visible is True


def test_recon_task_cannot_resurface_after_target_handoff() -> None:
    host = _annotate_task_lifecycle(
        _task("host-task", "host-1", run_agent=True).model_copy(
            update={"status": "cancelled"}
        )
    )
    recon = _annotate_task_lifecycle(
        AgentRuntimeTask(
            task_id="recon-stale",
            engagement_id="eng-1",
            agent_role="web_asset_intelligence",
            title="Recon",
            objective="recon",
            status="ready",
            phase="web_surface",
            worker_kind="web_surface",
        )
    )

    assert _current_task_id((recon, host), "host_run_review") == "host-task"
    assert "recon_task_active_after_target_handoff" in _runtime_lifecycle_violations(
        tasks=(recon, host),
        sessions=(),
        current_task_id="host-task",
    )


def test_task_mutation_outside_the_last_80_events_changes_signature() -> None:
    old_events = tuple(
        AgentEvent(
            event_id=f"flow-{index}",
            engagement_id="eng-1",
            event_type=f"flow_state.progress.{index}",
            actor="system",
            payload={},
            created_at=datetime(2026, 10, 26, tzinfo=timezone.utc),
        )
        for index in range(100)
    )
    task_event = AgentEvent(
        event_id="task-update-old",
        engagement_id="eng-1",
        event_type="agent_runtime.task_updated",
        actor="worker",
        payload={},
        created_at=datetime(2026, 10, 26, tzinfo=timezone.utc),
    )

    without_task = _stateful_event_signature(old_events)
    with_task = _stateful_event_signature((task_event, *old_events))

    assert with_task != without_task
