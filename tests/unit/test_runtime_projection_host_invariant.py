from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.agent_runtime import AgentRuntimeTask  # noqa: E402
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
        metadata={"host_stage_run_agent": run_agent},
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
