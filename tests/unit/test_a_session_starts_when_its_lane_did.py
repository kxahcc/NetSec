"""A session's creation time must be a recorded fact, not the read instant.

Measured on the fifth acceptance run: the supervisor (Recon) lane reported
``created_at = 15:53`` while its first recorded event was ``11:51``, and the Host
lane reported ``13:05``.  The two stages were therefore ordered backwards
anywhere the console sorts by creation time, which is the whole point of the two
sessions being sequential.

The cause was in the reading: the session took ``min(task.created_at)``, and the
lane's root task is *derived* at read time (``derived.supervisor.root…``), so the
earliest stamp it could see was when somebody looked.
"""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentEvent,
    AgentRuntimeTask,
    _session_began_at,
)

BASE = datetime(2026, 9, 21, 11, 51, 48, tzinfo=timezone.utc)
LOOKED_AT = BASE + timedelta(hours=4)


def _event(offset_seconds: int) -> AgentEvent:
    return AgentEvent(
        event_id=f"evt-{offset_seconds}",
        engagement_id="eng-1",
        event_type="agent_runtime.task_created",
        actor="test",
        payload={},
        created_at=BASE + timedelta(seconds=offset_seconds),
    )


def _task(created_at: datetime) -> AgentRuntimeTask:
    return AgentRuntimeTask(
        task_id="derived.supervisor.root.eng-1",
        engagement_id="eng-1",
        agent_role="supervisor",
        title="supervisor",
        objective="route",
        status="completed",
        phase="intake",
        worker_kind="supervisor",
        created_at=created_at,
        updated_at=created_at,
    )


def test_the_lane_start_is_read_from_its_events() -> None:
    began = _session_began_at(
        session_events=(_event(0), _event(5400)),
        # The lane's root task was derived when the console first asked.
        session_tasks=(_task(LOOKED_AT),),
    )

    assert began == BASE


def test_a_lane_with_no_events_falls_back_to_its_task() -> None:
    task_created = BASE + timedelta(minutes=3)

    assert _session_began_at(session_events=(), session_tasks=(_task(task_created),)) == task_created


def test_an_empty_lane_does_not_raise() -> None:
    assert _session_began_at(session_events=(), session_tasks=()) is not None
