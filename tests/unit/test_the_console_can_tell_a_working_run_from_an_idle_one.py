"""The engagement's activity reading answers "is anything working", not "is a task claimed".

Measured on the live console (2026-09-21): a run proving obligations every 30 seconds showed
"the task is queued and waiting for the system to pick it up -- no agent is running right now"
because every claimable-looking row was a projection and the real work ran inside the graph.

Pins:

1. a recent model call reads as running;
2. a recent graph advance (no model call) reads as running;
3. a quiet engagement reads as waiting, with the reason named;
4. an engagement with no events at all says so instead of claiming activity.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from netsec_control_plane.agent_runtime import (
    _agent_activity_reading,
    _latest_host_run_status,
    _terminal_activity_for_status,
)


class _Event:
    def __init__(self, event_type: str, *, seconds_ago: float) -> None:
        self.event_type = event_type
        self.created_at = datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)


def test_a_recent_model_call_reads_as_running() -> None:
    activity, reason = _agent_activity_reading((_Event("agent_runtime.model_call_completed", seconds_ago=20),))
    assert activity == "running" and reason == "model_call_recent"


def test_a_recent_graph_advance_reads_as_running() -> None:
    activity, reason = _agent_activity_reading((_Event("agent_framework.graph_run", seconds_ago=90),))
    assert activity == "running" and reason == "graph_advance_recent"


def test_a_quiet_engagement_reads_as_waiting() -> None:
    activity, reason = _agent_activity_reading((_Event("agent_runtime.model_call_completed", seconds_ago=3600),))
    assert activity == "waiting" and reason == "no_recent_activity"


def test_an_engagement_with_no_events_says_so() -> None:
    activity, reason = _agent_activity_reading(())
    assert activity == "waiting" and reason == "no_activity_recorded"


def test_activity_uses_the_latest_run_instead_of_an_abandoned_running_row() -> None:
    rows = (
        SimpleNamespace(
            run_id="abandoned",
            status="running",
            created_at="2026-01-01T00:00:00Z",
            updated_at="2026-01-01T00:00:00Z",
        ),
        SimpleNamespace(
            run_id="latest",
            status="budget_exhausted",
            created_at="2026-01-01T00:10:00Z",
            updated_at="2026-01-01T00:20:00Z",
        ),
    )

    assert _latest_host_run_status(rows) == "budget_exhausted"


def test_terminal_activity_distinguishes_blocked_completed_and_cancelled() -> None:
    assert _terminal_activity_for_status("budget_exhausted") == (
        "blocked",
        "terminal_run_without_active_work",
    )
    assert _terminal_activity_for_status("completed") == (
        "completed",
        "all_runs_terminal",
    )
    assert _terminal_activity_for_status("cancelled") == (
        "cancelled",
        "terminal_run_without_active_work",
    )
    assert _terminal_activity_for_status("running") is None
