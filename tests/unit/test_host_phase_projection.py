"""Guards for the single Host-run phase projection.

The defect this encodes: a Host run that had already executed its validation
nodes still showed ``host_context_bootstrap`` on some surfaces, because each
consumer derived the phase from a different source.  All consumers now go
through ``project_host_run_phase``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.host_phase import (  # noqa: E402
    BOOTSTRAP_PHASE,
    project_host_run_phase,
)


def _task(node_id: str, status: str) -> dict:
    return {"node_id": node_id, "status": status}


def test_terminal_run_never_reports_an_in_flight_node() -> None:
    """Terminal state outranks runtime projection: a finished run must not show a
    node that a stale task still claims to be running."""

    phase, source = project_host_run_phase(
        run_status="succeeded",
        node_tasks=[
            _task("web_access_validation", "running"),
            _task("host_report_recovery", "completed"),
        ],
        recorded_phase="host_report_recovery",
    )
    assert (phase, source) == ("host_report_recovery", "terminal_run")


def test_terminal_run_falls_back_to_the_last_completed_node() -> None:
    phase, source = project_host_run_phase(
        run_status="failed",
        node_tasks=[_task("l4_control_validation", "completed")],
    )
    assert (phase, source) == ("l4_control_validation", "terminal_run")


def test_live_task_wins_over_completed_history() -> None:
    phase, source = project_host_run_phase(
        run_status="running",
        node_tasks=[
            _task("web_attack_channel_review", "completed"),
            _task("web_access_validation", "running"),
        ],
        recorded_phase=BOOTSTRAP_PHASE,
    )
    assert (phase, source) == ("web_access_validation", "live_task")


def test_completed_history_is_used_when_nothing_is_live() -> None:
    phase, source = project_host_run_phase(
        run_status="running",
        node_tasks=[
            _task("web_existence_validation", "completed"),
            _task("l5_impact_validation", "completed"),
        ],
    )
    assert (phase, source) == ("l5_impact_validation", "last_completed")


def test_recorded_phase_then_bootstrap_default() -> None:
    assert project_host_run_phase(run_status="running", recorded_phase="l1_service_recheck") == (
        "l1_service_recheck",
        "recorded",
    )
    assert project_host_run_phase(run_status="prepared") == (BOOTSTRAP_PHASE, "default")


def test_projection_is_a_function_of_its_inputs_only() -> None:
    """Two consumers asking about the same run must get the same answer."""

    kwargs = {
        "run_status": "running",
        "node_tasks": [_task("poc_strategy_selection", "running")],
        "recorded_phase": "host_context_bootstrap",
    }
    assert project_host_run_phase(**kwargs) == project_host_run_phase(**kwargs)
