"""The task centre must project a Host phase the same way the conversation does.

The cockpit let the UI read the phase straight off the session and focus task --
runtime projections -- so the same run could show one phase in the task centre
and another in the conversation.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.app import _cockpit_host_phase  # noqa: E402


def _runtime(status: str = "running", *, missing: bool = False):
    host_run = None if missing else SimpleNamespace(status=SimpleNamespace(value=status))
    store = SimpleNamespace(get_host_run=lambda engagement_id, run_id: host_run)
    return SimpleNamespace(active_store=store)


def _node_event(node_id: str, status: str) -> object:
    return SimpleNamespace(
        run_id="run-1",
        event_type="host.agent_turn.completed",
        payload={"target_phase": node_id, "status": status},
    )


def test_the_target_session_alone_advances_the_cockpit_phase() -> None:
    session = SimpleNamespace(host_run_id="run-1", phase="host_context_bootstrap")
    target_session = SimpleNamespace(phase="l5_impact_validation")

    phase, source = _cockpit_host_phase(
        "eng-1",
        session=session,
        events=(_node_event("l5_impact_validation", "completed"),),
        runtime=_runtime(),
        target_session=target_session,
    )

    assert phase == "l5_impact_validation"
    assert source == "target_session"


def test_a_terminal_run_wins_over_a_live_node_in_the_cockpit() -> None:
    session = SimpleNamespace(host_run_id="run-1", phase="host_report_recovery")

    phase, source = _cockpit_host_phase(
        "eng-1",
        session=session,
        events=(_node_event("web_access_validation", "running"),),
        runtime=_runtime(status="succeeded"),
    )

    assert (phase, source) == ("host_report_recovery", "terminal_run")


def test_a_non_host_session_is_left_alone() -> None:
    session = SimpleNamespace(host_run_id="", phase="web_surface_assessment")

    assert _cockpit_host_phase("eng-1", session=session, events=(), runtime=_runtime()) == ("", "")


def test_a_missing_host_run_does_not_fail_the_cockpit() -> None:
    session = SimpleNamespace(host_run_id="run-missing", phase="host_context_bootstrap")

    assert (
        _cockpit_host_phase("eng-1", session=session, events=(), runtime=_runtime(missing=True))
        == ("", "")
    )


def test_target_session_projection_outranks_the_legacy_node_projection() -> None:
    session = SimpleNamespace(host_run_id="run-1", phase="host_context_bootstrap")
    target_session = SimpleNamespace(phase="host_checkpoint_resume")

    assert _cockpit_host_phase(
        "eng-1",
        session=session,
        events=(_node_event("enumerate", "completed"),),
        runtime=_runtime(status="cancelled"),
        target_session=target_session,
    ) == ("host_checkpoint_resume", "target_session")
