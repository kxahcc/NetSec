"""A login-walled surface that was never entered is blocking coverage (F72).

r22 discovered 58 input units, probed six, recorded
``web_surface.auth_session_unavailable``, and the report still read as ordinary
pending work.  "Resolved" is not "covered": a face behind a wall nobody got
through is a gap the operator has to see, together with the reason and the
attempt count.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.reporting import (  # noqa: E402
    _auth_coverage_state,
    _coverage_gap_section,
)


def _event(event_type: str, payload: dict | None = None) -> SimpleNamespace:
    return SimpleNamespace(event_type=event_type, payload=payload or {})


def _assessment(login: tuple[str, ...] = ("http://target.test/login.php",)) -> SimpleNamespace:
    return SimpleNamespace(web_surface=SimpleNamespace(login_interfaces=login, admin_interfaces=()))


def test_a_wall_with_no_session_is_blocking_coverage() -> None:
    state = _auth_coverage_state(
        (
            _event("web_surface.auth_session_unavailable", {"reason": "no recorded session"}),
            _event("web_surface.auth_attempt", {"outcome": "failed"}),
        ),
        _assessment(),
    )

    assert state["auth_required_uncovered"] is True
    assert state["login_surface_count"] == 1
    assert state["auth_attempts"] == 1
    assert state["auth_sessions_established"] == 0


def test_an_established_session_clears_the_block() -> None:
    state = _auth_coverage_state(
        (
            _event("web_surface.auth_session_unavailable", {"reason": "no recorded session"}),
            _event("web_surface.auth_attempt", {"outcome": "established"}),
            _event("web_surface.auth_session_established", {"session_id": "bs-1"}),
        ),
        _assessment(),
    )

    assert state["auth_required_uncovered"] is False
    assert state["auth_sessions_established"] == 1


def test_a_target_without_a_login_surface_is_not_blocked() -> None:
    state = _auth_coverage_state((), _assessment(login=()))

    assert state["auth_required_uncovered"] is False
    assert state["login_surface_count"] == 0


def test_the_section_names_the_blocked_face_and_the_reason() -> None:
    section = _coverage_gap_section(
        input_coverage={"discovered_count": 58, "tested_count": 6, "untested_count": 52},
        class_coverage={"classes": {}, "unit_count": 0, "class_count": 0},
        auth_state={
            "auth_required_uncovered": True,
            "login_surface_count": 1,
            "auth_attempts": 2,
            "auth_sessions_established": 0,
            "auth_unavailable_reason": "no recorded browser session with cookies matches this target",
        },
        response_language="en-US",
    )

    blocked = [row for row in section.items if row.get("status") == "blocked"]
    assert len(blocked) == 1
    assert blocked[0]["class"] == "authentication_required"
    assert "no recorded browser session" in blocked[0]["detail"]
    assert "authentication" in section.summary
