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
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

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
    assert state["auth_unavailable_reason"] == ""
    assert state["auth_initial_unavailable_reason"] == "no recorded session"


def test_host_login_tool_clears_the_block_once_per_call() -> None:
    event = _event(
        "host.tool_batch.completed",
        {
            "host_run_id": "host-1",
            "recent_results": [
                {
                    "call_id": "login-1",
                    "tool_id": "web_login_form",
                    "status": "success",
                },
                {
                    "call_id": "login-1",
                    "tool_id": "web_login_form",
                    "status": "success",
                },
            ],
        },
    )

    state = _auth_coverage_state((event,), _assessment())

    assert state["auth_attempts"] == 1
    assert state["auth_sessions_established"] == 1
    assert state["auth_required_uncovered"] is False


def test_accepted_host_auth_claim_clears_a_raw_curl_login_gap() -> None:
    event = _event(
        "host.agent_turn.completed",
        {
            "obligations": {
                "obligation:hypothesis:H-02": {
                    "claim_class": "auth_surface",
                    "status": "accepted",
                    "evidence_refs": ["ev-login"],
                }
            }
        },
    )

    state = _auth_coverage_state((event,), _assessment())

    assert state["auth_attempts"] == 1
    assert state["auth_sessions_established"] == 1
    assert state["auth_required_uncovered"] is False


def test_accepted_host_auth_claim_list_shape_clears_the_block() -> None:
    event = _event(
        "host.agent_turn.completed",
        {
            "obligations": [
                {
                    "id": "obligation:hypothesis:H-02",
                    "claim_class": "auth_surface",
                    "status": "accepted",
                    "evidence_refs": ["ev-login"],
                }
            ]
        },
    )

    state = _auth_coverage_state((event,), _assessment())

    assert state["auth_sessions_established"] == 1
    assert state["auth_required_uncovered"] is False


def test_a_target_without_a_login_surface_is_not_blocked() -> None:
    state = _auth_coverage_state((), _assessment(login=()))

    assert state["auth_required_uncovered"] is False
    assert state["login_surface_count"] == 0


def test_no_attempt_at_all_is_said_before_the_crawlers_note() -> None:
    """The reason has to name the layer that can fix it.

    Measured on eng_accept_20260917_dvwa_full_r22: two login surfaces were found,
    the crawler had written "no recorded browser session with cookies matches this
    target", and the run had made **zero** login attempts.  The published reason
    pointed at a missing session record while the fixable fact was that the login
    action was never chosen.
    """

    state = _auth_coverage_state(
        (
            _event(
                "web_surface.auth_session_unavailable",
                {"reason": "no recorded browser session with cookies matches this target"},
            ),
        ),
        _assessment(login=("http://target.test/login.php", "http://target.test/admin.php")),
        "zh-CN",
    )

    assert state["auth_attempts"] == 0
    assert state["auth_unavailable_reason"].startswith("发现了 2 个登录面")
    assert "没有做过任何登录尝试" in state["auth_unavailable_reason"]
    # The crawler's own note survives, as a secondary detail.
    assert "爬虫侧的备注" in state["auth_unavailable_reason"]


def test_an_attempt_makes_the_crawlers_note_the_reason_again() -> None:
    """Non-vacuous: the composed sentence is only for the zero-attempt case."""

    state = _auth_coverage_state(
        (
            _event("web_surface.auth_session_unavailable", {"reason": "lockout after 3 tries"}),
            _event("web_surface.auth_attempt", {"outcome": "failed"}),
        ),
        _assessment(),
        "zh-CN",
    )

    assert state["auth_attempts"] == 1
    assert state["auth_unavailable_reason"] == "lockout after 3 tries"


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
