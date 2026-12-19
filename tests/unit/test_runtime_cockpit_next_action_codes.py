"""The cockpit's next step is a code, and the model's words stay on the action item.

The helper used to compose sentences, and one branch pasted the model's own action text into the
field.  A code keeps the two readers separate: the console phrases the step in the operator's
language, and the action item keeps the words the model wrote.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.app import (  # noqa: E402
    AgentActionCandidateStatus,
    _runtime_session_cockpit_next_action,
)
from netsec_control_plane.app_helpers import _runtime_dispatch_result_next_action  # noqa: E402

CODE = re.compile(r"^[a-z][a-z0-9_]*(?::[\w.-]+)?$")


def _cockpit(**overrides) -> str:
    values = {
        "session": SimpleNamespace(status="running"),
        "focus_task": SimpleNamespace(status="running", next_action=""),
        "latest_turn": None,
        "worker_pool_status": SimpleNamespace(next_action="tick_worker_or_inspect_reports"),
        "action_candidates": (),
    }
    values.update(overrides)
    return _runtime_session_cockpit_next_action(**values)


def test_a_paused_session_asks_for_a_decision_by_code() -> None:
    assert _cockpit(session=SimpleNamespace(status="paused")) == "continue_or_fork_paused_session"


def test_a_pending_action_points_at_the_item_without_quoting_the_model() -> None:
    awaiting = SimpleNamespace(
        action_id="act_1",
        operator_action="Approve the WAF bypass probe.",
        status=AgentActionCandidateStatus.AWAITING_USER,
    )
    value = _cockpit(action_candidates=(awaiting,))
    assert value == "review_pending_action:act_1"
    assert "Approve the WAF" not in value


def test_a_ready_focus_task_names_the_pool_step() -> None:
    assert _cockpit(focus_task=SimpleNamespace(status="planned", next_action="")) == (
        "tick_pool_after_materialize"
    )
    assert _cockpit() == "inspect_leases_and_heartbeat"


def test_the_helper_still_hands_through_what_the_run_itself_says() -> None:
    turn = SimpleNamespace(next_action="read the callback log before the next probe")
    assert _cockpit(latest_turn=turn) == "read the callback log before the next probe"
    assert _cockpit(focus_task=SimpleNamespace(status="ready", next_action="host_step")) == "host_step"
    assert _cockpit(
        session=SimpleNamespace(status="running"),
        focus_task=SimpleNamespace(status="completed", next_action=""),
        worker_pool_status=SimpleNamespace(next_action="tick_pool_or_wait_for_runner"),
    ) == "tick_pool_or_wait_for_runner"


def test_a_dispatch_result_with_profile_updates_is_a_code() -> None:
    result = SimpleNamespace(
        context_recommended_actions=(),
        metadata={"suggested_profile_updates": {"timeout_seconds": 60}},
        blockers=(),
        summary="Dispatch classified two results.",
    )
    assert _runtime_dispatch_result_next_action(result) == "review_profile_updates_then_retry"
    # Without the profile updates the run's own facts stand as they are.
    plain = SimpleNamespace(
        context_recommended_actions=(),
        metadata={},
        blockers=("evidence_gap",),
        summary="Dispatch classified one result.",
    )
    assert _runtime_dispatch_result_next_action(plain) == "evidence_gap"
