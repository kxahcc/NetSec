"""Decision 5's readings: iterations after feedback, and whether they landed.

"Reflexion is not one fixed retry" is only checkable if the run says how many
feedback -> next-turn cycles happened and how many of them changed the action.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.loop_progress import (  # noqa: E402
    failed_turn,
    summarize_loop_progress,
)


def _turn(
    task_id: str,
    turn_index: int,
    *,
    tools: tuple[str, ...] = (),
    next_action: str = "",
    failure: dict | None = None,
    status: str = "completed",
) -> SimpleNamespace:
    return SimpleNamespace(
        event_type="agent_runtime.tool_loop_turn_recorded",
        payload={
            "task_id": task_id,
            "turn_index": turn_index,
            "turn_id": f"{task_id}-{turn_index}",
            "status": status,
            "next_action": next_action,
            "failure_attribution": failure or {},
            "tool_calls": [{"tool_id": tool} for tool in tools],
        },
    )


def test_a_failure_turn_and_the_next_turn_are_one_iteration() -> None:
    events = (
        _turn("t1", 1, tools=("curl_http_probe",), failure={"category": "timeout", "blockers": []}),
        _turn("t1", 2, tools=("httpx_probe",), next_action="try the registered adapter"),
    )

    summary = summarize_loop_progress(events)

    assert summary["loop_iteration_count"] == 1
    assert summary["adopted_after_feedback_count"] == 1
    assert summary["adopted_after_feedback_ratio"] == 1.0
    assert summary["no_progress_after_feedback_count"] == 0


def test_repeating_the_same_failure_is_no_progress() -> None:
    failure = {"category": "structured_output_invalid", "blockers": ["missing_class"]}
    events = (
        _turn("t2", 1, tools=("curl_http_probe",), failure=failure),
        _turn(
            "t2",
            2,
            tools=("curl_http_probe",),
            next_action="",
            failure=failure,
        ),
    )

    summary = summarize_loop_progress(events)

    assert summary["loop_iteration_count"] == 1
    assert summary["adopted_after_feedback_count"] == 0
    assert summary["no_progress_after_feedback_count"] == 1


def test_a_deferred_turn_counts_as_a_failure_signal() -> None:
    assert failed_turn({"status": "deferred"}) == "status:deferred"
    assert failed_turn({"status": "completed"}) == ""


def test_turns_of_different_tasks_are_not_mixed() -> None:
    events = (
        _turn("t3", 1, failure={"category": "timeout"}),
        _turn("t4", 1, tools=("httpx_probe",)),
    )

    summary = summarize_loop_progress(events)

    assert summary["loop_iteration_count"] == 0


def _plan(task_metadata: dict, blockers: tuple[str, ...]) -> dict | None:
    from netsec_control_plane.agent_worker_runner import _contract_retry_plan

    cfg = type("Cfg", (), {"max_total_turns_per_task": 120})()
    return _contract_retry_plan(
        {
            "status": "deferred",
            "summary": "contract check failed",
            "failure_attribution": {
                "category": "structured_output_invalid",
                "blockers": blockers,
            },
            "repair_actions": ("fix_contract",),
        },
        task_metadata,
        envelope={"node_id": "host_evidence_judge", "response_language": "en-US"},
        turn_index=3,
        config=cfg,
    )


def test_the_same_failure_twice_stops_the_loop() -> None:
    """Decision 5: repeating the identical mistake is what burns tokens."""

    plan = _plan(
        {"contract_failure_count": 1, "contract_failure_signature": "missing_class"},
        ("missing_class",),
    )

    assert plan is None


def test_a_new_failure_shape_keeps_the_loop_going_past_the_old_cap() -> None:
    """Reflexion is not one fixed retry: while the failure shape changes, the
    model is still making progress, so the loop continues up to the backstop."""

    plan = _plan(
        {"contract_failure_count": 3, "contract_failure_signature": "missing_class"},
        ("missing_evidence_ref",),
    )

    assert plan is not None
    assert plan["attempt"] == 4
    assert plan["contract_failure_signature"] == "missing_evidence_ref"
