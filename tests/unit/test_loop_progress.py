"""Decision 5's readings: iterations after feedback, and whether they landed.

"Reflexion is not one fixed retry" is only checkable if the run says how many
feedback -> next-turn cycles happened and how many of them changed the action.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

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
    from netsec_legacy_v2_runtime.agent_worker_runner import _contract_retry_plan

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


def test_a_turn_that_only_repeats_itself_and_learns_nothing_is_a_stall() -> None:
    """C58: ``failed_call_attempts`` catches a call that keeps failing.

    Measured 2026-09-18 on the controlled run, the other half was invisible: the surface
    task called the same HTTP probe three turns running and then fell back to meta-tools
    for four more, returning no evidence the task had not already seen.  Every call
    *succeeded*, so nothing was marked -- and because ``loop_iteration_count`` is counted
    from turns that follow a *failure signal*, the run read ``failed_turn_count=1`` with
    ``loop_iteration_count=0``: the model was never handed anything to reflect on.
    """

    from netsec_legacy_v2_runtime.agent_worker_runner import (
        _turn_repeated_without_new_evidence,
    )

    answered = [{"requested_tool_id": "curl_http_probe", "prior_successes": 1}]
    fresh = [{"requested_tool_id": "curl_http_probe", "prior_successes": 0}]

    # Same call again, and the task has already seen everything it returned.
    assert _turn_repeated_without_new_evidence(
        answered, turn_evidence_ids={"ev_1"}, evidence_ids_seen={"ev_1"}
    )
    # A fresh call is a new question, even with no new evidence.
    assert not _turn_repeated_without_new_evidence(
        fresh, turn_evidence_ids={"ev_1"}, evidence_ids_seen={"ev_1"}
    )
    # New evidence from an answered call is still progress.
    assert not _turn_repeated_without_new_evidence(
        answered, turn_evidence_ids={"ev_2"}, evidence_ids_seen={"ev_1"}
    )
    # A turn with no calls at all is the model answering, not stalling.
    assert not _turn_repeated_without_new_evidence(
        [], turn_evidence_ids=set(), evidence_ids_seen={"ev_1"}
    )


def test_a_stall_is_named_no_progress_and_gets_the_bounded_re_ask() -> None:
    """The attribution the reading counts, and the correction that unblocks it."""

    from netsec_legacy_v2_runtime.agent_worker_runner import (
        _contract_retry_plan,
        _note_repeated_call_without_new_evidence,
    )

    cfg = type("Cfg", (), {"max_total_turns_per_task": 120})()
    normalized = {
        "status": "completed",
        "summary": "nothing new",
        "failure_attribution": {},
        "repair_actions": (),
    }
    normalized = _note_repeated_call_without_new_evidence(
        normalized, ("curl_http_probe", "whatweb_fingerprint")
    )
    assert normalized["failure_attribution"]["category"] == "no_progress"
    assert normalized["failure_attribution"]["blockers"] == [
        "repeated_call_without_new_evidence:curl_http_probe",
        "repeated_call_without_new_evidence:whatweb_fingerprint",
    ]

    plan = _contract_retry_plan(
        normalized,
        {},
        envelope={"node_id": "web_surface_assessment", "response_language": "en-US"},
        turn_index=3,
        config=cfg,
    )
    assert plan is not None, "a stall is model-recoverable: the model gets told"
    assert "curl_http_probe" in plan["correction"]
    assert "Change the tool, the parameters, or the hypothesis" in plan["correction"]
    assert plan["contract_failure_signature"] == (
        "repeated_call_without_new_evidence:curl_http_probe"
        "|repeated_call_without_new_evidence:whatweb_fingerprint"
    )


def test_successful_no_progress_label_is_normalized_not_retried() -> None:
    """A model saying "completed, no blocker" is not a stall."""

    from netsec_legacy_v2_runtime.agent_worker_runner import _contract_retry_plan
    from netsec_legacy_v2_runtime.runner_helpers import _normalize_final_agent_response

    normalized = _normalize_final_agent_response(
        {
            "status": "completed",
            "summary": "Bootstrap complete; authentication boundary recorded.",
            "next_action": "Continue to validation",
            "failure_attribution": {
                "category": "no_progress",
                "detail": "none",
                "blockers": [],
            },
            "repair_actions": [],
        },
        message={"role": "assistant", "content": ""},
        envelope={"node_id": "host_context_bootstrap", "response_language": "en-US"},
        task={"worker_kind": "host_pentest", "metadata": {}},
    )

    assert normalized["status"] == "completed"
    assert normalized["failure_attribution"]["category"] == ""
    assert normalized["metadata"]["failure_attribution_normalized"] == {
        "from_category": "no_progress",
        "reason": "completed_without_blockers_or_repairs",
    }

    cfg = type("Cfg", (), {"max_total_turns_per_task": 120})()
    plan = _contract_retry_plan(
        normalized,
        {},
        envelope={"node_id": "host_context_bootstrap", "response_language": "en-US"},
        turn_index=2,
        config=cfg,
    )
    assert plan is None


def test_a_specific_failure_is_not_overwritten_by_the_stall_note() -> None:
    """"You missed a required field" is more useful than "you stalled"."""

    from netsec_legacy_v2_runtime.agent_worker_runner import (
        _note_repeated_call_without_new_evidence,
    )

    normalized = {
        "status": "deferred",
        "summary": "missing field",
        "failure_attribution": {
            "category": "structured_output_invalid",
            "blockers": ["missing_asset_discoveries"],
        },
        "repair_actions": (),
    }
    kept = _note_repeated_call_without_new_evidence(normalized, ("curl_http_probe",))

    assert kept["failure_attribution"]["category"] == "structured_output_invalid"
    assert kept["failure_attribution"]["blockers"] == ["missing_asset_discoveries"]


def test_a_non_recoverable_failure_is_not_re_asked() -> None:
    """Only a shape problem or a stall is worth another turn."""

    from netsec_legacy_v2_runtime.agent_worker_runner import _contract_retry_plan

    cfg = type("Cfg", (), {"max_total_turns_per_task": 120})()
    plan = _contract_retry_plan(
        {
            "status": "failed",
            "summary": "no network",
            "failure_attribution": {
                "category": "target_unreachable",
                "blockers": ["connect_timeout"],
            },
            "repair_actions": (),
        },
        {},
        envelope={"node_id": "web_surface_assessment", "response_language": "en-US"},
        turn_index=3,
        config=cfg,
    )
    assert plan is None
