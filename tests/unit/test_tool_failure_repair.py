"""F29: did a tool failure get repaired, repeat, or go unanswered?"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.tool_failure_repair import (  # noqa: E402
    summarize_tool_failures,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _call(tool_id: str, status: str, *, failure_class: str = "", category: str = "") -> _Event:
    # The control plane names the event after the status, so a failure arrives as
    # ``tool_call_failed`` and not as ``tool_call_completed`` with a status field.
    return _Event(
        f"agent_runtime.tool_call_{status}",
        {
            "tool_id": tool_id,
            "status": status,
            "error_message": failure_class,
            "metadata": {"failure_category": category},
        },
    )


def test_an_empty_run_is_a_visible_zero() -> None:
    summary = summarize_tool_failures([])
    assert summary["tool_failure_count"] == 0
    assert summary["tool_failure_repaired_ratio"] == 0.0
    assert summary["tool_failure_by_class"] == {}
    assert summary["tool_failure_readable"] == "no tool failures recorded"


def test_a_second_call_that_works_is_a_repair() -> None:
    summary = summarize_tool_failures(
        [
            _call("curl_http_probe", "failed", failure_class="timeout"),
            _call("curl_http_probe", "completed"),
        ]
    )
    assert summary["tool_failure_count"] == 1
    assert summary["tool_failure_repaired_count"] == 1
    assert summary["tool_failure_repaired_ratio"] == 1.0
    assert summary["tool_failure_by_class"]["timeout"]["repaired"] == 1


def test_the_same_class_returning_is_not_a_repair() -> None:
    summary = summarize_tool_failures(
        [
            _call("resource_read", "failed", failure_class="tool_misuse"),
            _call("resource_read", "failed", failure_class="tool_misuse"),
        ]
    )
    assert summary["tool_failure_repeated_count"] == 1
    assert summary["tool_failure_repaired_count"] == 0
    # The second failure has no call after it, so it is counted as unanswered:
    # "repeated" answers "how many failures came back", not "how many happened".
    assert summary["tool_failure_no_retry_count"] == 1
    assert summary["tool_failure_repeated_ratio"] == 0.5


def test_a_failure_nobody_retried_is_named_as_such() -> None:
    summary = summarize_tool_failures(
        [
            _call("nuclei_fingerprint", "failed", failure_class="timeout"),
            _call("curl_http_probe", "completed"),
        ]
    )
    assert summary["tool_failure_no_retry_count"] == 1
    # A *different* tool finishing does not repair the failing one.
    assert summary["tool_failure_repaired_count"] == 0


def test_a_refused_retry_is_blocked_rather_than_unanswered() -> None:
    summary = summarize_tool_failures(
        [
            _call("resource_read", "failed", failure_class="dependency_missing"),
            _call("resource_read", "repeated_failure_suppressed"),
        ]
    )
    assert summary["tool_failure_blocked_count"] == 1
    assert summary["tool_failure_no_retry_count"] == 0
    assert summary["tool_failure_suppressed_count"] == 1
    # A refused call is not itself a failure.
    assert summary["tool_failure_count"] == 1


def test_a_refusal_written_as_metadata_is_still_a_refusal() -> None:
    """The producer maps a refusal onto ``completed`` and names the state in metadata.

    Reading only the event status made a suppressed retry look like a *successful*
    one -- i.e. a repair that never happened (F42).
    """

    suppressed = _Event(
        "agent_runtime.tool_call_completed",
        {
            "tool_id": "resource_read",
            "status": "completed",
            "metadata": {
                "executor_status": "repeated_read_suppressed",
                "repeat_failure_suppressed": True,
            },
        },
    )
    summary = summarize_tool_failures(
        [
            _call("resource_read", "failed", failure_class="tool_misuse"),
            suppressed,
        ]
    )
    assert summary["tool_failure_repaired_count"] == 0
    assert summary["tool_failure_blocked_count"] == 1
    assert summary["tool_failure_suppressed_count"] == 1


def test_the_class_comes_from_the_producer_and_a_disagreement_is_reported() -> None:
    """r11: three nuclei timeouts were filed as ``dependency_missing`` (F41)."""

    summary = summarize_tool_failures(
        [
            _call(
                "nuclei_fingerprint",
                "failed",
                failure_class="timeout",
                category="dependency_missing",
            )
        ]
    )
    assert list(summary["tool_failure_by_class"]) == ["timeout"]
    assert summary["tool_failure_class_mismatch_count"] == 1
    assert summary["tool_failure_class_mismatches"] == (
        "nuclei_fingerprint:timeout!=dependency_missing",
    )


def test_successful_calls_are_not_failures() -> None:
    summary = summarize_tool_failures(
        [_call("curl_http_probe", "completed"), _call("httpx_probe", "completed")]
    )
    assert summary["tool_failure_count"] == 0
    assert summary["tool_failure_by_class"] == {}


def test_classes_are_counted_apart() -> None:
    summary = summarize_tool_failures(
        [
            _call("curl_http_probe", "failed", failure_class="timeout"),
            _call("curl_http_probe", "completed"),
            _call("resource_read", "failed", failure_class="policy_blocked"),
            _call("resource_read", "failed", failure_class="policy_blocked"),
        ]
    )
    assert summary["tool_failure_by_class"]["timeout"] == {
        "repaired": 1,
        "repeated": 0,
        "blocked": 0,
        "no_retry": 0,
    }
    assert summary["tool_failure_by_class"]["policy_blocked"]["repeated"] == 1


def test_host_turn_projection_failures_are_counted_once_and_repaired() -> None:
    failed_turn = _Event(
        "host.agent_turn.completed",
        {
            "recent_results": [
                {
                    "call_id": "host-call-1",
                    "tool_id": "curl_http_probe",
                    "status": "timeout",
                    "error": "Timed out after 12s",
                }
            ]
        },
    )
    repaired_turn = _Event(
        "host.agent_turn.completed",
        {
            "recent_results": [
                {
                    "call_id": "host-call-1",
                    "tool_id": "curl_http_probe",
                    "status": "timeout",
                    "error": "Timed out after 12s",
                },
                {
                    "call_id": "host-call-2",
                    "tool_id": "curl_http_probe",
                    "status": "completed",
                    "error": "",
                },
            ]
        },
    )

    summary = summarize_tool_failures([failed_turn, repaired_turn])

    assert summary["tool_failure_count"] == 1
    assert summary["tool_failure_repaired_count"] == 1
    assert summary["tool_failure_repeated_count"] == 0
    assert summary["tool_failure_by_class"]["timeout"]["repaired"] == 1


def test_host_invalid_arguments_are_real_tool_failures() -> None:
    summary = summarize_tool_failures(
        [
            _Event(
                "host.agent_turn.completed",
                {
                    "recent_results": [
                        {
                            "call_id": "host-call-decision",
                            "tool_id": "decision",
                            "status": "invalid_arguments",
                            "error": "Unknown tool_id: decision",
                        }
                    ]
                },
            )
        ]
    )

    assert summary["tool_failure_count"] == 1
    assert summary["tool_failure_no_retry_count"] == 1
    assert summary["tool_failure_by_class"]["invalid_arguments"][
        "no_retry"
    ] == 1
