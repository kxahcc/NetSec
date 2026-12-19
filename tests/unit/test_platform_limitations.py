"""F27: how often the platform actually limited the model, with the reason.

Every bound already writes a trace when it fires.  This reading collects them so
"the agent was held back" is a number with reasons instead of an opinion.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.platform_limitations import (  # noqa: E402
    LIMITATION_KINDS,
    summarize_platform_limitations,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _turn(metadata: dict, **body) -> _Event:
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {"metadata": metadata, **body},
    )


def test_an_empty_run_is_a_visible_zero() -> None:
    summary = summarize_platform_limitations([])
    assert summary["platform_limitation_total"] == 0
    assert summary["platform_limitation_counts"] == {}
    assert summary["platform_limitation_readable"] == "none recorded"


def test_contract_retries_are_counted_with_the_missing_field() -> None:
    summary = summarize_platform_limitations(
        [_turn({"contract_failure_count": 2, "contract_retry_correction": "emit the keys", "contract_missing": "evidence_judgements"})]
    )
    assert summary["platform_limitation_counts"]["contract_retry"] == 1
    assert "evidence_judgements" in summary["platform_limitation_reasons"]["contract_retry"]


def test_tool_suppressions_are_counted() -> None:
    events = [
        _Event("agent_runtime.tool_call_completed", {"status": "repeated_failure_suppressed"}),
        _Event("agent_runtime.tool_call_completed", {"status": "read_budget_suppressed"}),
        # A normal call is not a limitation.
        _Event("agent_runtime.tool_call_completed", {"status": "completed"}),
    ]
    summary = summarize_platform_limitations(events)
    assert summary["platform_limitation_counts"]["tool_suppressed"] == 2
    assert set(summary["platform_limitation_reasons"]["tool_suppressed"]) == {
        "repeated_failure_suppressed",
        "read_budget_suppressed",
    }


def test_a_suppression_written_as_metadata_is_counted() -> None:
    """The shape a live run actually writes (F42).

    The control plane names the event after the lifecycle status, so a refused
    call arrives as ``tool_call_completed``; the executor's own status travels in
    ``metadata.executor_status``.  Reading only ``status`` made this row a
    reading that could never fire on a real run.
    """

    events = [
        _Event(
            "agent_runtime.tool_call_completed",
            {
                "status": "completed",
                "metadata": {"executor_status": "repeated_failure_suppressed"},
            },
        ),
        _Event(
            "agent_runtime.tool_call_completed",
            {"status": "completed", "metadata": {"repeat_failure_suppressed": True}},
        ),
        _Event(
            "agent_runtime.tool_call_completed",
            {"status": "completed", "metadata": {"executor_status": "success"}},
        ),
    ]
    summary = summarize_platform_limitations(events)
    assert summary["platform_limitation_counts"]["tool_suppressed"] == 2
    assert set(summary["platform_limitation_reasons"]["tool_suppressed"]) == {
        "repeated_failure_suppressed"
    }


def test_judgement_downgrades_from_every_gate_are_counted() -> None:
    summary = summarize_platform_limitations(
        [
            _turn(
                {
                    "evidence_replay": {
                        "record_intact": 1,
                        "record_missing": 1,
                        "artifact_not_read": 2,
                        "downgraded": ["a", "b"],
                    },
                    "judgement_self_review": {
                        "self_review_missing": 1,
                        "counter_hypothesis_unresolved": 1,
                    },
                }
            )
        ]
    )
    counts = summary["platform_limitation_counts"]["judgement_downgraded"]
    # Weighted by the rows each gate turned down: record_missing(1) +
    # artifact_not_read(2) + self_review_missing(1) + counter_hypothesis(1).
    assert counts == 5, counts
    reasons = "\n".join(summary["platform_limitation_reasons"]["judgement_downgraded"])
    assert "record_missing" in reasons and "artifact_not_read" in reasons
    # The self-review gate is a different kind of limit, counted under the same
    # "downgraded" bucket with its own reason.
    assert summary["platform_limitation_reasons"]["judgement_downgraded"].get(
        "self_review:self_review_missing"
    ) == 1


def test_platform_written_rows_and_routing_limits_are_named() -> None:
    events = [
        _turn(
            {},
            evidence_judgements=[
                {"evidence_id": "ev_1", "reason": "auto: no explicit judgement provided; evidence stays un-promoted"}
            ],
        ),
        _Event(
            "agent_framework.service_handler_executed",
            {
                "audit_payload": {
                    "model_route_decision": {"node_id": "scope_confirmation", "outcome": "illegal"}
                }
            },
        ),
        _Event(
            "agent_framework.service_handler_executed",
            {
                "audit_payload": {
                    "model_route_decision": {"node_id": "stage1_summary", "outcome": "not_a_decision_point"}
                }
            },
        ),
    ]
    summary = summarize_platform_limitations(events)
    assert summary["platform_limitation_counts"]["judgement_auto_filled"] == 1
    assert summary["platform_limitation_counts"]["routing_limited"] == 1
    # A node that is simply not a decision point is not a limitation on the model.
    assert "not_a_decision_point" not in summary["platform_limitation_readable"]


def test_all_kinds_are_declared_and_only_declared_kinds_are_used() -> None:
    summary = summarize_platform_limitations(
        [
            _turn({"cooperative_pause": True, "pause_boundary": "after_model_call"}),
            _turn({"contract_retry_correction": "x", "contract_failure_count": 1}),
        ]
    )
    assert set(summary["platform_limitation_counts"]) <= set(LIMITATION_KINDS)
    assert summary["platform_limitation_counts"]["pause"] == 1
    assert summary["platform_limitation_reasons"]["pause"] == {"after_model_call": 1}
