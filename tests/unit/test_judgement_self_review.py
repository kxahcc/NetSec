"""F12: a key verdict is only accepted after its own counter-hypothesis check.

The judge wrote one verdict per channel, first try, and the platform either took
it or not -- the model never had to ask itself "what else could explain this?".
The other half of the design (``agent_execution.py`` declares
``reflection_on_failure`` for the proof nodes) already existed for *failures*.

This is the acceptance-side review, with two properties that make it a review
rather than a second vote:

* it can only **downgrade**: an accepted row without a ruled-out
  counter-hypothesis becomes ``needs_evidence``; nothing here can promote a row;
* it is **bounded**: a missing review is fed back through the existing
  contract-retry lane (which shows the model its own verdict), so there is one
  extra pass, not a loop.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.judgement_self_review import (  # noqa: E402
    COUNTER_HYPOTHESIS_UNRESOLVED,
    SELF_REVIEW_MISSING,
    apply_self_review_gate,
)


def _accepted(**over) -> dict:
    row = {
        "channel_id": "ch-1",
        "class": "sqli",
        "status": "accepted",
        "evidence": ["ev_tool_1"],
        "reason": "boolean pair differed",
    }
    row.update(over)
    return row


def test_an_accepted_row_without_a_review_is_downgraded() -> None:
    rows, report = apply_self_review_gate([_accepted()])
    assert rows[0]["status"] == "needs_evidence"
    assert SELF_REVIEW_MISSING in rows[0]["missing"]
    assert report[SELF_REVIEW_MISSING] == 1
    # The reviewer asks for it: the row is named so the next attempt is actionable.
    assert report["rows_without_review"] == ["ch-1"]


def test_a_ruled_out_counter_hypothesis_keeps_the_verdict() -> None:
    rows, report = apply_self_review_gate(
        [
            _accepted(
                self_review={
                    "counter_hypothesis": "the difference could be a cached page",
                    "ruled_out": True,
                    "missing": [],
                }
            )
        ]
    )
    assert rows[0]["status"] == "accepted"
    assert report[SELF_REVIEW_MISSING] == 0 and report["reviewed"] == 1


def test_a_differential_response_shape_is_its_own_counter_hypothesis_review() -> None:
    rows, report = apply_self_review_gate(
        [
            _accepted(
                shape={
                    "evidence_shape": "differential_response",
                    "baseline": "normal id returned one row",
                    "mutated": "quote payload returned a MariaDB error",
                    "observable_difference": "database error only in the mutated response",
                }
            )
        ]
    )

    assert rows[0]["status"] == "accepted"
    assert rows[0]["self_review"]["ruled_out"] is True
    assert report["reviewed"] == 1
    assert report[SELF_REVIEW_MISSING] == 0


def test_an_unauthenticated_source_read_shape_supplies_the_control() -> None:
    rows, report = apply_self_review_gate(
        [
            _accepted(
                **{"class": "info_disclosure"},
                cwe="CWE-538",
                shape={
                    "evidence_shape": "static_file_exposure",
                    "status": 200,
                    "authentication_required": False,
                    "content_markers": ["<?php", "SELECT"],
                },
            )
        ]
    )

    assert rows[0]["status"] == "accepted"
    assert report["reviewed"] == 1


def test_a_counter_hypothesis_the_model_cannot_exclude_becomes_needs_evidence() -> None:
    rows, report = apply_self_review_gate(
        [
            _accepted(
                self_review={
                    "counter_hypothesis": "the reflected value may be static",
                    "ruled_out": False,
                    "missing": ["a request whose parameter value changes the response"],
                }
            )
        ]
    )
    assert rows[0]["status"] == "needs_evidence"
    assert COUNTER_HYPOTHESIS_UNRESOLVED in rows[0]["missing"]
    assert "a request whose parameter value changes the response" in rows[0]["missing"]
    assert "counter_hypothesis" in rows[0]["reason"]
    assert report[COUNTER_HYPOTHESIS_UNRESOLVED] == 1
    # It was reviewed -- the gap is the model's own, not a missing field.
    assert report["rows_without_review"] == []


def test_the_review_can_never_promote() -> None:
    """A row the model did not accept stays unaccepted, whatever the review says."""

    rows, _report = apply_self_review_gate(
        [
            {
                "channel_id": "ch-2",
                "class": "sqli",
                "status": "needs_evidence",
                "evidence": ["ev_tool_2"],
                "self_review": {"counter_hypothesis": "none", "ruled_out": True},
            }
        ]
    )
    assert rows[0]["status"] == "needs_evidence"


def test_rows_that_were_never_accepted_are_left_alone() -> None:
    rows, report = apply_self_review_gate(
        [
            {"channel_id": "ch-3", "status": "refuted", "reason": "no reflection"},
            {"channel_id": "ch-4", "status": "inconclusive"},
        ]
    )
    assert [row["status"] for row in rows] == ["refuted", "inconclusive"]
    assert report[SELF_REVIEW_MISSING] == 0 and report["reviewed"] == 0


def test_the_verdict_vocabulary_is_honoured() -> None:
    """``confirmed`` / ``verified`` are accepted spellings; they are still gated."""

    rows, report = apply_self_review_gate(
        [{"channel_id": "ch-5", "status": "confirmed"}, {"channel_id": "ch-6", "status": "verified"}]
    )
    assert [row["status"] for row in rows] == ["needs_evidence", "needs_evidence"]
    assert report[SELF_REVIEW_MISSING] == 2


def test_observation_rows_do_not_require_a_counter_hypothesis() -> None:
    rows, report = apply_self_review_gate(
        [
            _accepted(
                channel_id="service-reachability",
                shape="unauthenticated_reachable",
                status="confirmed",
            ),
            _accepted(
                channel_id="technology-version",
                evidence_shape="version_association",
                status="confirmed",
            ),
            _accepted(channel_id="sqli-proof", status="confirmed"),
        ]
    )

    assert [row["status"] for row in rows] == [
        "confirmed",
        "confirmed",
        "needs_evidence",
    ]
    assert report["observation_rows"] == 2
    assert report["checked"] == 1
    assert report["rows_without_review"] == ["sqli-proof"]


# --- the requirement has to be visible, and the re-ask actionable -------------


def test_the_judge_contract_asks_for_the_counter_hypothesis() -> None:
    from netsec_legacy_v2_runtime.runner_helpers import _node_output_contract

    def _contract(node_id: str, worker_kind: str = "host_pentest") -> dict:
        return _node_output_contract(
            envelope={"agent_role": worker_kind, "node_id": node_id},
            task={
                "task_id": "t1",
                "worker_kind": worker_kind,
                "metadata": {"target_phase": node_id},
            },
        )

    host = _contract("host_evidence_judge")
    assert "self_review" in host["accepted_shapes"]["evidence_judgements"][0]
    assert "counter-hypothesis" in str(host.get("judgement_boundary") or "")
    assert "observation/context row does not need" in str(host.get("judgement_boundary") or "")

    stage1 = _contract("evidence_judge", worker_kind="evidence_judge")
    assert "self_review" in stage1["accepted_shapes"]["evidence_judgements"][0]
    assert "self_review" in str(stage1.get("final_response_boundary") or "")

    # Non-judge nodes are not asked for a verdict review.
    other = _contract("web_existence_validation")
    assert "self_review" not in str(other)


def test_the_re_ask_names_the_rows_and_the_question() -> None:
    from netsec_legacy_v2_runtime.agent_worker_runner import (
        _contract_retry_plan,
        _note_rows_without_self_review,
    )

    class _Config:
        max_total_turns_per_task = 48

    normalized = _note_rows_without_self_review(
        {"status": "completed", "summary": "judged"}, ("ch-1",)
    )
    plan = _contract_retry_plan(
        normalized,
        {},
        envelope={"response_language": "en-US"},
        turn_index=1,
        config=_Config(),
    )
    assert plan is not None
    assert "ch-1" in plan["correction"]
    assert "counter-hypothesis" in plan["correction"]
    assert plan["repair_only"] is False
