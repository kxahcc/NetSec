"""A refusal has to tell the model what to write (ledger C.63b).

Measured on r22's report: 45 judgement claims, 16 accepted, 0 confirmed, and the missing
reasons were ``counterexample=8, class_unstated=5, reason_unstated=3, self_review_missing=2,
insufficient_evidence_shape=1, sensitivity_rationale=1``.  The model was told *that* its
rows were refused (a level-only token, ``host_evidence_needs_evidence``) and never *what*
was missing, so the same refusals came back turn after turn.

Two properties: every refused row's reason becomes a token the retry hint can name, and free
prose about what is missing stays prose (the vocabulary is the platform's own, so nothing
invents a new code).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_control_plane.app_helpers import (  # noqa: E402
    _host_stage_evidence_judge_feedback,
    _judge_missing_reasons,
)


def _row(*, status: str, missing: str) -> dict:
    return {
        "level": "l3",
        "status": status,
        "evidence_id": "ev_tool_1",
        "class": "sqli",
        "channel_id": "candidate:dvwa-sqli-module",
        "information_source": "observation",
        "reason": "the module answered 302 to /login.php, so the handler never ran",
        "missing": missing,
    }


def test_a_refusal_names_the_reason_and_the_repair() -> None:
    feedback = _host_stage_evidence_judge_feedback((_row(status="needs_evidence", missing="counterexample"),))

    assert "judge_missing:counterexample" in feedback["blockers"]
    assert any("counterexample that would have appeared" in action for action in feedback["repair_actions"]), (
        feedback["repair_actions"]
    )
    # The level token the repair router reads is still there.
    assert any(blocker.startswith("host_") for blocker in feedback["blockers"])


def test_unresolved_and_inconclusive_verdicts_still_request_repair() -> None:
    """A non-verdict is not an accepted verdict and must not close the loop."""

    for status in ("unresolved", "inconclusive"):
        feedback = _host_stage_evidence_judge_feedback((_row(status=status, missing=""),))

        assert any(blocker.startswith("host_") for blocker in feedback["blockers"]), status
        assert feedback["repair_actions"], status


def test_several_reasons_each_add_their_own_instruction() -> None:
    feedback = _host_stage_evidence_judge_feedback(
        (_row(status="needs_evidence", missing="record_missing; class_unstated"),)
    )

    assert "judge_missing:record_missing" in feedback["blockers"]
    assert "judge_missing:class_unstated" in feedback["blockers"]
    assert any("name the class" in action for action in feedback["repair_actions"])
    assert any("resource_read" in action for action in feedback["repair_actions"])


def test_free_prose_is_not_turned_into_a_reason_code() -> None:
    """The vocabulary stays the platform's; a sentence about what is missing is not a code."""

    assert _judge_missing_reasons("an authenticated session is needed here") == ()

    feedback = _host_stage_evidence_judge_feedback(
        (_row(status="needs_evidence", missing="an authenticated session is needed here"),)
    )

    assert not [item for item in feedback["blockers"] if item.startswith("judge_missing:")]
    # The row is still refused, and the sentence travels with the decision.
    assert any(item.startswith("host_") for item in feedback["blockers"])
    assert "authenticated session" in feedback["decisions"][0]["missing"]


def test_unaccepted_information_source_is_still_refused() -> None:
    row = {**_row(status="accepted", missing=""), "information_source": "inference"}

    feedback = _host_stage_evidence_judge_feedback((row,))

    assert feedback["decisions"][0]["status"] == "rejected"
