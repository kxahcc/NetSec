"""A verdict must answer for its counter-hypothesis exactly like a judgement row.

Why this file exists: the judge states its decision in one of two dialects -- the
``evidence_judgements`` rows, or the ``channel_verdicts`` journal its own node contract
asks for ("per-channel verdict journal: confirmed/refuted/unresolved").  The ledger reads
both, and the replay gate runs over both.  The acceptance-side self-review gate was wired
to the judgement rows only, so a channel *confirmed* through the verdict spelling was
never asked what else could explain the same bytes -- the same decision, reviewed or not,
depending on how the model wrote it.

Nothing here is about evidence being real: the rows are deliberately valid.  The tests
keep the row identical and vary only which dialect carries it.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.agent_worker_runner import _gate_self_review  # noqa: E402
from netsec_control_plane.judgement_self_review import (  # noqa: E402
    SELF_REVIEW_MISSING,
    apply_self_review_gate,
)

_CONFIRMED_WITHOUT_REVIEW = {
    "channel_id": "obligation:web:input:http://lab/x:GET:query:id:sqli",
    "class": "sqli",
    "status": "confirmed",
    "evidence_refs": ["ev_tool_abc123"],
    "reason": "the error-based payload returned rows",
}


def _normalized(*, judgements=(), verdicts=()) -> dict:
    payload: dict = {"evidence_judgements": list(judgements)}
    if verdicts:
        payload["metadata"] = {"channel_verdicts": list(verdicts)}
    return payload


def test_a_confirmed_verdict_is_asked_for_its_counter_hypothesis() -> None:
    normalized = _normalized(verdicts=[dict(_CONFIRMED_WITHOUT_REVIEW)])

    report = _gate_self_review(normalized)

    gated = normalized["metadata"]["channel_verdicts"][0]
    assert gated["status"] == "needs_evidence"
    assert SELF_REVIEW_MISSING in gated["missing"]
    assert report["checked"] == 1
    assert report[SELF_REVIEW_MISSING] == 1
    assert report["rows_without_review"] == [_CONFIRMED_WITHOUT_REVIEW["channel_id"]]


def test_the_judgement_dialect_behaves_identically() -> None:
    normalized = _normalized(judgements=[dict(_CONFIRMED_WITHOUT_REVIEW)])

    report = _gate_self_review(normalized)

    gated = normalized["evidence_judgements"][0]
    assert gated["status"] == "needs_evidence"
    assert SELF_REVIEW_MISSING in gated["missing"]
    assert report["checked"] == 1


def test_both_dialects_in_one_turn_are_summed_not_chosen_between() -> None:
    """Two rows, one per dialect, must both be gated and both be counted."""

    second = {**_CONFIRMED_WITHOUT_REVIEW, "channel_id": "obligation:web:endpoint:http://lab/y::::xss"}
    normalized = _normalized(
        judgements=[dict(_CONFIRMED_WITHOUT_REVIEW)],
        verdicts=[dict(second)],
    )

    report = _gate_self_review(normalized)

    assert normalized["evidence_judgements"][0]["status"] == "needs_evidence"
    assert normalized["metadata"]["channel_verdicts"][0]["status"] == "needs_evidence"
    assert report["checked"] == 2
    assert report[SELF_REVIEW_MISSING] == 2
    assert set(report["rows_without_review"]) == {
        _CONFIRMED_WITHOUT_REVIEW["channel_id"],
        second["channel_id"],
    }


def test_a_reviewed_acceptance_survives_in_either_dialect() -> None:
    reviewed = {
        **_CONFIRMED_WITHOUT_REVIEW,
        "self_review": {"counter_hypothesis": "the page echoes the payload unescaped", "ruled_out": True},
    }
    for key in ("judgements", "verdicts"):
        normalized = _normalized(**{key: [dict(reviewed)]})
        report = _gate_self_review(normalized)
        assert report["reviewed"] == 1
        assert report[SELF_REVIEW_MISSING] == 0


def test_the_gate_never_promotes() -> None:
    """A row the model did not accept passes through untouched, in either dialect."""

    unresolved = {"channel_id": "obligation:web:endpoint:http://lab/z::::sqli", "status": "unresolved"}
    normalized = _normalized(judgements=[dict(unresolved)], verdicts=[dict(unresolved)])
    report = _gate_self_review(normalized)
    assert normalized["evidence_judgements"][0]["status"] == "unresolved"
    assert normalized["metadata"]["channel_verdicts"][0]["status"] == "unresolved"
    assert report["checked"] == 0


def test_the_single_dialect_gate_still_reports_by_itself() -> None:
    """The module keeps its own contract: one list in, that list's reading out."""

    rows, report = apply_self_review_gate([dict(_CONFIRMED_WITHOUT_REVIEW)])
    assert rows[0]["status"] == "needs_evidence"
    assert report["checked"] == 1
