"""F9: the report writer checks its own draft against the numbered facts.

r21 published narrative text nobody could trace because the writer ran once with
no way to check itself.  The loop is bounded, structural (a paragraph must cite an
existing fact id), and never publishes a paragraph that stayed unbacked.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.report_self_check import (  # noqa: E402
    number_facts,
    parse_paragraphs,
    revise_narrative,
    validate_paragraphs,
)


FACTS = {
    "confirmed_count": 2,
    "candidate_count": 5,
    "highest_risk": "high",
    "top_findings": [{"title": "read back from the parameter", "target": "http://h/a?id=1"}],
    "empty": "",
}


def test_facts_are_numbered_and_empties_skipped() -> None:
    numbered = number_facts(FACTS)
    ids = [row["id"] for row in numbered]
    assert ids[0] == "F1" and len(ids) == len(set(ids))
    assert all(row["value"] for row in numbered)
    assert not any(row["label"] == "empty" for row in numbered)
    assert any(row["label"].startswith("top_findings") for row in numbered)


def test_validation_only_looks_at_structure() -> None:
    violations = validate_paragraphs(
        [
            {"text": "two confirmed", "fact_ids": ["F1"]},
            {"text": "unbacked claim", "fact_ids": []},
            {"text": "cites nothing real", "fact_ids": ["F99"]},
        ],
        ["F1", "F2"],
    )
    kinds = [row["kind"] for row in violations]
    assert kinds == ["unbacked_paragraph", "unknown_fact_id"]
    assert violations[0]["index"] == 1


def test_parse_tolerates_prose_around_the_json() -> None:
    raw = 'Here is the report:\n{"paragraphs": [{"text": "a", "fact_ids": ["F1"]}]}\nThanks.'
    assert parse_paragraphs(raw) == [{"text": "a", "fact_ids": ["F1"]}]
    assert parse_paragraphs("not json at all") == []


def test_a_bad_draft_is_fed_back_and_fixed() -> None:
    calls: list[str] = []

    def fake(prompt: str) -> str:
        calls.append(prompt)
        if len(calls) == 1:
            return json.dumps(
                {
                    "paragraphs": [
                        {"text": "two findings are confirmed", "fact_ids": ["F1"]},
                        {"text": "the target is definitely vulnerable", "fact_ids": []},
                    ]
                }
            )
        return json.dumps(
            {
                "paragraphs": [
                    {"text": "two findings are confirmed", "fact_ids": ["F1"]},
                    {"text": "five candidates remain", "fact_ids": ["F2"]},
                ]
            }
        )

    narrative, trace = revise_narrative(
        facts=FACTS, call_model=fake, response_language="en-US", report_kind="results"
    )
    assert len(calls) == 2, "one revision followed the violation"
    assert "paragraph 1" in calls[1] and "cites no fact id" in calls[1]
    assert "definitely vulnerable" not in narrative
    assert "five candidates remain" in narrative
    assert trace["revisions"] == 1 and trace["dropped_paragraphs"] == 0


def test_a_model_that_never_fixes_it_gets_the_paragraph_dropped() -> None:
    def stub(_prompt: str) -> str:
        return json.dumps(
            {
                "paragraphs": [
                    {"text": "supported line", "fact_ids": ["F1"]},
                    {"text": "unsupported line", "fact_ids": []},
                ]
            }
        )

    narrative, trace = revise_narrative(
        facts=FACTS, call_model=stub, response_language="en-US", report_kind="results"
    )
    assert trace["revisions"] == 2, "revisions are bounded"
    assert trace["dropped_paragraphs"] == 1
    assert "unsupported line" not in narrative
    assert "supported line" in narrative


def test_a_good_draft_passes_without_a_revision() -> None:
    calls: list[str] = []

    def fake(prompt: str) -> str:
        calls.append(prompt)
        return json.dumps({"paragraphs": [{"text": "ok", "fact_ids": ["F1"]}]})

    narrative, trace = revise_narrative(
        facts=FACTS, call_model=fake, response_language="zh-CN", report_kind="results"
    )
    assert narrative == "ok"
    # The narrative half of the trace is exactly this; the trace also carries the
    # row half (F5: finding_texts / dropped_finding_texts / conflicts_accepted),
    # which is asserted in tests/unit/test_report_finding_texts.py.
    assert {
        key: trace[key]
        for key in ("revisions", "violations", "dropped_paragraphs", "paragraphs")
    } == {"revisions": 0, "violations": [], "dropped_paragraphs": 0, "paragraphs": 1}
    assert len(calls) == 1
