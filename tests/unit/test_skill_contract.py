"""Skill contract: recommendations and rejections come from the model, with a
basis (Wave 6, applying the review 03 §4.10 lesson to skills)."""

from __future__ import annotations

from netsec_control_plane.skill_contract import (
    MISSING_RECOMMENDATION_BASIS,
    MISSING_REJECTION_REASON,
    record_from_turn,
    summarize_skill_contracts,
)


def test_recommendations_need_a_basis_and_rejections_need_a_reason() -> None:
    record = record_from_turn(
        task_id="t1",
        contract={
            "required": ["wstg-injection"],
            "recommended": [
                {"skill": "xss", "basis": "reflected parameter observed", "accepted": True},
                {"skill": "ssrf"},
            ],
            "rejected": [
                {"skill": "jwt", "reason": "no token issued by this target"},
                {"skill": "xxe"},
            ],
        },
    )
    assert record is not None
    assert record.decided_by == "model"
    assert {item.skill for item in record.recommended} == {"xss", "ssrf"}
    assert MISSING_RECOMMENDATION_BASIS in record.missing
    assert MISSING_REJECTION_REASON in record.missing


def test_readings_show_the_layers_in_use() -> None:
    records = [
        record_from_turn(
            contract={
                "recommended": [{"skill": "xss", "basis": "echoed input"}],
                "loaded": ["xss"],
                "rejected": [{"skill": "jwt", "reason": "no tokens observed"}],
            }
        ),
        record_from_turn(contract={"recommended": [{"skill": "ssrf", "basis": "url parameter"}]}),
    ]
    summary = summarize_skill_contracts([row for row in records if row is not None])
    assert summary["contract_turn_count"] == 2
    assert summary["recommended_skill_count"] == 2
    assert summary["recommended_with_basis_ratio"] == 1.0
    assert summary["rejected_with_reason_ratio"] == 1.0
    assert summary["loaded_skill_count"] == 1
    assert summary["zero_contract_turns"] is False


def test_no_contract_at_all_is_an_alarm() -> None:
    summary = summarize_skill_contracts([])
    assert summary["zero_contract_turns"] is True
    assert record_from_turn(contract=None) is None
