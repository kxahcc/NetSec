"""Per-class coverage read model (design review 03 §4.3)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.class_coverage import (
    build_class_coverage,
    classes_for_input,
    merge_ledger_verdicts,
)
from netsec_control_plane.reporting import _coverage_gap_section  # noqa: E402


def test_structural_floor_is_target_neutral() -> None:
    assert "sqli" in classes_for_input("query")
    assert classes_for_input("upload") == ("file_upload",)
    assert classes_for_input("cookie")  # session/access classes apply
    assert classes_for_input("unknown_location") == ()


def test_units_are_counted_per_class_and_deduplicated() -> None:
    inputs = [
        {"endpoint": "http://h/item", "method": "GET", "location": "query", "name": "id"},
        {"endpoint": "http://h/item", "method": "GET", "location": "query", "name": "id"},
        {"endpoint": "http://h/upload", "method": "POST", "location": "upload", "name": "file"},
    ]
    coverage = build_class_coverage(inputs=inputs)
    classes = coverage["classes"]
    assert classes["file_upload"]["units"] == 1
    assert classes["sqli"]["units"] == 1, "the same input point counts once"
    assert coverage["class_count"] >= 3


def test_operations_add_state_change_classes() -> None:
    coverage = build_class_coverage(
        operations=[{"endpoint": "http://h/profile", "method": "POST", "effect": "update"}]
    )
    assert {"csrf", "business_logic"} <= set(coverage["classes"])


def test_structural_controls_are_context_not_class_obligations() -> None:
    coverage = build_class_coverage(
        inputs=[
            {
                "endpoint": "http://h/login.php",
                "method": "POST",
                "location": "body_form",
                "name": "user_token",
                "declared_type": "hidden",
            },
            {
                "endpoint": "http://h/login.php",
                "method": "POST",
                "location": "body_form",
                "name": "submit",
                "declared_type": "submit",
            },
            {
                "endpoint": "http://h/login.php",
                "method": "POST",
                "location": "body_form",
                "name": "username",
                "declared_type": "text",
            },
            {
                "endpoint": "http://h/security.php",
                "method": "POST",
                "location": "body_form",
                "name": "security",
                "declared_type": "select",
            },
        ]
    )

    assert coverage["context_only_input_count"] == 3
    assert coverage["classes"]["sqli"]["units"] == 1
    assert coverage["classes"]["xss"]["units"] == 1


def test_ledger_verdicts_attach_and_model_classes_beyond_the_floor_survive() -> None:
    coverage = build_class_coverage(
        inputs=[{"endpoint": "http://h/item", "method": "GET", "location": "query", "name": "id"}]
    )
    merged = merge_ledger_verdicts(
        coverage,
        accepted_by_class={"sqli": 1, "race_condition": 1},
        claims_by_class={"sqli": 3, "race_condition": 1, "xss": 1},
    )
    assert merged["classes"]["sqli"]["accepted_claims"] == 1
    assert merged["classes"]["sqli"]["claims"] == 3
    assert merged["classes"]["race_condition"]["units"] == 0
    assert "model-declared" in merged["classes"]["race_condition"]["note"]
    assert "xss" in merged["classes"]
    assert merged["classes_with_accepted_claim"] == 2


def test_two_spellings_of_one_class_are_one_coverage_row() -> None:
    """The class key is the canonical spelling, so units and claims meet.

    Measured on the first full acceptance run: the model wrote
    ``information_disclosure`` on its claims and the floor wrote ``info_disclosure`` on
    the units, so the row read "attempted, no claims" while the accepted claim sat under
    the other spelling of the same class.
    """

    merged = merge_ledger_verdicts(
        build_class_coverage(
            inputs=[
                {"endpoint": "http://h/config", "method": "GET", "location": "path", "name": ""}
            ]
        ),
        accepted_by_class={"information_disclosure": 1},
        claims_by_class={"information_disclosure": 2},
    )

    assert "information_disclosure" not in merged["classes"]
    assert merged["classes"]["info_disclosure"]["claims"] == 2
    assert merged["classes"]["info_disclosure"]["accepted_claims"] == 1


def _attempted_section(*, ledger_summary: dict) -> dict:
    coverage = merge_ledger_verdicts(
        build_class_coverage(
            inputs=[
                {"endpoint": "http://h/item", "method": "GET", "location": "query", "name": "id"}
            ]
        ),
        accepted_by_class={},
        claims_by_class={"sqli": 2},
    )
    section = _coverage_gap_section(
        input_coverage={"discovered_count": 1, "tested_count": 1, "untested_count": 0},
        class_coverage=coverage,
        ledger_summary=ledger_summary,
        response_language="zh-CN",
    )
    return next(item for item in section.items if item["class_code"] == "sqli")


def test_an_attempted_class_says_why_nothing_was_accepted() -> None:
    """`attempted / 0 accepted` with an empty cell is not a reading.

    Measured on r22: five DVWA classes showed exactly that while the ledger knew
    the reason for every one of their claims (one never got a platform judgement,
    one was judged inconclusive for want of a counterexample).  The cell now
    quotes the ledger's own reason vocabulary.
    """

    row = _attempted_section(
        ledger_summary={
            "missing_reasons_by_class": {
                "sqli": {"platform_judgement": 1, "counterexample": 1}
            }
        }
    )
    assert row["status"] == "attempted"
    assert row["accepted_claims"] == 0
    assert row["detail"], "an attempted class with no accepted claim must explain itself"
    assert "未决" in row["detail"] or "反例" in row["detail"], row["detail"]
    assert "没有任何模型为这条结论写过判定" in row["detail"], (
        "the unjudged claim's own reason is missing"
    )


def test_an_attempted_class_with_no_recorded_reason_says_so() -> None:
    """Non-vacuous: silence is reported as silence, not as an empty cell."""

    row = _attempted_section(ledger_summary={})
    assert row["detail"] == "有 2 条结论，0 条被接受，且没有记录不被接受的原因"
