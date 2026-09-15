"""Per-class coverage read model (design review 03 §4.3)."""

from __future__ import annotations

from netsec_control_plane.class_coverage import (
    build_class_coverage,
    classes_for_input,
    merge_ledger_verdicts,
)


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
