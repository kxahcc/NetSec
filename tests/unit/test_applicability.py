"""Applicability judging: the model decides, the floor is only a safety net.

Decision (review 03): the platform owns the framework, the model owns the
content.  These tests pin the four readings that prove the model is in the loop
and that nothing disappears silently.
"""

from __future__ import annotations

from netsec_control_plane.applicability import (
    DECIDED_BY_FLOOR,
    DECIDED_BY_MODEL,
    MISSING_APPLICABILITY_UNREVIEWED,
    MISSING_NARROWING_REASON,
    build_applicability,
    record_from_item,
    summarize_applicability,
)

UNITS = [
    {"endpoint": "http://h/item", "method": "GET", "location": "query", "name": "id"},
    {"endpoint": "http://h/upload", "method": "POST", "location": "upload", "name": "file"},
]


def _floor(location: str) -> tuple[str, ...]:
    return {
        "query": ("sqli", "xss"),
        "upload": ("file_upload",),
    }.get(location, ())


def test_unreviewed_units_stay_visible_as_not_attempted() -> None:
    records = build_applicability(units=UNITS, floor_classes_for=_floor)
    summary = summarize_applicability(records)
    assert summary["unit_count"] == 2
    assert summary["model_authored_unit_count"] == 0
    assert summary["unreviewed_unit_count"] == 2
    assert summary["zero_model_units_run"] is True, "no model participation is an alert"
    assert all(MISSING_APPLICABILITY_UNREVIEWED in record.missing for record in records)


def test_model_record_supersedes_the_floor_and_counts_as_authored() -> None:
    records = build_applicability(
        units=UNITS,
        floor_classes_for=_floor,
        model_records=[
            {
                "endpoint": "http://h/item",
                "method": "GET",
                "location": "query",
                "name": "id",
                "classes": ["sqli", "idor"],
                "basis": ["ev_tool_1"],
                "decided_by": "model",
            }
        ],
    )
    summary = summarize_applicability(records)
    assert summary["model_authored_unit_count"] == 1
    assert summary["model_authored_unit_ratio"] == 0.5
    assert summary["unreviewed_unit_count"] == 1
    authored = next(record for record in records if record.reviewed)
    assert authored.decided_by == DECIDED_BY_MODEL
    assert "idor" in authored.classes, "the model may extend past the floor"


def test_narrowing_without_an_observation_is_not_a_judgement() -> None:
    ungrounded = record_from_item(
        {
            "endpoint": "http://h/item",
            "method": "GET",
            "location": "query",
            "name": "id",
            "classes": ["sqli"],
            "narrowed": ["xss"],
            "reason": "",
        }
    )
    assert ungrounded is not None
    assert ungrounded.decided_by == DECIDED_BY_FLOOR
    assert MISSING_NARROWING_REASON in ungrounded.missing

    grounded = record_from_item(
        {
            "endpoint": "http://h/item",
            "method": "GET",
            "location": "query",
            "name": "id",
            "classes": ["sqli"],
            "narrowed": ["xss"],
            "reason": "value is numeric only and never echoed in the response",
        }
    )
    assert grounded is not None
    assert grounded.decided_by == DECIDED_BY_MODEL
    assert grounded.narrowing_justified is True


def test_narrowed_with_reason_ratio_is_reported() -> None:
    records = build_applicability(
        units=UNITS,
        floor_classes_for=_floor,
        model_records=[
            {
                "endpoint": "http://h/item",
                "method": "GET",
                "location": "query",
                "name": "id",
                "classes": ["sqli"],
                "narrowed": ["xss"],
                "reason": "no echo of the parameter was observed",
            },
            {
                "endpoint": "http://h/upload",
                "method": "POST",
                "location": "upload",
                "name": "file",
                "classes": [],
                "narrowed": ["file_upload"],
                "reason": "because",
            },
        ],
    )
    summary = summarize_applicability(records)
    assert summary["narrowed_unit_count"] == 2
    assert summary["narrowed_with_reason_ratio"] == 0.5
