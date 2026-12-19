"""The console reads the ledger, not a second story about the run (C26/C52).

The projection is the only thing the disposal page renders, so it has to be checkable on
its own: stable order (open first, the model's leads before the derived ones), a terminal
flag that comes from the ledger's own vocabulary, every open row carrying its named gap,
and no invented content when the ledger is empty.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "packages" / "contracts", ROOT / "services" / "control_plane", ROOT):
    sys.path.insert(0, str(_path))

from netsec_control_plane.obligation_projection import (  # noqa: E402
    PROJECTION_SCHEMA_VERSION,
    obligation_projection,
)
from netsec_control_plane.obligation_runtime import obligation_ledger_from_events  # noqa: E402


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _hypothesis(target: str, claim_class: str) -> _Event:
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "task_id": "task-1",
            "status": "completed",
            "summary": "proposed a lead",
            "metadata": {
                "agent_hypotheses": [
                    {"target": target, "class": claim_class, "claim": "maybe", "evidence_criteria": ["x"]}
                ]
            },
        },
    )


def _intel(target: str, claim_class: str) -> _Event:
    return _Event(
        "cve_intel.looked_up",
        {
            "component": "jquery",
            "version": "3.4",
            "cve_ids": ["CVE-2020-11022"],
            "expected_classes": [claim_class],
            "target": target,
        },
    )


def test_the_projection_carries_the_ledgers_own_numbers() -> None:
    ledger = obligation_ledger_from_events((_hypothesis("http://target/item", "sqli"),))
    projection = obligation_projection(ledger, engagement_id="eng-1", event_count=1)
    assert projection["schema_version"] == PROJECTION_SCHEMA_VERSION
    assert projection["summary"]["obligation_total"] == 1
    assert projection["summary"]["open_obligation_count"] == 1
    row = projection["obligations"][0]
    assert row["class"] == "sqli"
    assert row["terminal"] is False
    assert row["missing"]
    assert projection["gaps"] == [
        {"obligation_id": row["obligation_id"], "missing": ", ".join(row["missing"])}
    ]


def test_open_rows_come_first_and_hypotheses_before_the_derived_ones() -> None:
    ledger = obligation_ledger_from_events(
        (_intel("http://target/intel", "xss"), _hypothesis("http://target/item", "sqli"))
    )
    projection = obligation_projection(ledger, engagement_id="eng-1")
    origins = [row["origin"] for row in projection["obligations"]]
    assert origins[0] == "hypothesis"
    assert projection["obligations"][-1]["origin"] == "intel"


def test_an_empty_ledger_projects_zero_rows_and_no_gaps() -> None:
    projection = obligation_projection(
        obligation_ledger_from_events(()), engagement_id="eng-empty"
    )
    assert projection["obligations"] == []
    assert projection["gaps"] == []
    assert projection["summary"]["obligation_total"] == 0


def test_the_projection_says_where_the_reading_came_from() -> None:
    projection = obligation_projection(
        obligation_ledger_from_events(()), engagement_id="eng-2", event_count=42
    )
    assert projection["engagement_id"] == "eng-2"
    assert projection["event_count"] == 42
    assert projection["generated_at"]
