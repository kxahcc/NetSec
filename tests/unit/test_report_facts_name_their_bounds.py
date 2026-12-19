"""The facts the report writer is handed name their own bounds.

Measured 2026-09-20: ``number_facts`` walked the fact bundle in alphabetical key order, so the
``findings`` list -- one numbered fact per row, up to sixty -- filled the whole block on a large
report.  The counts, the risk level and the report/ledger consistency block, which the narrative
has to state, were dropped by the ``MAX_FACTS`` bound with nothing saying so.  Long values were
cut at 300 characters the same silent way.

Wanted: scalars first (a row list may never crowd out the readings), one fact that names what
the bound hid, and a cut value that carries its true length in its label.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.report_self_check import (  # noqa: E402
    MAX_FACTS,
    MAX_FACT_VALUE_CHARS,
    number_facts,
)


def _finding(index: int, *, title_chars: int = 20) -> dict[str, str]:
    return {
        "finding_id": f"finding_{index}",
        "target": f"http://h/{index}",
        "title": "t" * title_chars,
        "severity": "high",
    }


def _scalars() -> dict[str, object]:
    return {
        "confirmed_count": 4,
        "candidate_count": 3,
        "highest_risk": "high",
        "evidence_count": 12,
        "host_run_count": 1,
        "completed_host_run_count": 1,
        "confirmed_rows_vs_ledger": {"consistent": True},
    }


def test_a_full_row_list_never_crowds_out_the_readings() -> None:
    facts = {**_scalars(), "findings": [_finding(index) for index in range(60)]}
    rows = number_facts(facts, language="zh-CN")

    keys = {row["key"] for row in rows if "[" not in row["key"]}
    assert {"confirmed_count", "candidate_count", "highest_risk", "evidence_count"} <= keys
    assert "confirmed_rows_vs_ledger" in keys
    assert len(rows) == MAX_FACTS
    # And what the bound hid is named, not silent.
    disclosure = [row for row in rows if row["key"] == "facts_omitted"]
    assert disclosure, "a bounded block has to say so"
    assert "findings[" in disclosure[0]["value"]


def test_a_cut_value_carries_its_true_length() -> None:
    long_value = "s" * 400
    rows = number_facts({"scope_note": long_value}, language="en-US")

    row = rows[0]
    assert len(row["value"]) == MAX_FACT_VALUE_CHARS
    assert f"cut {MAX_FACT_VALUE_CHARS}/400 chars" in row["label"]


def test_the_row_list_alone_would_fill_the_block() -> None:
    """Non-vacuity: this is why the order matters -- 60 rows are exactly the whole budget."""

    rows = number_facts({"findings": [_finding(index) for index in range(60)]}, language="en-US")
    assert len(rows) == MAX_FACTS
    assert all("[" in row["key"] for row in rows)


def test_a_small_bundle_is_left_alone() -> None:
    rows = number_facts({**_scalars(), "findings": [_finding(0)]}, language="en-US")

    assert not [row for row in rows if row["key"] == "facts_omitted"]
    assert all("cut " not in row["label"] for row in rows)
