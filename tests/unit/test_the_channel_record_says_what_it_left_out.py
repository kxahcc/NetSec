"""The channel terminal-state record must not read as a complete list when it is not one.

Measured on eng_8de26749375f4715b088 (2026-09-22): the durable record said
``channel_count: 35`` and carried **20** rows, with no field saying anything was left out,
and it dropped the two counters the projection computes -- ``channels_registered_unjudged``
and ``channels_without_class``.  A reader counting rows got a different denominator from the
one the record claimed, and "35 channels, all handled" was not answerable from the record.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from netsec_control_plane.app import _channel_terminal_states_record  # noqa: E402


def _reading(count: int) -> dict:
    rows = [
        {
            "channel_id": f"candidate:ch-{index}",
            "category": "unclassified" if index % 2 else "technology_disclosure",
            "target": "http://dvwa.local/",
            "terminal_state": "unresolved",
            "terminal_reason": "registered_unjudged",
        }
        for index in range(count)
    ]
    return {
        "channels": rows,
        "channel_count": count,
        "confirmed": 0,
        "refuted": 0,
        "unresolved": count,
        "missing_terminal_state_count": 0,
        "channels_registered_unjudged": count - 1,
        "channels_without_class": 12,
        "coverage_depth": "evidence_only",
    }


def test_the_record_counts_what_it_carries_and_what_it_left_out() -> None:
    record = _channel_terminal_states_record(_reading(35), node_id="host_report_recovery")

    assert record["channel_count"] == 35
    assert record["channels_recorded"] == 20
    assert record["channels_omitted"] == 15
    assert len(record["channels"]) == record["channels_recorded"]


def test_the_record_keeps_the_two_counters_that_were_dropped() -> None:
    record = _channel_terminal_states_record(_reading(35), node_id="host_report_recovery")

    assert record["channels_registered_unjudged"] == 34
    assert record["channels_without_class"] == 12


def test_a_short_list_says_nothing_was_left_out() -> None:
    record = _channel_terminal_states_record(_reading(3), node_id="host_report_recovery")

    assert record["channels_recorded"] == 3
    assert record["channels_omitted"] == 0
