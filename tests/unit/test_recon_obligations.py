"""S1: the mapping layer turns observations into obligations (the coverage denominator).

Red-first cases (the recorded failures this slice must turn green):
* discovered endpoints/inputs were counted but never became *work* with a state,
  so "we found it and never touched it" had no denominator;
* the same endpoint written two ways produced two units, so counts drifted;
* a mapping run had no place to record the model's risk level, so "which targets
  are worth disposing" was never a reading.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.recon_obligations import (  # noqa: E402
    build_recon_obligations,
    recon_summary,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload
        self.created_at = "2026-09-17T00:00:00Z"


def _observed(*urls: str) -> _Event:
    return _Event(
        "agent_runtime.tool_call_completed",
        {"tool_id": "httpx_probe", "observed_urls": list(urls)},
    )


def _assessment() -> dict:
    return {
        "endpoints": [
            "http://h/",
            "http://h/login.php",
            "http://h/vulnerabilities/sqli/",
            "http://h/vulnerabilities/upload/",
        ],
        "technologies": ["PHP", "Apache"],
    }


def test_every_discovered_unit_becomes_an_obligation_with_a_state() -> None:
    events = [_observed("http://h/item?id=1", "http://h/item?name=x")]
    ledger = build_recon_obligations(events=events, assessment=_assessment())
    summary = recon_summary(ledger)

    assert summary["obligation_total"] > 0
    assert summary["by_domain"] == {"recon": summary["obligation_total"]}
    # Nothing is grounded yet: a discovered unit is a candidate until a recorded
    # request/response backs it, so the terminal rate starts at zero.
    assert summary["obligation_terminal_rate"] == 0.0
    assert summary["open_obligation_count"] == summary["obligation_total"]
    assert summary["endpoint_discovered"] == 4
    assert summary["input_discovered"] >= 2


def test_tool_output_links_become_recon_obligations() -> None:
    event = _Event(
        "agent_runtime.tool_call_completed",
        {
            "tool_id": "kali_bash_exec",
            "summary": 'href="vulnerabilities/exec/" href="vulnerabilities/upload/"',
            "metadata": {
                "arguments_preview": {
                    "command": "curl http://h/index.php",
                    "reason": "enumerate authenticated links",
                }
            },
        },
    )
    ledger = build_recon_obligations(
        events=[event],
        assessment={"endpoints": ["http://h/"]},
    )

    unit_ids = {record.key.unit_id for record in ledger.records.values()}
    assert "http://h/vulnerabilities/exec" in unit_ids
    assert "http://h/vulnerabilities/upload" in unit_ids


def test_grounded_units_reach_a_terminal_state_with_their_evidence() -> None:
    events = [_observed("http://h/item?id=1")]
    ledger = build_recon_obligations(
        events=events,
        assessment=_assessment(),
        evidence_by_unit={
            "http://h/login.php": ["ev_tool_login"],
            "http://h/vulnerabilities/sqli/": ["ev_tool_sqli"],
        },
    )
    summary = recon_summary(ledger)

    assert summary["terminal_by_status"].get("accepted") == 2
    assert 0.0 < summary["obligation_terminal_rate"] < 1.0
    record = ledger.record_for(
        next(
            record.key
            for record in ledger.records.values()
            if record.key.unit_id == "http://h/login.php"
        )
    )
    assert record is not None and record.evidence_refs == ("ev_tool_login",)


def test_the_same_unit_written_two_ways_is_one_obligation() -> None:
    ledger = build_recon_obligations(
        events=[_observed("http://H/login.php?")],
        assessment={"endpoints": ["http://h/login.php"]},
    )
    assert sum(
        1 for record in ledger.records.values() if record.key.unit_id == "http://h/login.php"
    ) == 1


def test_risk_levels_are_a_reading_and_a_ranked_target_set() -> None:
    ledger = build_recon_obligations(
        events=[_observed("http://h/item?id=1")],
        assessment=_assessment(),
        risk_by_unit={
            "http://h/login.php": "high",
            "http://h/vulnerabilities/sqli/": "critical",
            "http://h/vulnerabilities/upload/": "medium",
        },
    )
    summary = recon_summary(ledger)

    assert summary["unit_count"] > 0
    assert summary["risk_rated_count"] == 3
    assert 0.0 < summary["risk_rated_rate"] < 1.0
    # The target set carries the ledger's canonical unit id (identity for the
    # selection layer); the readable spelling stays a display concern.
    assert [row["unit"] for row in summary["target_set"]] == [
        "http://h/vulnerabilities/sqli",
        "http://h/login.php",
        "http://h/vulnerabilities/upload",
    ]


def test_unrated_and_ungrounded_units_are_named_not_hidden() -> None:
    ledger = build_recon_obligations(
        events=[_observed("http://h/item?id=1")],
        assessment=_assessment(),
        risk_by_unit={"http://h/login.php": "high"},
    )
    summary = recon_summary(ledger)

    assert summary["risk_unrated_count"] > 0
    assert summary["gap_count"] == summary["open_obligation_count"]
    gaps = ledger.gaps()
    assert gaps and all(row["obligation_id"] for row in gaps)


def test_an_empty_mapping_run_invents_nothing() -> None:
    ledger = build_recon_obligations(events=(), assessment={})
    summary = recon_summary(ledger)
    assert summary["obligation_total"] == 0
    assert summary["obligation_terminal_rate"] == 1.0
    assert summary["target_set"] == []
