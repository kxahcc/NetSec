"""Mapping obligations are closed by the observations that fetched their units.

Measured on the first controlled runs of the obligation graph: the ledger reported
56 open obligations with ``obligation_terminal_rate = 0.0``, because nothing grounded
the units -- every discovered endpoint and input point sat ``pending``, and the proof
role then had no lane to send them to (``lane_not_built_for_domain:recon``).  A unit
whose request was recorded is decided: the observation *is* the evidence, and the
reference has to be the recorded artifact, not a synthesized id.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.endpoint_coverage import probed_evidence  # noqa: E402
from netsec_control_plane.obligation_runtime import (  # noqa: E402
    obligation_ledger_from_events,
)
from netsec_control_plane.recon_obligations import build_recon_obligations  # noqa: E402


def _fetched(url: str, artifact: str) -> dict:
    """One recorded request, shaped like the events the runs actually write."""

    return {
        "event_type": "agent_runtime.tool_call_completed",
        "payload": {
            "tool_id": "curl_http_probe",
            "status": "completed",
            "summary": "HTTP/1.1 200 OK",
            "metadata": {
                "arguments_preview": {"url": url, "method": "GET"},
                "artifact_refs": [artifact],
                "result_envelope_id": f"toolenv_for_{abs(hash(artifact)) % 100000}",
            },
        },
    }


def test_a_recorded_request_grounds_its_unit_with_its_artifact() -> None:
    artifact = "artifacts/runs/x/evidence/000109.curl_http_probe.stdout.txt"

    evidence = probed_evidence([_fetched("http://h/vulnerabilities/sqli/?id=1", artifact)])

    refs = evidence["http://h/vulnerabilities/sqli"]
    assert artifact in refs
    # The deferred handle is citable too: it is how a reader opens the raw output.
    assert any(ref.startswith("netsec://tool-result-envelope/") for ref in refs)


def test_a_referenced_unit_without_a_request_stays_open_and_says_why() -> None:
    artifact = "artifacts/runs/x/evidence/000109.curl_http_probe.stdout.txt"
    events = [_fetched("http://h/", artifact)]
    assessment = {
        "endpoints": ["http://h/", "http://h/vulnerabilities/sqli/"],
    }

    ledger = build_recon_obligations(
        events=events,
        assessment=assessment,
        evidence_by_unit=probed_evidence(events),
    )

    fetched = next(
        record for record in ledger.records.values() if record.key.unit_id == "http://h"
    )
    unreferenced = next(
        record
        for record in ledger.records.values()
        if record.key.unit_id == "http://h/vulnerabilities/sqli"
    )
    assert fetched.status == "accepted"
    assert artifact in fetched.evidence_refs
    assert unreferenced.status == "pending"
    assert list(unreferenced.missing) == ["observation_not_recorded"]


def test_the_run_ledger_closes_what_the_run_observed() -> None:
    artifact = "artifacts/runs/x/evidence/000110.curl_http_probe.stdout.txt"
    events = [
        _fetched("http://h/", artifact),
        _fetched("http://h/login.php", "artifacts/runs/x/evidence/000111.curl.stdout.txt"),
    ]

    ledger = obligation_ledger_from_events(events)
    summary = ledger.summarize()

    assert summary["obligation_total"] > 0
    assert summary["terminal_by_status"].get("accepted", 0) > 0
    assert summary["obligation_terminal_rate"] > 0
