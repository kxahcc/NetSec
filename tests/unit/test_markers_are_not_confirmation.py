"""A marker string in the output must never be a confirmation (F37, r11's root complaint).

The capability probes emit verdict markers (``DOM_XSS_CONFIRMED``,
``WEAK_SESSION_SEQUENTIAL=1``, …) and the classic failure mode is a platform that
greps for one of those tokens and promotes the claim.  The current probe executor
computes an outcome and *then* names it, and the ledger accepts only on
target-bound evidence -- these tests pin both halves, because the failure mode is
the one the user reported most.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.judgement_ledger import ledger_from_events, summarize  # noqa: E402


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _turn(rows: list[dict]) -> _Event:
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {"metadata": {"evidence_judgements": rows}},
    )


def test_a_marker_in_the_text_does_not_confirm_anything() -> None:
    """The row says "DOM_XSS_CONFIRMED" and cites nothing: it stays unaccepted."""

    events = (
        _turn(
            [
                {
                    "channel_id": "dom-xss-1",
                    "class": "xss",
                    "status": "accepted",
                    "reason": "DOM_XSS_CONFIRMED observed in the browser output",
                }
            ]
        ),
    )
    ledger = ledger_from_events(events)
    summary = summarize(ledger)
    assert summary["accepted_finding_claim_count"] == 0
    record = next(iter(ledger.records.values()))
    assert record.status != "accepted"
    assert "target_bound_ref" in record.missing


def test_a_marker_in_an_observation_stays_an_observation() -> None:
    events = (
        _turn(
            [
                {
                    "evidence_id": "ev_tool_1",
                    "class": "weak_session",
                    "status": "accepted",
                    "claim_kind": "observation",
                    "reason": "WEAK_SESSION_SEQUENTIAL=1 seen in the session id list",
                }
            ]
        ),
    )
    summary = summarize(ledger_from_events(events))
    assert summary["accepted_finding_claim_count"] == 0
    assert summary["observation_claim_count"] == 1


def test_the_same_marker_with_a_bound_witness_is_a_claim_the_judge_weighs() -> None:
    """Non-vacuity: the marker is not *forbidden*, it is simply not the proof."""

    events = (
        _turn(
            [
                {
                    "channel_id": "dom-xss-1",
                    "class": "xss",
                    "status": "accepted",
                    "information_source": "observation",
                    "evidence": ["ev_tool_1"],
                    "reason": "payload executed in the browser (DOM_XSS_CONFIRMED",
                }
            ]
        ),
    )
    # With a cited evidence ref the row is a claim; whether it is *accepted* is the
    # judge's/replay's decision, not the marker's.  Here it is a claim, and the
    # ledger has a record for it.
    ledger = ledger_from_events(events)
    assert any(record.claim_kind == "finding" for record in ledger.records.values())


def test_no_acceptance_path_reads_the_marker_table() -> None:
    """The only readers of ``verdict_markers`` are the probe registry/executor."""

    import subprocess

    out = subprocess.run(
        ["git", "grep", "-l", "verdict_markers", "--", "services/control_plane/netsec_control_plane"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    ).stdout
    readers = {line.strip() for line in out.splitlines() if line.strip()}
    allowed = {
        "services/control_plane/netsec_control_plane/probe_specs.py",
        "services/control_plane/netsec_control_plane/probe_spec_registry.py",
        "services/control_plane/netsec_control_plane/capability_probe_executor.py",
        "services/control_plane/netsec_legacy_v2_runtime/runner_helpers.py",
    }
    assert readers <= allowed, f"unexpected reader of verdict_markers: {readers - allowed}"
