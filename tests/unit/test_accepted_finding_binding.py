"""An accepted finding must be bound (F70, r22 2026-09-17).

r22 published two confirmed findings while its confirmed channel carried
``target=""``, ``evidence_ref=""`` and ``validation_depth=none`` against a
required depth of ``l4_control``.  "Accepted" is the judge's word; publishing
still needs something the platform can point at and re-open.  These tests pin
the gate at both layers: the ledger record, and the report row it feeds.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.judgement_ledger import (  # noqa: E402
    CLAIM_KIND_FINDING,
    CLAIM_KIND_OBSERVATION,
    STATUS_ACCEPTED,
    JudgementLedger,
    JudgementRecord,
    summarize as summarize_judgement_ledger,
)
from netsec_control_plane.reporting import _host_finding_verification  # noqa: E402


def _record(**overrides: object) -> JudgementRecord:
    base: dict[str, object] = {
        "claim_id": "claim-1",
        "claim_kind": CLAIM_KIND_FINDING,
        "claim_class": "sqli",
        "status": STATUS_ACCEPTED,
        "target": "http://target.test/login.php",
        "evidence_refs": ("ev_tool_1",),
    }
    base.update(overrides)
    return JudgementRecord(**base)  # type: ignore[arg-type]


def test_a_bound_accepted_finding_is_publishable() -> None:
    record = _record()

    assert record.accepted_finding is True
    assert record.accepted_finding_gap == ""


def test_an_accepted_finding_without_evidence_is_not_publishable() -> None:
    record = _record(evidence_refs=())

    assert record.accepted_finding is False
    assert record.accepted_finding_gap == "accepted_without_evidence_ref"


def test_an_accepted_finding_without_a_target_is_not_publishable() -> None:
    record = _record(target="")

    assert record.accepted_finding is False
    assert record.accepted_finding_gap == "accepted_without_target_binding"


def test_the_report_row_is_downgraded_with_the_binding_gap() -> None:
    row = {
        "finding_id": "finding-1",
        "evidence_refs": ["ev_tool_1"],
        "ledger_status": STATUS_ACCEPTED,
        "ledger_claim_kind": CLAIM_KIND_FINDING,
        "ledger_binding_gap": "accepted_without_target_binding",
    }

    verified, reason = _host_finding_verification(row)

    assert verified is False
    assert reason == "accepted_without_target_binding"


def test_a_bound_report_row_still_confirms() -> None:
    row = {
        "finding_id": "finding-2",
        "evidence_refs": ["ev_tool_2"],
        "ledger_status": STATUS_ACCEPTED,
        "ledger_claim_kind": CLAIM_KIND_FINDING,
        "ledger_binding_gap": "",
    }

    verified, reason = _host_finding_verification(row)

    assert verified is True
    assert reason == ""


def _ledger(*records: JudgementRecord) -> JudgementLedger:
    return JudgementLedger(records={record.claim_id: record for record in records})


def test_the_summary_says_how_many_accepted_findings_it_cannot_publish() -> None:
    """The drop has to be a number with a reason, not a silent zero.

    r22 published 0 confirmed rows next to 34 accepted claims.  ``accepted_finding
    _claim_count == 0`` could not distinguish "nothing was accepted" from
    "everything accepted was unbound", which is exactly the reading an operator
    needs in order to tell a leak from an empty run.
    """

    summary = summarize_judgement_ledger(
        _ledger(
            _record(claim_id="bound"),
            _record(claim_id="no-target", target=""),
            _record(claim_id="no-evidence", evidence_refs=()),
        )
    )

    assert summary["accepted_finding_claim_count"] == 1
    assert summary["accepted_finding_dropped_count"] == 2
    assert summary["accepted_finding_dropped_reasons"] == {
        "accepted_without_target_binding": 1,
        "accepted_without_evidence_ref": 1,
    }


def test_an_accepted_observation_is_not_counted_as_a_dropped_finding() -> None:
    """Non-vacuous: the counter must count findings, not every accepted claim."""

    summary = summarize_judgement_ledger(
        _ledger(
            _record(claim_id="obs", claim_kind=CLAIM_KIND_OBSERVATION, target=""),
        )
    )

    assert summary["accepted_claim_count"] == 1
    assert summary["accepted_finding_dropped_count"] == 0
    assert summary["accepted_finding_dropped_reasons"] == {}
