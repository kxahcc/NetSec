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
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.judgement_ledger import (  # noqa: E402
    CLAIM_KIND_FINDING,
    STATUS_ACCEPTED,
    JudgementRecord,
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
