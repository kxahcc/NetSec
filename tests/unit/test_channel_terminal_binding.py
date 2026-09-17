"""The channel projection must agree with the ledger on the binding (F70).

r22 (2026-09-17) published a channel as ``confirmed`` while the recorded row
carried ``target=""`` and ``evidence_ref=""`` against a required
``l4_control`` depth.  Two halves are pinned here: an accepted-but-unbound
finding may not confirm a channel (and the row says which half is missing), and
when the ledger knows the target/ref but the channel registry does not, the
projection inherits them instead of printing "".
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.judgement_ledger import (  # noqa: E402
    CLAIM_KIND_FINDING,
    STATUS_ACCEPTED,
    JudgementLedger,
    JudgementRecord,
)
from netsec_control_plane.workspace_state import (  # noqa: E402
    CONFIRMED,
    VALIDATION_EVIDENCE_ONLY,
    Channel,
    WorkspaceState,
)
from netsec_control_plane.workspace_state_engine import channel_terminal_states  # noqa: E402

DEFS = {
    "coverage_depths": {"standard": {"default": "evidence_only"}},
    "default_coverage_depth": "standard",
}


def _state() -> WorkspaceState:
    # The channel registry knows nothing: no target, no evidence ref, and only
    # the generic depth -- exactly r22's shape.
    return WorkspaceState(
        engagement_id="eng_1",
        phase="validation",
        coverage_depth="standard",
        channels={
            "candidate:exposure": Channel(
                channel_id="candidate:exposure",
                category="info_disclosure",
                status=CONFIRMED,
                validation_depth=VALIDATION_EVIDENCE_ONLY,
            )
        },
    )


def _ledger(**overrides: object) -> JudgementLedger:
    base: dict[str, object] = {
        "claim_id": "candidate:exposure",
        "claim_kind": CLAIM_KIND_FINDING,
        "claim_class": "info_disclosure",
        "status": STATUS_ACCEPTED,
        "target": "http://target.test/config.bak",
        "evidence_refs": ("ev_tool_1",),
    }
    base.update(overrides)
    record = JudgementRecord(**base)  # type: ignore[arg-type]
    ledger = JudgementLedger()
    ledger.records[record.claim_id] = record
    for ref in record.evidence_refs:
        ledger.status_by_evidence_ref[ref] = record.status
        ledger.record_by_evidence_ref[ref] = record.claim_id
    return ledger


def test_an_unbound_accepted_finding_does_not_confirm_the_channel() -> None:
    result = channel_terminal_states(_state(), DEFS, ledger=_ledger(target="", evidence_refs=()))

    row = result["channels"][0]
    assert row["terminal_state"] == "unresolved"
    assert row["terminal_reason"] == "accepted_without_evidence_ref"
    assert result["confirmed"] == 0


def test_a_missing_target_is_named_explicitly() -> None:
    result = channel_terminal_states(_state(), DEFS, ledger=_ledger(target=""))

    row = result["channels"][0]
    assert row["terminal_state"] == "unresolved"
    assert row["terminal_reason"] == "accepted_without_target_binding"


def test_the_row_inherits_the_binding_the_ledger_knows() -> None:
    result = channel_terminal_states(_state(), DEFS, ledger=_ledger())

    row = result["channels"][0]
    assert row["terminal_state"] == "confirmed"
    assert row["target"] == "http://target.test/config.bak"
    assert row["evidence_ref"] == "ev_tool_1"
    assert result["confirmed"] == 1
