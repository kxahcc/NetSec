from netsec_control_plane.workspace_state import CONFIRMED, REFUTED, Channel, WorkspaceState
from netsec_control_plane.finalize_gate import evaluate_finalize


DEFS = {
    "coverage_depths": {"standard": {"default": "l4_control"}},
    "default_coverage_depth": "standard",
}


def _ready_state():
    return WorkspaceState(
        engagement_id="eng_1",
        phase="reporting",
        coverage_depth="standard",
        channels={
            "sqli": Channel(channel_id="sqli", status=CONFIRMED, validation_depth="l4_control", evidence_refs=["ev_1"]),
            "xss": Channel(channel_id="xss", status=REFUTED, validation_depth="none", evidence_refs=["ev_2"]),
        },
    )


class _Record:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class _Ledger:
    def __init__(self, records):
        self.records = records

    def record_for_claim(self, claim_id):
        return self.records.get(str(claim_id or "").strip())


def test_evaluate_finalize_allows_when_the_ledger_holds_verdicts():
    """Finalize is gated by verdicts, not by channel objects or depth tables."""

    ledger = _Ledger(
        {
            "sqli": _Record(
                status="accepted", accepted=True, accepted_finding=True, evidence_refs=("ev_1",), missing=()
            ),
            "xss": _Record(
                status="refuted", accepted=False, accepted_finding=False, evidence_refs=("ev_2",), missing=()
            ),
        }
    )
    allowed, blockers = evaluate_finalize(_ready_state(), DEFS, ledger=ledger)
    assert allowed is True and blockers == ()


def test_evaluate_finalize_blocks_without_a_verdict_and_names_what_is_missing():
    allowed, blockers = evaluate_finalize(_ready_state(), DEFS)
    assert allowed is False
    assert {row["reason"] for row in blockers} == {"no_verdict"}
    assert all(row["missing"] == ["verdict"] for row in blockers)
