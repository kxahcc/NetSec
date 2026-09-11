"""Contract tests for the confirmation path, in both directions.

The system must confirm a class because the evidence proves it -- not because
the class appears in some registry -- and it must refuse to confirm without
target-bound evidence. Both directions are load-bearing: the first is what lets
the system generalise to classes nobody registered, the second is what keeps the
report honest. Without these guards the two failure modes are silent: a real
finding that no probe spec exists for is scored as "not present", and an
unproven model claim is scored as a confirmed vulnerability.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.app_helpers import (  # noqa: E402
    _host_stage_accepted_evidence_judgement_refs,
)

PROOF_LEVELS = ("command", "l4", "l5")


def _judgement(**overrides) -> dict:
    base = {
        "ref": "ev_1",
        "level": "l5",
        "status": "accepted",
        "information_source": "observation",
    }
    return {**base, **overrides}


def test_a_class_nobody_registered_can_still_be_confirmed() -> None:
    """Confirmation is decided by evidence level and verdict, not by whether the
    vulnerability class has a probe spec. A class the system has never seen must
    be confirmable the moment its evidence proves it."""

    refs = _host_stage_accepted_evidence_judgement_refs((_judgement(),), PROOF_LEVELS)

    assert refs == ("ev_1",)


def test_confirmation_requires_target_bound_evidence() -> None:
    """Four ways to fail the gate, each of which must promote nothing."""

    # No evidence ref: there is nothing to bind the claim to.
    assert _host_stage_accepted_evidence_judgement_refs((_judgement(ref=""),), PROOF_LEVELS) == ()
    # The model asserting something is not an observation.
    assert (
        _host_stage_accepted_evidence_judgement_refs(
            (_judgement(information_source="model_claim"),), PROOF_LEVELS
        )
        == ()
    )
    # An unaccepted verdict promotes nothing.
    assert (
        _host_stage_accepted_evidence_judgement_refs(
            (_judgement(status="needs_evidence"),), PROOF_LEVELS
        )
        == ()
    )
    # Evidence below the required proof level cannot confirm an impact claim.
    assert _host_stage_accepted_evidence_judgement_refs((_judgement(level="l1"),), PROOF_LEVELS) == ()


def test_only_refs_that_pass_the_gate_are_returned() -> None:
    judgements = (
        _judgement(ref="ev_good"),
        _judgement(ref="ev_weak", status="needs_evidence"),
        _judgement(ref="ev_claim", information_source="model_claim"),
        _judgement(ref="ev_good"),  # duplicate must not appear twice
    )

    assert _host_stage_accepted_evidence_judgement_refs(judgements, PROOF_LEVELS) == ("ev_good",)
