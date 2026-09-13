"""The shared ASM -> Host hypothesis contract and its evidence ceiling."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from netsec_control_plane.asm_depth import (
    ASM_EVIDENCE_LEVEL_CEILING as STATE_MACHINE_CEILING,
)
from netsec_v2_contracts.models import (
    ASM_EVIDENCE_LEVEL_CEILING,
    Hypothesis,
    HypothesisOrigin,
)


def _hypothesis(**overrides):
    payload = {
        "hypothesis_id": "hyp-1",
        "origin": "asm",
        "target_binding": "https://example.test/login",
        "claim": "the login form exposes a weak credential policy",
        "why": ("http_fingerprint:framework=x", "form action=/session"),
        "evidence_criteria": ("a bounded probe changes authentication state",),
        "falsification_criteria": ("the endpoint rejects the probe without state change",),
        "suggested_probes": ("bounded credential policy probe",),
        "required_depth": "l3_validation",
    }
    payload.update(overrides)
    return Hypothesis(**payload)


def test_asm_hypothesis_carries_origin_and_cap() -> None:
    hypothesis = _hypothesis()
    assert hypothesis.origin is HypothesisOrigin.ASM
    assert hypothesis.evidence_level_cap == ASM_EVIDENCE_LEVEL_CEILING
    assert hypothesis.evidence_level == "l1_observed"


def test_asm_hypothesis_cannot_claim_confirmation() -> None:
    with pytest.raises(ValidationError):
        _hypothesis(evidence_level="l5_confirmed")


def test_asm_hypothesis_cap_cannot_be_raised_above_l4() -> None:
    with pytest.raises(ValidationError):
        _hypothesis(evidence_level_cap="l5_confirmed", evidence_level="l5_confirmed")


def test_host_hypothesis_may_reach_l5() -> None:
    hypothesis = _hypothesis(
        origin="host",
        evidence_level="l5_confirmed",
        evidence_level_cap="l5_confirmed",
    )
    assert hypothesis.evidence_level == "l5_confirmed"


def test_evidence_criteria_are_mandatory() -> None:
    with pytest.raises(ValidationError):
        _hypothesis(evidence_criteria=())


def test_display_codes_round_trip_for_localization() -> None:
    """The UI localizes from codes; the verbatim text stays for audit."""

    hypothesis = _hypothesis(claim_code="technology-disclosure", claim_detail="Apache/2.4.25", criteria_code="bounded_probe")
    assert hypothesis.claim_code == "technology-disclosure"
    assert hypothesis.claim_detail == "Apache/2.4.25"
    assert hypothesis.criteria_code == "bounded_probe"
    assert hypothesis.claim  # verbatim claim is still present


def test_state_machine_and_contract_ceilings_agree() -> None:
    assert STATE_MACHINE_CEILING == ASM_EVIDENCE_LEVEL_CEILING


def test_state_machine_tags_hypotheses_with_the_contract_ceiling() -> None:
    from netsec_control_plane.asm_depth import AsmDepthState, advance_asm_depth

    state = AsmDepthState(engagement_id="eng-1", node="hypothesis_authoring")
    state = advance_asm_depth(
        state,
        hypotheses=[{"target_binding": "https://example.test/", "claim": "stale component"}],
    )
    emitted = state.hypotheses[0]
    assert emitted["origin"] == "asm"
    assert emitted["evidence_level_cap"] == ASM_EVIDENCE_LEVEL_CEILING
    # The emitted dict must validate against the shared contract as-is.
    Hypothesis(
        hypothesis_id="hyp-emitted",
        origin=emitted["origin"],
        target_binding=emitted["target_binding"],
        claim=emitted["claim"],
        evidence_criteria=("a bounded probe confirms the component version",),
        evidence_level_cap=emitted["evidence_level_cap"],
    )
