from netsec_control_plane.host_phase_policy import (
    NODE_TO_PHASE,
    PHASE_SKELETON,
    legal_phase_transitions_for,
    phase_for_node,
)


def test_phase_skeleton_is_code_owned():
    assert PHASE_SKELETON == ("recon", "hypothesis", "validation", "reporting", "finalize")


def test_phase_for_node_maps_old_nodes():
    assert phase_for_node("l2_hypothesis_generation") == "hypothesis"
    assert phase_for_node("l5_impact_validation") == "validation"
    assert phase_for_node("host_evidence_judge") == "reporting"
    assert phase_for_node("host_checkpoint_resume") == "reporting"


def test_legal_phase_transitions_are_code_owned():
    assert legal_phase_transitions_for("recon") == ("hypothesis", "validation", "reporting")
    assert legal_phase_transitions_for("finalize") == ()


def test_node_mapping_covers_legacy_host_subgraph():
    assert len(NODE_TO_PHASE) >= 16
