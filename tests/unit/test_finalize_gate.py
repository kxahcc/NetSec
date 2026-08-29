from netsec_control_plane.workspace_state import CONFIRMED, REFUTED, Channel, WorkspaceState
from netsec_control_plane.finalize_gate import apply_finalize_decision, evaluate_finalize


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
            "xss": Channel(channel_id="xss", status=REFUTED, validation_depth="none"),
        },
    )


def test_evaluate_finalize_allows_when_channels_terminal_and_depth_satisfied():
    allowed, blockers = evaluate_finalize(_ready_state(), DEFS)
    assert allowed is True and blockers == ()


def test_apply_finalize_decision_allows_ready_state():
    state = _ready_state()
    new_state, blockers, allowed = apply_finalize_decision(state, {"decision": "finalize"}, DEFS)
    assert allowed is True and new_state.phase == "finalize" and blockers == ()


def test_apply_finalize_decision_rejects_incomplete_state():
    state = _ready_state()
    state.channels["sqli"].status = "candidate"
    new_state, blockers, allowed = apply_finalize_decision(state, {"decision": "finalize"}, DEFS)
    assert allowed is False
    assert new_state.phase == "reporting"
    assert blockers[0]["channel_id"] == "sqli"


def test_non_finalize_decision_is_ignored():
    state = _ready_state()
    new_state, blockers, allowed = apply_finalize_decision(state, {"decision": "continue"}, DEFS)
    assert allowed is False and new_state.phase == "reporting" and blockers == ()
