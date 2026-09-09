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


def test_evaluate_finalize_allows_when_channels_terminal_and_depth_satisfied():
    allowed, blockers = evaluate_finalize(_ready_state(), DEFS)
    assert allowed is True and blockers == ()
