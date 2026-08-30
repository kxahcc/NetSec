import json

from netsec_control_plane.workspace_state_machine_runner import build_initial_state
from netsec_control_plane.host_state_machine_service import run_host_state_machine


DEFS = {
    "legal_phase_transitions": {
        "recon": ["hypothesis", "validation", "reporting"],
        "hypothesis": ["validation", "reporting"],
        "validation": ["reporting"],
        "reporting": ["finalize"],
        "finalize": [],
    },
    "coverage_depths": {"standard": {"default": "l4_control"}},
    "default_coverage_depth": "standard",
}


class _Provider:
    def __init__(self):
        self.calls = 0
    def chat(self, **kwargs):
        self.calls += 1
        if self.calls == 1:
            turn = {"decision": "continue", "actions": [{"function": {"name": "curl"}}], "next_phase_hint": "reporting"}
        else:
            turn = {"decision": "finalize", "channel_updates": [{"channel_id": "candidate:sqli", "status": "confirmed", "validation_depth": "l4_control", "evidence_refs": ["ev_1"]}]}
        return type("Resp", (), {"content": json.dumps(turn)})


class _Runtime:
    def execute_model_tool_calls_batch(self, calls):
        return ((None, {"evidence_id": "ev_1", "tool_id": "curl"}, None),)


def test_run_host_state_machine_composes_callbacks():
    state = build_initial_state("eng_1", DEFS, candidate_refs=["candidate:sqli"])
    outcome = run_host_state_machine(_Provider(), _Runtime(), state, DEFS)
    assert outcome.finalized is True
    assert outcome.state.channels["candidate:sqli"].status == "confirmed"
    assert "ev_1" in outcome.state.evidence
