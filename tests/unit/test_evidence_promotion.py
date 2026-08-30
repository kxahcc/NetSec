from netsec_control_plane.workspace_state import WorkspaceState
from netsec_control_plane.evidence_promotion import record_tool_envelopes, validate_evidence_refs


def test_record_tool_envelopes_adds_evidence():
    state = WorkspaceState(engagement_id="eng_1")
    state = record_tool_envelopes(state, [
        {"evidence_id": "ev_1", "tool_id": "curl", "information_source": "observation", "summary": "ok", "target": "http://t"}
    ])
    assert "ev_1" in state.evidence
    assert state.evidence["ev_1"]["tool_id"] == "curl"


def test_validate_evidence_refs():
    state = WorkspaceState(engagement_id="eng_1")
    state = record_tool_envelopes(state, [{"evidence_id": "ev_1", "tool_id": "curl"}])
    valid, missing = validate_evidence_refs(state, ["ev_1", "ev_2", "none"])
    assert valid == ["ev_1"]
    assert missing == ["ev_2"]
