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


def test_record_tool_envelopes_keeps_raw_http_out_of_summary():
    state = WorkspaceState(engagement_id="eng_1")
    state = record_tool_envelopes(state, [{
        "evidence_id": "ev_raw",
        "tool_id": "curl_http_probe",
        "status": "completed",
        "summary": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<!DOCTYPE html><html>...",
        "result_preview": "Login page returned 200 and PHPSESSID cookie.",
        "command": ["curl", "-i", "-sS", "http://t/login.php"],
    }])
    assert state.evidence["ev_raw"]["summary"] == "Login page returned 200 and PHPSESSID cookie."
    assert state.evidence["ev_raw"]["command"] == "curl -i -sS http://t/login.php"


def test_record_tool_envelopes_prefers_key_facts_over_raw_summary():
    state = WorkspaceState(engagement_id="eng_1")
    state = record_tool_envelopes(state, [{
        "evidence_id": "ev_facts",
        "tool_id": "whatweb_fingerprint",
        "status": "completed",
        "summary": "HTTP/1.1 200 OK\nServer: Apache\n\n<html>",
        "key_facts": [{"label": "server", "value": "Apache/2.4.25"}],
    }])
    assert state.evidence["ev_facts"]["summary"] == "server: Apache/2.4.25"
