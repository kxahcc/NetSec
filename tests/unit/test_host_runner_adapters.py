import json

from netsec_control_plane.workspace_state import WorkspaceState
from netsec_control_plane.workspace_state_engine import evaluate_state
from netsec_control_plane.host_runner_adapters import build_llm_callback, build_tool_callback


class _FakeProvider:
    def __init__(self, content):
        self.content = content
    def chat(self, **kwargs):
        return type("Resp", (), {"content": self.content})


class _FakeRawProvider:
    def chat(self, **kwargs):
        return type("Resp", (), {"raw": {"choices": [{"message": {"content": '{"decision": "continue"}'}}]}})


class _FakeToolCallProvider:
    def chat(self, **kwargs):
        return type("Resp", (), {"raw": {"choices": [{"message": {"content": "", "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "curl_http_probe", "arguments": "{}"}}]}}]}})


class _FakeFencedJsonProvider:
    def chat(self, **kwargs):
        return type("Resp", (), {"raw": {"choices": [{"message": {"content": "```json\n{\"decision\": \"continue\"}\n```"}}]}})


class _FakeTrailingJsonProvider:
    def chat(self, **kwargs):
        return type("Resp", (), {"raw": {"choices": [{"message": {"content": "{\"decision\": \"continue\"}\n{\"ignored\": true}"}}]}})


def test_build_llm_callback_parses_json():
    state = WorkspaceState(engagement_id="eng_1", phase="recon")
    snapshot = evaluate_state(state, {"legal_phase_transitions": {}})
    callback = build_llm_callback(_FakeProvider(json.dumps({"decision": "continue"})))
    turn = callback(snapshot, state)
    assert turn == {"decision": "continue"}


def test_build_llm_callback_parses_langchain_llm_result_raw():
    state = WorkspaceState(engagement_id="eng_1", phase="recon")
    snapshot = evaluate_state(state, {"legal_phase_transitions": {}})
    callback = build_llm_callback(_FakeRawProvider())
    turn = callback(snapshot, state)
    assert turn == {"decision": "continue"}


def test_build_llm_callback_uses_tool_calls_when_content_is_empty():
    state = WorkspaceState(engagement_id="eng_1", phase="recon")
    snapshot = evaluate_state(state, {"legal_phase_transitions": {}})
    callback = build_llm_callback(_FakeToolCallProvider(), tools=[{"function": {"name": "curl_http_probe"}}])
    turn = callback(snapshot, state)
    assert turn["decision"] == "continue"
    assert turn["actions"][0]["function"]["name"] == "curl_http_probe"


def test_build_llm_callback_extracts_fenced_json_object():
    state = WorkspaceState(engagement_id="eng_1", phase="recon")
    snapshot = evaluate_state(state, {"legal_phase_transitions": {}})
    callback = build_llm_callback(_FakeFencedJsonProvider())
    turn = callback(snapshot, state)
    assert turn == {"decision": "continue"}


def test_build_llm_callback_extracts_first_json_object_with_trailing_data():
    state = WorkspaceState(engagement_id="eng_1", phase="recon")
    snapshot = evaluate_state(state, {"legal_phase_transitions": {}})
    callback = build_llm_callback(_FakeTrailingJsonProvider())
    turn = callback(snapshot, state)
    assert turn["decision"] == "continue"


def test_build_tool_callback_delegates():
    state = WorkspaceState(engagement_id="eng_1")
    callback = build_tool_callback(lambda actions, state: [{"evidence_id": "ev_1", "tool_id": actions[0]}])
    envelopes = callback(["curl"], state)
    assert envelopes == ({"evidence_id": "ev_1", "tool_id": "curl"},)
