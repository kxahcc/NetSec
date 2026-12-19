from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_legacy_v2_runtime.runner_tool_mixins import _ToolInspectionMixin


class _FakeSession:
    def record_event(self, *args, **kwargs):
        pass


class _CountingClient:
    def __init__(self, payload):
        self.payload = payload
        self.calls = 0

    def post_json(self, path, body):
        self.calls += 1
        assert path == "/agent-tools:inspect"
        return dict(self.payload)


class _ToolInspector(_ToolInspectionMixin):
    def __init__(self):
        self.client = _CountingClient({"callable_tools": [{"tool_id": "curl_http_probe"}]})
        self.session = _FakeSession()
        self.task = {"agent_role": "host_pentest"}
        self.envelope = {"node_phase": "l3_safe_validation"}
        self._tool_inspect_cache = {}


def test_tool_catalog_is_cached_per_claim() -> None:
    inspector = _ToolInspector()
    first = inspector._fetch_tool_catalog(
        agent_role="host_pentest",
        current_phase="l3_safe_validation",
        include_hidden=False,
        include_unregistered=True,
        max_tools=300,
        tool_id="tool_search",
    )
    second = inspector._fetch_tool_catalog(
        agent_role="host_pentest",
        current_phase="l3_safe_validation",
        include_hidden=False,
        include_unregistered=True,
        max_tools=300,
        tool_id="tool_detail",
    )
    assert first is second
    assert first["callable_tools"][0]["tool_id"] == "curl_http_probe"
    assert inspector.client.calls == 1


def test_tool_catalog_cache_key_distinguishes_hidden_and_phase() -> None:
    inspector = _ToolInspector()
    a = inspector._fetch_tool_catalog(
        agent_role="host_pentest",
        current_phase="l3_safe_validation",
        include_hidden=False,
        include_unregistered=True,
        max_tools=300,
        tool_id="tool_search",
    )
    b = inspector._fetch_tool_catalog(
        agent_role="host_pentest",
        current_phase="",
        include_hidden=True,
        include_unregistered=False,
        max_tools=120,
        tool_id="tool_detail",
    )
    assert a is not b
    assert inspector.client.calls == 2
