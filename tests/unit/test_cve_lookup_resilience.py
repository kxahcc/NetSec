"""CVE lookup is optional enrichment and must degrade without blocking proof."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.route_cve_intel import register_cve_intel_routes  # noqa: E402
from netsec_legacy_v2_runtime.runner_tool_mixins import _CveToolMixin  # noqa: E402


class _FailingClient:
    def post_json(self, path: str, body: dict):
        raise RuntimeError("HTTP Error 500: Internal Server Error")


class _SyntheticRunner(_CveToolMixin):
    def __init__(self) -> None:
        self.envelope = {"response_language": "en-US"}
        self.config = SimpleNamespace(engagement_id="eng-cve", actor_id="agent")
        self.client = _FailingClient()

    def _synthetic_result(self, **kwargs):
        return SimpleNamespace(**kwargs)


def test_cve_tool_degrades_after_one_retry_instead_of_failing_the_run() -> None:
    result = _SyntheticRunner()._call_cve_lookup(
        {"component": "dvwa", "version": "1.10", "reason": "fingerprint"}
    )

    assert result.status == "success"
    assert result.stdout["degraded"] is True
    assert result.stdout["candidates"] == []
    assert "target-bound evidence" in result.summary


def test_cve_route_falls_back_to_reviewed_local_baseline() -> None:
    class _FailingIntelStore:
        def lookup(self, *args, **kwargs):
            raise RuntimeError("cache write failed")

    class _NoMcpStore:
        def get_connector_document(self, server_id: str):
            raise KeyError(server_id)

    class _EventStore:
        def __init__(self) -> None:
            self.events: list[tuple[str, str]] = []

        def get_engagement(self, engagement_id: str) -> None:
            return None

        def append_event(self, engagement_id: str, *, event_type: str, **kwargs) -> None:
            self.events.append((engagement_id, event_type))

    app = FastAPI()
    events = _EventStore()
    register_cve_intel_routes(
        app,
        _require_admin=lambda: None,
        active_cve_intel_store=_FailingIntelStore(),
        active_mcp_connector_store=_NoMcpStore(),
        active_settings=SimpleNamespace(host="127.0.0.1", port=8000),
        active_store=events,
    )
    client = TestClient(app)

    response = client.post(
        "/engagements/eng-cve/cve-intel:lookup",
        json={"actor_id": "agent", "component": "jquery", "version": "1.11.3"},
    )

    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["source"] == "local_curated_degraded"
    assert payload["count"] == 2
    assert events.events == [("eng-cve", "cve_intel.looked_up")]

    unknown = client.post(
        "/engagements/eng-cve/cve-intel:lookup",
        json={"actor_id": "agent", "component": "unknown-component", "version": "1.0"},
    )
    assert unknown.status_code == 200, unknown.text
    assert unknown.json()["count"] == 0
