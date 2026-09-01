"""Fast golden anchor for _build_agent_context_response_impl.

The function is currently one 509-line sequential body; this test locks its
observable shape through the /agent-context endpoint so it can be split into
phase helpers without behaviour drift.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from fastapi.testclient import TestClient

from netsec_control_plane import InMemoryControlPlaneStore, create_app
from netsec_control_plane.engagements import EngagementCreateRequest


def test_agent_context_golden_shape() -> None:
    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-ctx-golden-1", root_domains=("example.test",))
    )
    app = create_app(store=store)
    client = TestClient(app)
    resp = client.post(
        "/engagements/eng-ctx-golden-1/agent-context",
        json={"agent_role": "auto", "explicit_goal": "Read-only context smoke."},
    )
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    assert payload["schema_version"] == "netsec.agent_context/1"
    assert payload["engagement_id"] == "eng-ctx-golden-1"
    assert payload["agent_role"] in {"supervisor", "web_asset_intelligence", "host_pentest"}
    for key in ("current_phase", "flow_state", "web_assessment", "conversation_memory", "tool_catalog", "context_fingerprint"):
        assert key in payload, key
