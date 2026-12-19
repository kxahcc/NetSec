"""Fast golden anchor for _build_agent_context_response_impl.

The function is currently one 509-line sequential body; this test locks its
observable shape through the /agent-context endpoint so it can be split into
phase helpers without behaviour drift.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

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


def test_engagement_creation_language_drives_worker_prompt_language() -> None:
    """Engagements created without an intake plan keep the operator language.

    The Scope page creates engagements through ``POST /engagements`` and never
    produces an operator-intake plan.  Before this contract the worker prompt
    fell back to the platform default, so a Chinese console produced English
    agent summaries and next actions for the whole run.
    """

    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-ctx-lang-zh",
            root_domains=("example.test",),
            response_language="zh-CN",
        )
    )
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-ctx-lang-default", root_domains=("example.test",))
    )
    client = TestClient(create_app(store=store))

    zh = client.post(
        "/engagements/eng-ctx-lang-zh/agent-context",
        json={"agent_role": "auto", "explicit_goal": "Read-only context smoke."},
    )
    assert zh.status_code == 200, zh.text
    assert zh.json()["prompt_brief"]["response_language"] == "zh-CN"

    default = client.post(
        "/engagements/eng-ctx-lang-default/agent-context",
        json={"agent_role": "auto", "explicit_goal": "Read-only context smoke."},
    )
    assert default.status_code == 200, default.text
    assert default.json()["prompt_brief"]["response_language"] == "en-US"

    # An explicit per-request language always wins over the engagement default.
    explicit = client.post(
        "/engagements/eng-ctx-lang-zh/agent-context",
        json={"agent_role": "auto", "explicit_goal": "Read-only context smoke.", "response_language": "en-US"},
    )
    assert explicit.status_code == 200, explicit.text
    assert explicit.json()["prompt_brief"]["response_language"] == "en-US"
