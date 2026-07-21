from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "host-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import ServerSettings, create_app, require_safe_bind  # noqa: E402


def test_control_plane_api_runs_engagement_asset_approval_and_selection_flow() -> None:
    client = TestClient(create_app())
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["host"] == "127.0.0.1"

    created = client.post(
        "/engagements",
        json={
            "engagement_id": "eng-1",
            "root_domains": ["Example.Test."],
            "risk_mode": "standard_verify",
        },
    )
    assert created.status_code == 200
    assert created.json()["scope_snapshot"]["allowed_roots"] == ["example.test"]

    ingested = client.post(
        "/engagements/eng-1/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "ct-1",
                    "source_type": "ct",
                }
            ]
        },
    )
    assert ingested.status_code == 200
    asset_id = ingested.json()["assets"][0]["asset_id"]

    blocked = client.post(
        "/engagements/eng-1/targets:select",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    assert blocked.status_code == 400

    approved = client.post(
        "/engagements/eng-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator", "reason": "lab owned"},
    )
    assert approved.status_code == 200
    assert approved.json()["assets"][0]["status"] == "approved"

    selected = client.post(
        "/engagements/eng-1/targets:select",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    assert selected.status_code == 200
    assert selected.json()["selected_assets"][0]["asset_id"] == asset_id

    handoff = client.post(
        "/engagements/eng-1/handoffs:preview",
        json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
    )
    assert handoff.status_code == 200
    assert handoff.json()["handoffs"][0]["target"]["host"] == "www.example.test"
    assert "present" not in handoff.json()["invocations"][0]["command"]
    assert "run" in handoff.json()["invocations"][0]["command"]

    events = client.get("/engagements/eng-1/events")
    assert [event["event_type"] for event in events.json()["events"]] == [
        "engagement.created",
        "assets.ingested",
        "assets.approved",
        "targets.selected",
        "targets.selected",
        "handoffs.previewed",
    ]


def test_non_loopback_bind_requires_authentication() -> None:
    with pytest.raises(ValueError):
        require_safe_bind(ServerSettings(host="0.0.0.0", auth_enabled=False))

    require_safe_bind(ServerSettings(host="0.0.0.0", auth_enabled=True))


def test_operator_console_static_entrypoint_is_served() -> None:
    client = TestClient(create_app())

    response = client.get("/console/operator-console.html")

    assert response.status_code == 200
    assert "NetSec V2 Operator Console" in response.text
