from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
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

    events = client.get("/engagements/eng-1/events")
    assert [event["event_type"] for event in events.json()["events"]] == [
        "engagement.created",
        "assets.ingested",
        "assets.approved",
        "targets.selected",
    ]


def test_non_loopback_bind_requires_authentication() -> None:
    with pytest.raises(ValueError):
        require_safe_bind(ServerSettings(host="0.0.0.0", auth_enabled=False))

    require_safe_bind(ServerSettings(host="0.0.0.0", auth_enabled=True))
