from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "host-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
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
    assert "Run passive discovery" in response.text
    assert "Skill Recommendations" in response.text
    assert "Prepare Host run" in response.text
    assert "Host Runs" in response.text


def test_control_plane_api_reports_passive_discovery_tool_availability() -> None:
    client = TestClient(create_app())

    response = client.get("/web-intel/passive-discovery/tools")

    assert response.status_code == 200
    assert [tool["binary"] for tool in response.json()["tools"]] == ["subfinder", "amass"]


def test_control_plane_api_lists_and_recommends_approved_skills() -> None:
    client = TestClient(create_app())

    listed = client.get("/skills")
    recommended = client.post(
        "/skills:recommend",
        json={
            "context": {
                "technologies": ["generic-web"],
                "services": ["https"],
                "vulnerability_families": ["exposure"],
                "asset_type": "subdomain",
                "risk_mode": "safe_recon",
            }
        },
    )

    assert listed.status_code == 200
    assert "web-safe-recon" in [skill["name"] for skill in listed.json()["skills"]]
    assert recommended.status_code == 200
    assert recommended.json()["recommendations"][0]["skill"]["name"] == "web-safe-recon"
    assert "service:https" in recommended.json()["recommendations"][0]["reasons"]


def test_control_plane_api_runs_passive_discovery_and_ingests_candidates() -> None:
    client = TestClient(create_app())
    created = client.post(
        "/engagements",
        json={
            "engagement_id": "eng-passive-api-1",
            "root_domains": ["example.test"],
            "cidrs": ["192.0.2.0/24"],
            "asns": ["AS64512"],
        },
    )
    assert created.status_code == 200

    discovery = client.post(
        "/engagements/eng-passive-api-1/passive-discovery:run",
        json={
            "profile": {
                "connector_names": ["scope_seed"],
                "dry_run": True,
                "include_scope_seeds": True,
            },
            "ingest_candidates": True,
            "actor_id": "operator",
        },
    )

    assert discovery.status_code == 200
    assert [item["value"] for item in discovery.json()["run"]["discoveries"]] == [
        "AS64512",
        "192.0.2.0/24",
        "example.test",
    ]
    assert discovery.json()["ingestion"]["assets"][0]["status"] == "candidate"

    events = client.get("/engagements/eng-passive-api-1/events")
    assert [event["event_type"] for event in events.json()["events"]] == [
        "engagement.created",
        "passive_discovery.completed",
        "assets.ingested",
    ]


def test_control_plane_api_prepares_host_runs_from_approved_assets() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-hostrun-api-1",
            "root_domains": ["example.test"],
            "risk_mode": "standard_verify",
        },
    )
    ingested = client.post(
        "/engagements/eng-hostrun-api-1/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "manual-1",
                    "source_type": "operator_manual",
                }
            ]
        },
    )
    asset_id = ingested.json()["assets"][0]["asset_id"]
    client.post(
        "/engagements/eng-hostrun-api-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )

    prepared = client.post(
        "/engagements/eng-hostrun-api-1/host-runs:prepare",
        json={
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "reason": "operator staged host run",
            "skill_refs": ["web-safe-recon"],
            "max_steps": 3,
        },
    )
    listed = client.get("/engagements/eng-hostrun-api-1/host-runs")

    assert prepared.status_code == 200
    assert prepared.json()["host_runs"][0]["status"] == "prepared"
    assert prepared.json()["host_runs"][0]["execution_requested"] is False
    assert prepared.json()["host_runs"][0]["handoff"]["skill_refs"] == ["web-safe-recon"]
    assert "present" not in prepared.json()["host_runs"][0]["invocation_command"]
    assert listed.json()["host_runs"][0]["run_id"] == prepared.json()["host_runs"][0]["run_id"]
