"""An auto-approved asset must say that the platform approved it, not a person.

The fact lived only in the reason sentence of the approval event ("auto in-scope approval
after operator scope confirmation"), so nothing could tell an auto-approved target from one
a person approved -- and the target-selection gate is supposed to present exactly the
auto-approved set.  "Which reading approved this" is now a field on the asset, carried on
the approval event and read by the assets API.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from fastapi.testclient import TestClient  # noqa: E402

from netsec_control_plane import InMemoryControlPlaneStore, create_app  # noqa: E402
from netsec_control_plane.agent_framework_bridge import (  # noqa: E402
    _auto_resolve_candidate_assets,
)


def _client_with_candidates(engagement_id: str) -> tuple[TestClient, list[str]]:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    client.post(
        f"/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    ingested = client.post(
        f"/engagements/{engagement_id}/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "operator-intake",
                    "source_type": "operator",
                }
            ]
        },
    )
    assert ingested.status_code == 200, ingested.text
    return client, [asset["asset_id"] for asset in ingested.json()["assets"]]


def test_the_platforms_own_approval_marks_the_asset() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-auto-basis"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    ingested = client.post(
        f"/engagements/{engagement_id}/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "operator-intake",
                    "source_type": "operator",
                }
            ]
        },
    )
    asset_id = ingested.json()["assets"][0]["asset_id"]

    _auto_resolve_candidate_assets(store, engagement_id, actor="agent_framework")

    asset = store.get_asset(engagement_id, asset_id)
    assert asset.status.value == "approved"
    assert asset.approval_basis == "platform_auto"
    events = [event for event in store.list_events(engagement_id) if event.event_type == "assets.approved"]
    assert events and events[-1].payload.get("approval_basis") == "platform_auto"


def test_a_persons_approval_marks_the_asset_differently() -> None:
    client, asset_ids = _client_with_candidates("eng-operator-basis")

    approved = client.post(
        "/engagements/eng-operator-basis/assets:approve",
        json={"asset_ids": asset_ids, "actor_id": "operator"},
    )

    assert approved.status_code == 200, approved.text
    assert approved.json()["assets"][0]["approval_basis"] == "operator"
    listed = client.get("/engagements/eng-operator-basis/assets").json()
    assert listed["assets"][0]["approval_basis"] == "operator"
