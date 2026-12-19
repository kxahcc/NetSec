"""The console can show what is in the selected batch, and why each target is in it.

``targets.selected`` has carried ``routes`` (``asset_id`` / ``lane`` / ``reason``) since C42,
but the flow state did not expose them, so the card could not say which targets were chosen
for the disposal lanes or which reading chose them.  Read from the recorded decision, never
re-derived; a decision recorded before routes existed still names its targets with an empty
lane and reason rather than going silent.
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


def _engagement_with_approved_asset(engagement_id: str) -> tuple[InMemoryControlPlaneStore, str]:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    ingested = client.post(
        f"/engagements/{engagement_id}/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "intake",
                    "source_type": "operator",
                }
            ]
        },
    )
    asset_id = ingested.json()["assets"][0]["asset_id"]
    client.post(
        f"/engagements/{engagement_id}/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    return store, asset_id


def test_a_recorded_selection_shows_its_lanes_and_reasons() -> None:
    engagement_id = "eng-flow-routes"
    store, asset_id = _engagement_with_approved_asset(engagement_id)
    store.select_targets(
        engagement_id,
        (asset_id,),
        actor_id="operator",
        reason="operator chose this target",
        routes=(
            {
                "asset_id": asset_id,
                "lane": "web",
                "reason": "selected by stage2_ready",
            },
        ),
    )
    client = TestClient(create_app(store=store))

    flow = client.get(f"/engagements/{engagement_id}/flow-state").json()

    assert flow["selected_target_routes"] == [
        {
            "asset_id": asset_id,
            "label": "www.example.test",
            "lane": "web",
            "reason": "selected by stage2_ready",
        }
    ]


def test_a_legacy_selection_still_names_its_targets() -> None:
    """No routes recorded (an older decision) is a named gap, not silence."""

    engagement_id = "eng-flow-legacy"
    store, asset_id = _engagement_with_approved_asset(engagement_id)
    store.select_targets(engagement_id, (asset_id,), actor_id="operator")
    client = TestClient(create_app(store=store))

    flow = client.get(f"/engagements/{engagement_id}/flow-state").json()

    assert flow["selected_target_routes"] == [
        {"asset_id": asset_id, "label": "www.example.test", "lane": "", "reason": ""}
    ]
