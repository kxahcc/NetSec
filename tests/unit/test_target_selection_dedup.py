"""A batch of targets is decided once (S2: the selection layer's write guard).

A single run once recorded two ``targets.selected`` events over the same assets
-- one from the open-mode fallback, one from the hand-off builder -- so no reader
could say which decision was real.  The callers were fixed to reuse the recorded
decision; this pins the write side, so a second decision over the same batch is
refused instead of silently duplicating.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore  # noqa: E402
from netsec_v2_contracts import AssetType, ContractViolation  # noqa: E402
from netsec_web_intel_agent import DiscoveredAsset  # noqa: E402


def _approved_store():
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-dedup", root_domains=("example.test",))
    )
    ingested = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN, value="a.example.test", source_id="ct-1", source_type="ct"
            ),
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN, value="b.example.test", source_id="ct-2", source_type="ct"
            ),
        ),
    )
    asset_ids = tuple(asset.asset_id for asset in ingested.assets)
    store.approve_assets(engagement.engagement_id, asset_ids, actor_id="operator")
    return store, engagement.engagement_id, asset_ids


def test_the_same_batch_is_refused_a_second_time() -> None:
    store, engagement_id, asset_ids = _approved_store()
    first = store.select_targets(engagement_id, asset_ids, actor_id="operator", reason="mapping says so")
    assert first.selected_assets

    with pytest.raises(ContractViolation):
        store.select_targets(engagement_id, asset_ids, actor_id="runtime_dispatcher", reason="fallback")

    selections = [
        event for event in store.list_events(engagement_id) if event.event_type == "targets.selected"
    ]
    assert len(selections) == 1, "the second decision must not be recorded"


def test_the_order_of_the_batch_does_not_make_it_a_new_decision() -> None:
    store, engagement_id, asset_ids = _approved_store()
    store.select_targets(engagement_id, asset_ids, actor_id="operator")
    with pytest.raises(ContractViolation):
        store.select_targets(engagement_id, tuple(reversed(asset_ids)), actor_id="operator")


def test_a_different_batch_is_a_new_decision() -> None:
    store, engagement_id, asset_ids = _approved_store()
    store.select_targets(engagement_id, asset_ids[:1], actor_id="operator")
    second = store.select_targets(engagement_id, asset_ids, actor_id="operator", reason="added a target")
    assert second.selected_assets
    selections = [
        event for event in store.list_events(engagement_id) if event.event_type == "targets.selected"
    ]
    assert len(selections) == 2
