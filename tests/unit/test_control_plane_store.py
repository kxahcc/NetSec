from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore  # noqa: E402
from netsec_v2_contracts import AssetStatus, AssetType, ContractViolation, LayeredQuotas  # noqa: E402
from netsec_web_intel_agent import DiscoveredAsset  # noqa: E402


def populated_store() -> tuple[InMemoryControlPlaneStore, str, str]:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-1", root_domains=("example.test",))
    )
    result = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(asset_type=AssetType.SUBDOMAIN, value="WWW.Example.Test", source_id="ct-1", source_type="ct"),
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value="www.example.test",
                source_id="dns-1",
                source_type="dns",
                risk_flags=("cdn",),
            ),
        ),
    )
    return store, engagement.engagement_id, result.assets[0].asset_id


def test_store_creates_engagement_and_append_only_event() -> None:
    store = InMemoryControlPlaneStore()
    record = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-1", root_domains=("Example.Test.",), cidrs=("192.0.2.9/24",))
    )

    assert record.scope_snapshot.allowed_roots == ("192.0.2.0/24", "example.test")
    events = store.list_events("eng-1")
    assert len(events) == 1
    assert events[0].event_type == "engagement.created"


def test_store_ingests_and_deduplicates_candidate_assets() -> None:
    store, engagement_id, asset_id = populated_store()

    assets = store.list_assets(engagement_id)

    assert len(assets) == 1
    assert assets[0].asset_id == asset_id
    assert assets[0].status is AssetStatus.CANDIDATE
    assert {source.source_id for source in assets[0].sources} == {"ct-1", "dns-1"}
    assert store.list_events(engagement_id)[-1].event_type == "assets.ingested"


def test_asset_approval_records_decision_and_allows_target_selection() -> None:
    store, engagement_id, asset_id = populated_store()

    approval = store.approve_assets(engagement_id, (asset_id,), actor_id="operator", reason="owned lab domain")
    selection = store.select_targets(engagement_id, (asset_id,), actor_id="operator")

    assert approval.assets[0].status is AssetStatus.APPROVED
    assert approval.assets[0].scope_snapshot_id == "scope_1" or approval.assets[0].scope_snapshot_id.startswith("scope_")
    assert selection.selected_assets[0].asset_id == asset_id
    assert [event.event_type for event in store.list_events(engagement_id)] == [
        "engagement.created",
        "assets.ingested",
        "assets.approved",
        "targets.selected",
    ]


def test_target_selection_blocks_candidates_and_over_quota() -> None:
    store, engagement_id, asset_id = populated_store()

    with pytest.raises(ContractViolation):
        store.select_targets(engagement_id, (asset_id,), actor_id="operator")

    store.approve_assets(engagement_id, (asset_id,), actor_id="operator")

    with pytest.raises(ContractViolation):
        store.select_targets(
            engagement_id,
            (asset_id,),
            actor_id="operator",
            quotas=LayeredQuotas(deep_test_targets=0),
        )
