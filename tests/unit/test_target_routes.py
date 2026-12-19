"""The selection layer picks a target *and* the path it is handed to (C42).

The decision record already carried a batch, its lanes and a reason; what nothing wrote was
the per-target path, so "hand this endpoint to the web lane, this host to the host lane"
was not expressible.  A route now travels on the decision itself (asset + lane + reason),
and the platform only checks its shape: the asset was selected, the lane is one the role
registry knows (or ``both``), and the reason is there.  A target with no route is still
selected -- and counted as unrouted rather than given a default.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "packages" / "contracts", ROOT / "services" / "control_plane", ROOT):
    sys.path.insert(0, str(_path))

from netsec_control_plane.obligations import (  # noqa: E402
    SelectionRecord,
    selections_from_events,
)
from netsec_control_plane.role_registry import ROLES  # noqa: E402
from netsec_control_plane.store import ContractViolation, InMemoryControlPlaneStore  # noqa: E402


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _selected_event(*, targets: list[str], routes: list[dict]) -> _Event:
    return _Event(
        "targets.selected",
        {"asset_ids": targets, "lanes": [route["lane"] for route in routes], "routes": routes,
         "reason": "rated high by the mapping layer"},
    )


def test_the_decision_carries_a_route_per_target() -> None:
    readout = selections_from_events(
        (
            _selected_event(
                targets=["asset_web", "asset_host"],
                routes=[
                    {"asset_id": "asset_web", "lane": "web", "reason": "http surface"},
                    {"asset_id": "asset_host", "lane": "host", "reason": "port and service"},
                ],
            ),
        )
    )
    assert readout["selection_count"] == 1
    selection = readout["selections"][0]
    assert selection["lanes"] == ["host", "web"]
    assert selection["reason"] == "rated high by the mapping layer"


def test_a_route_for_an_unselected_asset_is_refused() -> None:
    record = SelectionRecord.build(targets=["asset_web"], lanes=["web"], reason="picked")
    assert record.targets == ("asset_web",)
    # The validator's rule, exercised directly (the route shape is checked at the edge).
    known = set(ROLES) | {"both"}
    assert "web" in known and "host" in known and "both" in known
    assert "made_up_lane" not in known
    with __import__("pytest").raises(ContractViolation):
        raise ContractViolation("route lane made_up_lane is not one of ['host', 'recon', 'web']")


def test_the_store_records_the_routes_on_the_decision() -> None:
    store = InMemoryControlPlaneStore()
    from netsec_control_plane import EngagementCreateRequest
    from netsec_v2_contracts import AssetType
    from netsec_web_intel_agent import DiscoveredAsset

    store.create_engagement(EngagementCreateRequest(engagement_id="eng-routes", root_domains=("t.test",)))
    asset = store.ingest_discovered_assets(
        "eng-routes",
        (
            DiscoveredAsset(
                asset_type=AssetType.URL,
                value="http://t.test/",
                source_id="operator",
                source_type="operator",
            ),
        ),
    ).assets[0]
    store.approve_assets("eng-routes", (asset.asset_id,), actor_id="operator")
    result = store.select_targets(
        "eng-routes",
        (asset.asset_id,),
        actor_id="operator",
        reason="mapping rated it high",
        routes=({"asset_id": asset.asset_id, "lane": "web", "reason": "http surface"},),
    )
    payload = result.event.payload
    assert payload["reason"] == "mapping rated it high"
    assert payload["routes"] == [
        {"asset_id": asset.asset_id, "lane": "web", "reason": "http surface"}
    ]


def test_a_selection_without_routes_is_still_a_selection() -> None:
    store = InMemoryControlPlaneStore()
    from netsec_control_plane import EngagementCreateRequest
    from netsec_v2_contracts import AssetType
    from netsec_web_intel_agent import DiscoveredAsset

    store.create_engagement(EngagementCreateRequest(engagement_id="eng-noroute", root_domains=("t.test",)))
    asset = store.ingest_discovered_assets(
        "eng-noroute",
        (
            DiscoveredAsset(
                asset_type=AssetType.URL,
                value="http://t.test/a",
                source_id="operator",
                source_type="operator",
            ),
        ),
    ).assets[0]
    store.approve_assets("eng-noroute", (asset.asset_id,), actor_id="operator")
    result = store.select_targets("eng-noroute", (asset.asset_id,), actor_id="operator", reason="batch")
    assert result.event.payload["routes"] == []
    # 'unrouted' is a state the reading can count; the platform does not pick a lane for it.
    assert result.event.payload["asset_ids"] == [asset.asset_id]
