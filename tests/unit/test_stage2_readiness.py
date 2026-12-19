"""Stage 2 selects applications, not several asset views of one app."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.stage2_readiness import stage2_ready_assets  # noqa: E402
from netsec_v2_contracts import Asset, AssetType  # noqa: E402


class _Assessment:
    def __init__(self, *asset_ids: str) -> None:
        self.asset_ids = tuple(asset_ids)


def _asset(asset_id: str, asset_type: AssetType, value: str) -> Asset:
    return Asset(
        asset_id=asset_id,
        asset_type=asset_type,
        value=value,
        sources=(),
        risk_flags=(),
        ownership_confidence="unknown",
    )


def test_a_url_replaces_the_bare_domain_view_of_the_same_application() -> None:
    root = _asset("asset-root", AssetType.ROOT_DOMAIN, "a.test")
    url = _asset("asset-url", AssetType.URL, "http://a.test/login.php")

    ready = stage2_ready_assets(
        (root, url),
        _Assessment(root.asset_id, url.asset_id),
    )

    assert tuple(asset.asset_id for asset in ready) == ("asset-url",)


def test_a_subdomain_view_is_also_replaced_by_its_observed_url() -> None:
    subdomain = _asset("asset-sub", AssetType.SUBDOMAIN, "app.a.test")
    url = _asset("asset-url", AssetType.URL, "https://app.a.test/")

    ready = stage2_ready_assets(
        (subdomain, url),
        _Assessment(subdomain.asset_id, url.asset_id),
    )

    assert tuple(asset.asset_id for asset in ready) == ("asset-url",)


def test_a_domain_without_a_concrete_endpoint_remains_a_host_target() -> None:
    root = _asset("asset-root", AssetType.ROOT_DOMAIN, "a.test")

    ready = stage2_ready_assets((root,), _Assessment(root.asset_id))

    assert tuple(asset.asset_id for asset in ready) == ("asset-root",)
