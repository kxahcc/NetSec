from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))

from netsec_v2_contracts import Asset, AssetStatus, AssetType, SourceReference  # noqa: E402
from netsec_web_intel_agent import (  # noqa: E402
    DiscoveredAsset,
    asset_id_for,
    candidate_asset_from_discovery,
    merge_assets,
    normalize_asset_value,
)
from netsec_web_intel_agent.web_surface import _module_index_probe_urls  # noqa: E402


def test_normalize_domain_url_cidr_and_asn() -> None:
    assert normalize_asset_value(AssetType.ROOT_DOMAIN, "Example.COM.") == "example.com"
    assert normalize_asset_value(AssetType.SUBDOMAIN, "HTTPS://Admin.Example.COM:443/login") == "admin.example.com"
    assert normalize_asset_value(AssetType.URL, "HTTPS://Example.COM:443/login#frag") == "https://example.com/login"
    assert normalize_asset_value(AssetType.CIDR, "192.0.2.9/24") == "192.0.2.0/24"
    assert normalize_asset_value(AssetType.ASN, "64512") == "AS64512"


def test_module_index_probe_urls_are_bounded_and_generic() -> None:
    assert _module_index_probe_urls("http://192.168.78.1:9100/login.php") == (
        "http://192.168.78.1:9100/vulnerabilities/",
        "http://192.168.78.1:9100/challenges/",
        "http://192.168.78.1:9100/modules/",
    )
    assert _module_index_probe_urls("192.168.78.1") == ()


def test_candidate_asset_from_discovery_is_stable_and_unapproved() -> None:
    first = candidate_asset_from_discovery(
        DiscoveredAsset(
            asset_type=AssetType.SUBDOMAIN,
            value="WWW.Example.Test.",
            source_id="ct-1",
            source_type="certificate_transparency",
            source_uri="https://ct.example/source",
            risk_flags=("wildcard_dns",),
        )
    )
    second = candidate_asset_from_discovery(
        DiscoveredAsset(
            asset_type=AssetType.SUBDOMAIN,
            value="www.example.test",
            source_id="ct-2",
            source_type="certificate_transparency",
        )
    )

    assert first.asset_id == second.asset_id
    assert first.asset_id == asset_id_for(AssetType.SUBDOMAIN, "www.example.test")
    assert first.status is AssetStatus.CANDIDATE
    assert first.scope_snapshot_id is None
    assert first.sources[0].source_id == "ct-1"


def test_merge_assets_deduplicates_sources_and_preserves_approval() -> None:
    candidate = candidate_asset_from_discovery(
        DiscoveredAsset(asset_type=AssetType.SUBDOMAIN, value="www.example.test", source_id="ct-1", source_type="ct")
    )
    approved = Asset(
        asset_id=candidate.asset_id,
        asset_type=AssetType.SUBDOMAIN,
        value="WWW.EXAMPLE.TEST",
        status=AssetStatus.APPROVED,
        scope_snapshot_id="scope-1",
        risk_flags=("cdn",),
        sources=(SourceReference(source_id="dns-1", source_type="dns"),),
    )

    merged = merge_assets([candidate, approved])

    assert len(merged) == 1
    assert merged[0].value == "www.example.test"
    assert merged[0].status is AssetStatus.APPROVED
    assert merged[0].scope_snapshot_id == "scope-1"
    assert merged[0].risk_flags == ("cdn",)
    assert {source.source_id for source in merged[0].sources} == {"ct-1", "dns-1"}
