from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))

from netsec_runtime_v3_contracts import Observation  # noqa: E402
from netsec_web_intel_service import (  # noqa: E402
    canonical_url,
    normalize_domain,
    normalize_osint_result,
    normalize_recon_result,
    normalize_url,
    normalize_web_result,
    provenance_target,
)


def _observation(kind: str, payload: dict[str, object]) -> Observation:
    return Observation(
        observation_id=f"obs-{kind}",
        run_id="run-web-intel",
        step=0,
        kind=kind,
        source_capability="fixture.web-intel",
        trust_level="capability",
        summary="Domain intelligence fixture.",
        target="https://APP.Example.Test:443/path#fragment",
        payload=payload,
    )


def test_web_intel_owns_target_value_and_provenance_parsing() -> None:
    assert normalize_domain("APP.Example.Test.") == "app.example.test"
    assert normalize_url("https://APP.Example.Test:443/path?q=1#ignored") == (
        "https://app.example.test/path?q=1"
    )
    assert canonical_url("APP.Example.Test:8443/a#fragment") == (
        "https://app.example.test:8443/a"
    )
    assert provenance_target("https://APP.Example.Test:443/path?q=1#frag") == (
        "https://app.example.test/path"
    )


def test_web_intel_recon_web_and_osint_normalizers_return_contract_assets() -> None:
    recon_assets, recon_coverage, _signals = normalize_recon_result(
        "dns_records",
        {"host": "APP.Example.Test.", "addresses": ["203.0.113.10"]},
        _observation("dns_records", {}),
    )
    assert {(asset.asset_type, asset.value) for asset in recon_assets} == {
        ("domain", "app.example.test"),
        ("ip", "203.0.113.10"),
    }
    assert recon_coverage[0].surface == "dns"

    web_assets, web_coverage, _web_signals = normalize_web_result(
        "http_response",
        {
            "status": 200,
            "url": "https://APP.Example.Test:443/login?next=1#frag",
            "body": "must-not-leak",
            "headers": {"Authorization": "Bearer secret"},
            "cookie_names": ["session"],
        },
        _observation("http_response", {}),
    )
    assert any(
        asset.asset_type == "url"
        and asset.value == "https://app.example.test/login?next=1"
        for asset in web_assets
    )
    assert "must-not-leak" not in str([asset.model_dump() for asset in web_assets])
    assert web_coverage[0].surface == "http"

    osint_assets, osint_coverage, _osint_signals = normalize_osint_result(
        "osint_entities",
        {
            "domains": ["APP.Example.Test"],
            "cves": ["cve-2026-0001"],
            "sha256": ["A" * 64],
        },
        _observation("osint_entities", {}),
    )
    assert ("domain", "app.example.test") in {
        (asset.asset_type, asset.value) for asset in osint_assets
    }
    assert ("cve", "CVE-2026-0001") in {
        (asset.asset_type, asset.value) for asset in osint_assets
    }
    assert osint_coverage[0].surface == "osint_entities"
