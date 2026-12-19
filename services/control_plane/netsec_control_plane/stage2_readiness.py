from __future__ import annotations

from typing import Any
import ipaddress
from urllib.parse import urlsplit

from netsec_v2_contracts import Asset, AssetType


def is_direct_host_stage2_asset(asset: Asset) -> bool:
    """Return true when an approved asset can enter Host Pentest without Stage 1 Web coverage.

    V2 has two valid Stage 2 entry modes:
    - ASM/Web mode: approved assets become Stage2-ready after Web surface assessment coverage.
    - Direct Host mode: an explicit IP or concrete service asset supplied/approved by the operator
      can enter Host Pentest directly, with the target locked to that exact asset.
    """

    return asset.asset_type in {AssetType.IP, AssetType.SERVICE}


def stage2_ready_assets(
    approved_assets: tuple[Asset, ...],
    assessment: Any | None,
) -> tuple[Asset, ...]:
    assessed_ids = _assessed_asset_ids(assessment)
    ready = tuple(
        asset
        for asset in approved_assets
        if (
            not _is_ip_valued_subdomain(asset)
            and (asset.asset_id in assessed_ids or is_direct_host_stage2_asset(asset))
        )
    )
    return _canonical_host_execution_assets(ready)


def stage2_web_coverage_missing_assets(
    approved_assets: tuple[Asset, ...],
    assessment: Any | None,
) -> tuple[Asset, ...]:
    assessed_ids = _assessed_asset_ids(assessment)
    return tuple(
        asset
        for asset in approved_assets
        if asset.asset_id not in assessed_ids and not is_direct_host_stage2_asset(asset)
    )


def _assessed_asset_ids(assessment: Any | None) -> set[str]:
    if assessment is None:
        return set()
    return set(str(asset_id) for asset_id in getattr(assessment, "asset_ids", ()) or ())


def _canonical_host_execution_assets(assets: tuple[Asset, ...]) -> tuple[Asset, ...]:
    """Collapse multiple asset views of one endpoint into one Host target.

    An assessed URL already carries the Web context and the executable host:port
    boundary, so a SERVICE or IP for the same host is redundant and would spawn
    a duplicate Host run.  URL wins over SERVICE, and any concrete URL/SERVICE
    wins over a bare IP for that host.  Assets without a concrete endpoint are
    retained unchanged.
    """

    url_winners: dict[tuple[str, int], Asset] = {}
    service_winners: dict[tuple[str, int], Asset] = {}
    for asset in assets:
        endpoint = _host_endpoint(asset)
        if endpoint is None:
            continue
        if asset.asset_type is AssetType.URL:
            url_winners.setdefault(endpoint, asset)
        elif asset.asset_type is AssetType.SERVICE:
            service_winners.setdefault(endpoint, asset)

    preferred: dict[tuple[str, int], Asset] = {}
    for endpoint, asset in service_winners.items():
        preferred[endpoint] = asset
    for endpoint, asset in url_winners.items():
        preferred[endpoint] = asset

    keep_ids = {asset.asset_id for asset in preferred.values()}
    preferred_hosts = {host for (host, _port) in preferred}
    return tuple(
        asset
        for asset in assets
        if (
            _host_endpoint(asset) is None
            or asset.asset_id in keep_ids
        )
        and not (
            asset.asset_type is AssetType.IP
            and str(asset.value or "").strip().rstrip(".").lower() in preferred_hosts
        )
        # A URL/service is the executable view of the same application
        # boundary.  Keeping the bare root/subdomain beside it created a second
        # Host session for one app, contrary to the product's one-target/one-
        # session contract.  A bare domain remains eligible when no concrete
        # endpoint was observed for it.
        and not (
            asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN}
            and str(asset.value or "").strip().rstrip(".").lower() in preferred_hosts
        )
    )


def _is_ip_valued_subdomain(asset: Asset) -> bool:
    """A subdomain record whose value is an IP address is a discovery artifact.

    DNS/subdomain discovery must never produce an IP-valued subdomain; such
    records are data-quality noise and must not become Stage 2 targets.
    """

    if asset.asset_type is not AssetType.SUBDOMAIN:
        return False
    value = str(asset.value or "").strip().rstrip(".")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _host_endpoint(asset: Asset) -> tuple[str, int] | None:
    try:
        if asset.asset_type is AssetType.URL:
            parsed = urlsplit(asset.value)
            host = (parsed.hostname or "").rstrip(".").lower()
            if not host:
                return None
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            return host, port
        if asset.asset_type is AssetType.SERVICE:
            parsed = urlsplit(asset.value if "://" in asset.value else f"//{asset.value}")
            host = (parsed.hostname or "").rstrip(".").lower()
            if not host or parsed.port is None:
                return None
            return host, parsed.port
    except ValueError:
        return None
    return None
