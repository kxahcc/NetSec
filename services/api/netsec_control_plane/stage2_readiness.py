from __future__ import annotations

from typing import Any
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
        if asset.asset_id in assessed_ids or is_direct_host_stage2_asset(asset)
    )
    return _canonical_host_execution_assets(
        ready,
        covered_hosts=covered_hosts_for_assets(approved_assets),
    )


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


def _canonical_host_execution_assets(
    assets: tuple[Asset, ...],
    *,
    covered_hosts: set[str] | None = None,
) -> tuple[Asset, ...]:
    """Collapse multiple asset views of one concrete Host endpoint.

    Asset discovery deliberately keeps URL and service records separate: a
    URL carries path/Web context while a service is the executable host:port
    boundary.  Stage 2 must not turn both records into duplicate Host Missions.
    Prefer the service record for an identical endpoint and otherwise keep one
    URL per endpoint; the discarded URL remains in the assessment/evidence
    graph and is still injected into the handoff context.
    """

    if covered_hosts is None:
        covered_hosts = covered_hosts_for_assets(assets)
    winners: dict[tuple[str, int], Asset] = {}
    dropped_covered_ips: set[str] = set()
    for asset in assets:
        if asset.asset_type is AssetType.IP:
            host = str(asset.value).strip().rstrip(".").lower()
            if host in covered_hosts:
                # A URL/service asset on the same IP already carries the Web
                # branch; the bare IP must not spawn a second parallel Host run.
                # If the Web branch proves empty, its Host fallback re-enters L1.
                dropped_covered_ips.add(asset.asset_id)
                continue
        endpoint = _host_endpoint(asset)
        if endpoint is None:
            continue
        current = winners.get(endpoint)
        if current is None or _host_asset_priority(asset) < _host_asset_priority(current):
            winners[endpoint] = asset
    winner_ids = {asset.asset_id for asset in winners.values()}
    return tuple(
        asset
        for asset in assets
        if asset.asset_id not in dropped_covered_ips
        and (_host_endpoint(asset) is None or asset.asset_id in winner_ids)
    )


def covered_hosts_for_assets(assets: tuple[Asset, ...]) -> set[str]:
    """Hosts already represented by URL/service assets (Web-branch capable)."""

    hosts: set[str] = set()
    for asset in assets:
        endpoint = _host_endpoint(asset)
        if endpoint is not None:
            hosts.add(endpoint[0])
    return hosts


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


def _host_asset_priority(asset: Asset) -> int:
    return 0 if asset.asset_type is AssetType.SERVICE else 1
