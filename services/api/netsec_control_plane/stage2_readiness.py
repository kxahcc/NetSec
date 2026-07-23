from __future__ import annotations

from typing import Any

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
    return tuple(
        asset
        for asset in approved_assets
        if asset.asset_id in assessed_ids or is_direct_host_stage2_asset(asset)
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
