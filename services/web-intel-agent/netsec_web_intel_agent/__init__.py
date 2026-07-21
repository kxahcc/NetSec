"""Web Asset Intelligence Agent primitives."""

from .normalization import (
    DiscoveredAsset,
    asset_id_for,
    candidate_asset_from_discovery,
    merge_assets,
    normalize_asset_value,
)

__all__ = [
    "DiscoveredAsset",
    "asset_id_for",
    "candidate_asset_from_discovery",
    "merge_assets",
    "normalize_asset_value",
]
