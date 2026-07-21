"""Web Asset Intelligence Agent primitives."""

from .normalization import (
    DiscoveredAsset,
    asset_id_for,
    candidate_asset_from_discovery,
    merge_assets,
    normalize_asset_value,
)
from .boundary import (
    BoundaryAssessment,
    assess_asset_boundary,
    require_boundary_confirmation_before_active_testing,
    require_redirect_destination_approved,
)
from .assessment import build_asset_assessment_package

__all__ = [
    "DiscoveredAsset",
    "BoundaryAssessment",
    "asset_id_for",
    "assess_asset_boundary",
    "build_asset_assessment_package",
    "candidate_asset_from_discovery",
    "merge_assets",
    "normalize_asset_value",
    "require_boundary_confirmation_before_active_testing",
    "require_redirect_destination_approved",
]
