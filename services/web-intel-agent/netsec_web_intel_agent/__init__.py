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
from .passive_discovery import (
    AmassPassiveConnector,
    PassiveDiscoveryCommand,
    PassiveDiscoveryCommandResult,
    PassiveDiscoveryConnectorResult,
    PassiveDiscoveryProfile,
    PassiveDiscoveryRunResult,
    PassiveDiscoverySeed,
    PassiveDiscoveryWorker,
    ScopeSeedConnector,
    StaticDiscoveryConnector,
    SubfinderConnector,
    default_passive_connectors,
    parse_amass_jsonl,
    parse_subfinder_jsonl,
    passive_seed_from_scope,
)
from .passive_runner import LocalPassiveCommandRunner, PassiveToolAvailability, PassiveToolExecutionPolicy

__all__ = [
    "AmassPassiveConnector",
    "DiscoveredAsset",
    "BoundaryAssessment",
    "LocalPassiveCommandRunner",
    "PassiveDiscoveryCommand",
    "PassiveDiscoveryCommandResult",
    "PassiveDiscoveryConnectorResult",
    "PassiveDiscoveryProfile",
    "PassiveDiscoveryRunResult",
    "PassiveDiscoverySeed",
    "PassiveDiscoveryWorker",
    "PassiveToolAvailability",
    "PassiveToolExecutionPolicy",
    "ScopeSeedConnector",
    "StaticDiscoveryConnector",
    "SubfinderConnector",
    "asset_id_for",
    "assess_asset_boundary",
    "build_asset_assessment_package",
    "candidate_asset_from_discovery",
    "default_passive_connectors",
    "merge_assets",
    "normalize_asset_value",
    "parse_amass_jsonl",
    "parse_subfinder_jsonl",
    "passive_seed_from_scope",
    "require_boundary_confirmation_before_active_testing",
    "require_redirect_destination_approved",
]
