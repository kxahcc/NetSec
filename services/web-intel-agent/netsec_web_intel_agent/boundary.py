from __future__ import annotations

from collections.abc import Mapping

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import (
    Asset,
    AssetRelation,
    AssetStatus,
    ContractViolation,
    OwnershipConfidence,
    RelationType,
)

RISK_FLAGS_REQUIRING_CONFIRMATION = frozenset(
    {
        "cdn",
        "waf",
        "shared_ip",
        "wildcard_dns",
        "cross_domain_redirect",
        "third_party_saas",
        "cloud_shared_infra",
    }
)


class BoundaryAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    asset_id: str = Field(min_length=1)
    requires_manual_confirmation: bool
    reasons: tuple[str, ...] = Field(default_factory=tuple)


def assess_asset_boundary(asset: Asset) -> BoundaryAssessment:
    reasons: list[str] = []
    matched_flags = sorted(set(asset.risk_flags) & RISK_FLAGS_REQUIRING_CONFIRMATION)
    reasons.extend(f"risk_flag:{flag}" for flag in matched_flags)
    if asset.ownership_confidence in {OwnershipConfidence.LOW, OwnershipConfidence.UNKNOWN}:
        reasons.append(f"ownership_confidence:{asset.ownership_confidence.value}")
    return BoundaryAssessment(
        asset_id=asset.asset_id,
        requires_manual_confirmation=bool(reasons),
        reasons=tuple(reasons),
    )


def require_boundary_confirmation_before_active_testing(asset: Asset) -> None:
    assessment = assess_asset_boundary(asset)
    if assessment.requires_manual_confirmation and asset.status is not AssetStatus.APPROVED:
        raise ContractViolation(
            f"asset {asset.asset_id} requires manual confirmation before active testing: "
            + ", ".join(assessment.reasons)
        )


def require_redirect_destination_approved(relation: AssetRelation, assets_by_id: Mapping[str, Asset]) -> None:
    if relation.relation_type is not RelationType.REDIRECTS_TO:
        return
    destination = assets_by_id.get(relation.to_asset_id)
    if destination is None:
        raise ContractViolation(f"redirect destination asset {relation.to_asset_id} is missing")
    if destination.status is not AssetStatus.APPROVED:
        raise ContractViolation(f"redirect destination asset {destination.asset_id} is not approved")
