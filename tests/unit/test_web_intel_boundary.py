from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))

from netsec_v2_contracts import (  # noqa: E402
    Asset,
    AssetRelation,
    AssetStatus,
    AssetType,
    ContractViolation,
    OwnershipConfidence,
    RelationType,
)
from netsec_web_intel_agent import (  # noqa: E402
    assess_asset_boundary,
    require_boundary_confirmation_before_active_testing,
    require_redirect_destination_approved,
)


def test_shared_infra_and_low_confidence_require_manual_confirmation() -> None:
    asset = Asset(
        asset_id="asset-1",
        asset_type=AssetType.IP,
        value="198.51.100.10",
        risk_flags=("shared_ip",),
        ownership_confidence=OwnershipConfidence.LOW,
    )

    assessment = assess_asset_boundary(asset)

    assert assessment.requires_manual_confirmation
    assert "risk_flag:shared_ip" in assessment.reasons
    assert "ownership_confidence:low" in assessment.reasons
    with pytest.raises(ContractViolation):
        require_boundary_confirmation_before_active_testing(asset)


def test_approved_boundary_asset_can_continue_after_user_confirmation() -> None:
    asset = Asset(
        asset_id="asset-1",
        asset_type=AssetType.IP,
        value="198.51.100.10",
        status=AssetStatus.APPROVED,
        scope_snapshot_id="scope-1",
        risk_flags=("cdn",),
        ownership_confidence=OwnershipConfidence.MEDIUM,
    )

    require_boundary_confirmation_before_active_testing(asset)


def test_cross_domain_redirect_destination_must_be_approved() -> None:
    source = Asset(asset_id="source", asset_type=AssetType.URL, value="https://www.example.test/")
    destination = Asset(asset_id="dest", asset_type=AssetType.URL, value="https://login.vendor.test/")
    relation = AssetRelation(
        relation_id="rel-1",
        from_asset_id=source.asset_id,
        to_asset_id=destination.asset_id,
        relation_type=RelationType.REDIRECTS_TO,
    )

    with pytest.raises(ContractViolation):
        require_redirect_destination_approved(relation, {source.asset_id: source, destination.asset_id: destination})

    approved_destination = Asset(
        asset_id="dest",
        asset_type=AssetType.URL,
        value="https://login.vendor.test/",
        status=AssetStatus.APPROVED,
        scope_snapshot_id="scope-1",
    )
    require_redirect_destination_approved(
        relation,
        {source.asset_id: source, approved_destination.asset_id: approved_destination},
    )
