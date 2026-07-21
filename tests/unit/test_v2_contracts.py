from __future__ import annotations

import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))

from netsec_v2_contracts import (  # noqa: E402
    Asset,
    AssetAssessmentPackage,
    AssetStatus,
    AssetType,
    ContractViolation,
    HostRunRecord,
    HostRunStatus,
    LayeredQuotas,
    PentestHandoff,
    PentestTarget,
    RiskMode,
    RunIsolation,
    ScopePolicySnapshot,
    contract_json_schemas,
    require_asset_approved,
    require_handoff_target_approved,
    require_quota_available,
    require_stage1_action_allowed,
)


def scope() -> ScopePolicySnapshot:
    return ScopePolicySnapshot(
        snapshot_id="scope-1",
        engagement_id="eng-1",
        allowed_roots=("example.test",),
    )


def approved_asset() -> Asset:
    return Asset(
        asset_id="asset-1",
        asset_type=AssetType.SUBDOMAIN,
        value="www.example.test",
        status=AssetStatus.APPROVED,
        scope_snapshot_id="scope-1",
    )


def test_candidate_asset_cannot_be_actively_probed() -> None:
    asset = Asset(asset_id="asset-1", asset_type=AssetType.SUBDOMAIN, value="www.example.test")

    with pytest.raises(ContractViolation):
        require_asset_approved(asset)


def test_approved_asset_requires_scope_snapshot_id() -> None:
    with pytest.raises(ValidationError):
        Asset(
            asset_id="asset-1",
            asset_type=AssetType.SUBDOMAIN,
            value="www.example.test",
            status=AssetStatus.APPROVED,
        )


def test_quota_enforcement_blocks_over_limit_actions() -> None:
    quotas = LayeredQuotas(http_probe=2)

    require_quota_available(quotas, "http_probe", requested=2)
    with pytest.raises(ContractViolation):
        require_quota_available(quotas, "http_probe", requested=3)


def test_stage1_action_guard_blocks_rce_and_impact() -> None:
    require_stage1_action_allowed("http_probe")

    with pytest.raises(ContractViolation):
        require_stage1_action_allowed("metasploit_exploit")
    with pytest.raises(ContractViolation):
        require_stage1_action_allowed("l5-impact")


def test_asset_assessment_package_only_accepts_approved_assets() -> None:
    candidate = Asset(asset_id="asset-2", asset_type=AssetType.SUBDOMAIN, value="dev.example.test")

    with pytest.raises(ValidationError):
        AssetAssessmentPackage(
            package_id="pkg-1",
            engagement_id="eng-1",
            scope_snapshot_id="scope-1",
            approved_assets=(candidate,),
        )


def test_handoff_requires_approved_target_and_serial_high_risk_actions() -> None:
    handoff = PentestHandoff(
        handoff_id="handoff-1",
        source_package_id="pkg-1",
        target=PentestTarget(asset_id="asset-1", host="www.example.test", port=443),
        approved_asset_ids=("asset-1",),
        scope_snapshot=scope(),
        risk_mode=RiskMode.RCE_CONFIRM,
        run_isolation=RunIsolation(
            run_namespace="run-asset-1",
            evidence_namespace="evidence-asset-1",
            approval_queue_id="approval-asset-1",
        ),
    )

    require_handoff_target_approved(handoff)

    with pytest.raises(ValidationError):
        PentestHandoff(
            handoff_id="handoff-2",
            source_package_id="pkg-1",
            target=PentestTarget(asset_id="asset-2", host="dev.example.test", port=443),
            approved_asset_ids=("asset-1",),
            scope_snapshot=scope(),
            run_isolation=RunIsolation(
                run_namespace="run-asset-2",
                evidence_namespace="evidence-asset-2",
                approval_queue_id="approval-asset-2",
            ),
        )

    with pytest.raises(ValidationError):
        RunIsolation(
            run_namespace="run-asset-1",
            evidence_namespace="evidence-asset-1",
            approval_queue_id="approval-asset-1",
            max_parallel_high_risk_actions=2,
        )


def test_host_run_record_binds_to_handoff_and_blocks_present_path() -> None:
    handoff = PentestHandoff(
        handoff_id="handoff-1",
        source_package_id="pkg-1",
        target=PentestTarget(asset_id="asset-1", host="www.example.test", port=443),
        approved_asset_ids=("asset-1",),
        scope_snapshot=scope(),
        run_isolation=RunIsolation(
            run_namespace="host-asset-1",
            evidence_namespace="evidence-asset-1",
            approval_queue_id="approval-asset-1",
        ),
    )
    record = HostRunRecord(
        run_id="host-asset-1",
        engagement_id="eng-1",
        handoff=handoff,
        invocation_command=("python", "-m", "agent", "run", "--target", "www.example.test"),
    )
    resumed = HostRunRecord(
        run_id="host-asset-1",
        engagement_id="eng-1",
        handoff=handoff,
        invocation_command=("python", "-m", "agent", "runs", "resume", "host-asset-1", "--checkpoint", "checkpoint-0001"),
    )

    assert record.status is HostRunStatus.PREPARED
    assert resumed.status is HostRunStatus.PREPARED

    with pytest.raises(ValidationError):
        HostRunRecord(
            run_id="host-asset-1",
            engagement_id="eng-1",
            handoff=handoff,
            invocation_command=("python", "-m", "agent", "present"),
        )


def test_contract_json_schema_export_includes_core_models() -> None:
    schemas = contract_json_schemas()

    assert "ScopePolicySnapshot" in schemas
    assert "WebServiceObservation" in schemas
    assert "PentestHandoff" in schemas
    assert "HostRunRecord" in schemas
    assert schemas["ScopePolicySnapshot"]["properties"]["schema_version"]["const"] == "v2.contracts/1"
