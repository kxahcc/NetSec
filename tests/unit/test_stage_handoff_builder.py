from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import build_pentest_handoff  # noqa: E402
from netsec_control_plane.app_helpers import _host_stage_target_label  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    Asset,
    AssetStatus,
    AssetType,
    CandidateFinding,
    ContractViolation,
    RecommendedPath,
    RiskMode,
    ScopePolicySnapshot,
    WebSurface,
    WebServiceObservation,
)
from netsec_web_intel_agent import build_asset_assessment_package  # noqa: E402


def scope() -> ScopePolicySnapshot:
    return scope_for_engagement("eng-1")


def scope_for_engagement(engagement_id: str) -> ScopePolicySnapshot:
    return ScopePolicySnapshot(
        snapshot_id="scope-1",
        engagement_id=engagement_id,
        allowed_roots=("example.test",),
        risk_mode=RiskMode.MANUAL_REVIEW,
    )


def approved_url_asset() -> Asset:
    return Asset(
        asset_id="asset-url-1",
        asset_type=AssetType.URL,
        value="https://admin.example.test/login",
        status=AssetStatus.APPROVED,
        scope_snapshot_id="scope-1",
    )


def test_build_asset_assessment_package_and_handoff_for_approved_url() -> None:
    asset = approved_url_asset()
    package = build_asset_assessment_package(
        package_id="pkg-1",
        engagement_id="eng-1",
        scope_snapshot=scope(),
        approved_assets=(asset,),
        web_surface=WebSurface(services=("https",), technologies=("nginx",)),
        candidate_findings=(
            CandidateFinding(
                finding_id="finding-1",
                title="Admin panel exposed",
                category="exposure",
            ),
        ),
        recommended_paths=(
            RecommendedPath(path_id="path-1", summary="Safe admin panel validation", skill_refs=("web/admin-panel",)),
        ),
    )

    handoff = build_pentest_handoff(package=package, scope_snapshot=scope(), target_asset_id=asset.asset_id)

    assert handoff.source_package_id == "pkg-1"
    assert handoff.target.host == "admin.example.test"
    assert handoff.target.port == 443
    assert handoff.target.service == "https"
    assert handoff.hypotheses[0].finding_id == "finding-1"
    assert handoff.skill_refs == ("web/admin-panel",)
    assert handoff.run_isolation.high_risk_serial


def test_handoff_identity_is_scoped_to_engagement() -> None:
    asset = approved_url_asset()
    package = build_asset_assessment_package(
        package_id="pkg-1",
        engagement_id="eng-1",
        scope_snapshot=scope(),
        approved_assets=(asset,),
    )

    first = build_pentest_handoff(
        package=package,
        scope_snapshot=scope_for_engagement("eng-1"),
        target_asset_id=asset.asset_id,
    )
    second = build_pentest_handoff(
        package=package,
        scope_snapshot=scope_for_engagement("eng-2"),
        target_asset_id=asset.asset_id,
    )
    repeated = build_pentest_handoff(
        package=package,
        scope_snapshot=scope_for_engagement("eng-1"),
        target_asset_id=asset.asset_id,
    )

    assert first.handoff_id != second.handoff_id
    assert first.run_isolation.run_namespace != second.run_isolation.run_namespace
    assert first.run_isolation.evidence_namespace != second.run_isolation.evidence_namespace
    assert first.run_isolation.approval_queue_id != second.run_isolation.approval_queue_id
    assert first.handoff_id == repeated.handoff_id
    assert first.run_isolation == repeated.run_isolation


def test_handoff_builder_blocks_unapproved_or_missing_target_asset() -> None:
    asset = approved_url_asset()
    package = build_asset_assessment_package(
        package_id="pkg-1",
        engagement_id="eng-1",
        scope_snapshot=scope(),
        approved_assets=(asset,),
    )

    with pytest.raises(ContractViolation):
        build_pentest_handoff(package=package, scope_snapshot=scope(), target_asset_id="missing")


def test_url_handoff_only_carries_the_target_host_and_port() -> None:
    asset = Asset(
        asset_id="asset-url-scope-1",
        asset_type=AssetType.URL,
        value="http://127.0.0.1:9100/",
        status=AssetStatus.APPROVED,
        scope_snapshot_id="scope-1",
    )
    package = build_asset_assessment_package(
        package_id="pkg-scope-1",
        engagement_id="eng-1",
        scope_snapshot=scope(),
        approved_assets=(asset,),
        web_surface=WebSurface(
            service_observations=(
                WebServiceObservation(service_id="ssh", host="127.0.0.1", port=22, service="ssh"),
                WebServiceObservation(
                    service_id="control-plane",
                    host="127.0.0.1",
                    port=8000,
                    service="http",
                    scheme="http",
                ),
                WebServiceObservation(
                    service_id="target",
                    host="127.0.0.1",
                    port=9100,
                    service="http",
                    scheme="http",
                    url="http://127.0.0.1:9100/",
                ),
            )
        ),
    )

    handoff = build_pentest_handoff(
        package=package,
        scope_snapshot=scope(),
        target_asset_id=asset.asset_id,
    )

    assert [item["service_id"] for item in handoff.service_findings] == ["target"]


def test_host_stage_target_label_does_not_duplicate_url_port() -> None:
    class _Target:
        asset_id = "asset-url-scope-1"
        host = "127.0.0.1"
        ip = None
        url = "http://127.0.0.1:9100/"
        port = 9100
        service = "http"

    class _Handoff:
        target = _Target()

    class _Run:
        handoff = _Handoff()

    assert _host_stage_target_label(_Run()) == "http://127.0.0.1:9100/"


def test_focused_deep_test_filters_handoff_hypotheses_to_selected_findings() -> None:
    asset = approved_url_asset()
    package = build_asset_assessment_package(
        package_id="pkg-1",
        engagement_id="eng-1",
        scope_snapshot=scope(),
        approved_assets=(asset,),
        candidate_findings=(
            CandidateFinding(
                finding_id="finding-sqli",
                title="Login SQLi candidate",
                category="sqli",
                channel_type="sqli",
                url="https://admin.example.test/login",
                param="user",
                method="POST",
            ),
            CandidateFinding(
                finding_id="finding-idor",
                title="Student profile IDOR",
                category="idor",
                channel_type="idor",
                url="https://admin.example.test/api/profile",
                param="id",
                method="GET",
            ),
        ),
    )

    focused = build_pentest_handoff(
        package=package,
        scope_snapshot=scope(),
        target_asset_id=asset.asset_id,
        finding_ids=("finding-sqli",),
    )
    assert [finding.finding_id for finding in focused.hypotheses] == ["finding-sqli"]

    with pytest.raises(ContractViolation, match="none of the requested candidate findings apply"):
        build_pentest_handoff(
            package=package,
            scope_snapshot=scope(),
            target_asset_id=asset.asset_id,
            finding_ids=("finding-not-present",),
        )
