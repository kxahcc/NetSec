from __future__ import annotations

from netsec_v2_contracts import (
    Asset,
    AssetAssessmentPackage,
    AssetRelation,
    CandidateFinding,
    EvidenceReference,
    RecommendedPath,
    ScopePolicySnapshot,
    WebSurface,
)


def build_asset_assessment_package(
    *,
    package_id: str,
    engagement_id: str,
    scope_snapshot: ScopePolicySnapshot,
    approved_assets: tuple[Asset, ...],
    relations: tuple[AssetRelation, ...] = (),
    resolution_snapshot: dict | None = None,
    web_surface: WebSurface | None = None,
    candidate_findings: tuple[CandidateFinding, ...] = (),
    evidence_refs: tuple[EvidenceReference, ...] = (),
    recommended_paths: tuple[RecommendedPath, ...] = (),
) -> AssetAssessmentPackage:
    return AssetAssessmentPackage(
        package_id=package_id,
        engagement_id=engagement_id,
        scope_snapshot_id=scope_snapshot.snapshot_id,
        approved_assets=approved_assets,
        relations=relations,
        resolution_snapshot=resolution_snapshot or {},
        web_surface=web_surface or WebSurface(),
        candidate_findings=candidate_findings,
        evidence_refs=evidence_refs,
        recommended_paths=recommended_paths,
    )
