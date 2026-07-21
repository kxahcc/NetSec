from __future__ import annotations

from urllib.parse import urlparse
from uuid import uuid4

from netsec_v2_contracts import (
    Asset,
    AssetAssessmentPackage,
    AssetStatus,
    AssetType,
    CandidateFinding,
    ContractViolation,
    PentestHandoff,
    PentestTarget,
    RiskMode,
    RunIsolation,
    ScopePolicySnapshot,
)


def build_pentest_handoff(
    *,
    package: AssetAssessmentPackage,
    scope_snapshot: ScopePolicySnapshot,
    target_asset_id: str,
    risk_mode: RiskMode | None = None,
    extra_skill_refs: tuple[str, ...] = (),
) -> PentestHandoff:
    target_asset = _approved_package_asset(package, target_asset_id)
    handoff_id = f"handoff_{uuid4().hex}"
    target = _pentest_target_from_asset(target_asset)
    hypotheses = tuple(
        finding for finding in package.candidate_findings if _finding_applies_to_asset(finding, target_asset.asset_id)
    )
    skill_refs = _recommended_skill_refs(package, extra_skill_refs)
    return PentestHandoff(
        handoff_id=handoff_id,
        source_package_id=package.package_id,
        target=target,
        approved_asset_ids=tuple(asset.asset_id for asset in package.approved_assets),
        scope_snapshot=scope_snapshot,
        service_findings=_service_findings_from_web_surface(package),
        hypotheses=hypotheses,
        evidence_refs=package.evidence_refs,
        skill_refs=skill_refs,
        risk_mode=risk_mode or scope_snapshot.risk_mode,
        run_isolation=RunIsolation(
            run_namespace=f"host_{target_asset.asset_id}_{handoff_id}",
            evidence_namespace=f"evidence_{target_asset.asset_id}_{handoff_id}",
            approval_queue_id=f"approval_{target_asset.asset_id}_{handoff_id}",
        ),
    )


def _approved_package_asset(package: AssetAssessmentPackage, asset_id: str) -> Asset:
    for asset in package.approved_assets:
        if asset.asset_id == asset_id:
            if asset.status is not AssetStatus.APPROVED:
                raise ContractViolation(f"asset {asset_id} is not approved")
            return asset
    raise ContractViolation(f"asset {asset_id} is not in approved assessment package")


def _pentest_target_from_asset(asset: Asset) -> PentestTarget:
    if asset.asset_type is AssetType.IP:
        return PentestTarget(asset_id=asset.asset_id, ip=asset.value)
    if asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN}:
        return PentestTarget(asset_id=asset.asset_id, host=asset.value)
    if asset.asset_type is AssetType.URL:
        parsed = urlparse(asset.value)
        if not parsed.hostname:
            raise ContractViolation(f"url asset {asset.asset_id} has no hostname")
        return PentestTarget(
            asset_id=asset.asset_id,
            host=parsed.hostname,
            url=asset.value,
            port=parsed.port or _default_port(parsed.scheme),
            service=parsed.scheme or None,
        )
    raise ContractViolation(f"asset type {asset.asset_type.value} cannot be used as a Host Pentest target yet")


def _default_port(scheme: str) -> int | None:
    if scheme == "http":
        return 80
    if scheme == "https":
        return 443
    return None


def _service_findings_from_web_surface(package: AssetAssessmentPackage) -> tuple[dict, ...]:
    if package.web_surface.service_observations:
        return tuple(
            {
                "service_id": observation.service_id,
                "host": observation.host,
                "port": observation.port,
                "service": observation.service,
                "scheme": observation.scheme,
                "url": observation.url,
                "status_code": observation.status_code,
                "title": observation.title,
                "technologies": list(observation.technologies),
                "evidence_ids": [ref.evidence_id for ref in observation.evidence_refs],
            }
            for observation in package.web_surface.service_observations
        )
    return tuple({"service": service} for service in package.web_surface.services)


def _finding_applies_to_asset(finding: CandidateFinding, asset_id: str) -> bool:
    if not finding.evidence_refs:
        return True
    return any(ref.target_binding.asset_id in {None, asset_id} for ref in finding.evidence_refs)


def _recommended_skill_refs(package: AssetAssessmentPackage, extra_skill_refs: tuple[str, ...]) -> tuple[str, ...]:
    refs: list[str] = []
    for path in package.recommended_paths:
        refs.extend(path.skill_refs)
    refs.extend(extra_skill_refs)
    return tuple(dict.fromkeys(ref for ref in refs if ref.strip()))
