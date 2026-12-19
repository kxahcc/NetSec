from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

from netsec_v2_contracts import (
    Asset,
    AssetAssessmentPackage,
    AssetStatus,
    AssetType,
    AttackPath,
    CandidateFinding,
    ContractViolation,
    EvidenceReference,
    Hypothesis,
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
    attack_paths: tuple[AttackPath, ...] = (),
    chain_id: str | None = None,
    chain_step: int | None = None,
    chain_total: int | None = None,
    chain_evidence_refs: tuple[EvidenceReference, ...] = (),
    finding_ids: tuple[str, ...] = (),
    asm_hypotheses: tuple[Hypothesis, ...] = (),
) -> PentestHandoff:
    target_asset = _approved_package_asset(package, target_asset_id)
    # The host run id is ``host_{asset_id}_{handoff_id}`` (see run_isolation
    # below).  It must be deterministic for the same engagement, target, and
    # chain so that a handoff prepared from two different flows (e.g. the
    # production graph and a later action-request decision) references the same
    # durable host run.  Engagement is part of the identity because the same
    # authorized target can be tested in multiple engagements; without it, two
    # engagements share runtime, evidence, and approval namespaces.
    handoff_id = _stable_handoff_id(
        scope_snapshot.engagement_id,
        target_asset,
        chain_id,
        chain_step,
        chain_total,
    )
    target = _pentest_target_from_asset(target_asset)
    wanted_findings = {str(item).strip() for item in finding_ids if str(item).strip()}
    hypotheses = tuple(
        finding
        for finding in package.candidate_findings
        if _finding_applies_to_asset(finding, target_asset.asset_id)
        and (not wanted_findings or finding.finding_id in wanted_findings)
    )
    if wanted_findings and not hypotheses:
        raise ContractViolation(
            f"none of the requested candidate findings apply to asset {target_asset.asset_id}: "
            + ", ".join(sorted(wanted_findings)[:8])
        )
    skill_refs = _recommended_skill_refs(package, extra_skill_refs)
    return PentestHandoff(
        handoff_id=handoff_id,
        source_package_id=package.package_id,
        target=target,
        approved_asset_ids=tuple(asset.asset_id for asset in package.approved_assets),
        scope_snapshot=scope_snapshot,
        service_findings=_service_findings_for_target(package, target_asset=target_asset, target=target),
        hypotheses=hypotheses,
        # Stage 1's L4 output travels with the handoff so Host executes testable
        # claims instead of re-deriving them from fingerprints.  Only the
        # hypotheses bound to this target travel with this handoff.
        asm_hypotheses=tuple(
            hypothesis
            for hypothesis in asm_hypotheses
            if _hypothesis_applies_to_asset(hypothesis, target_asset, target)
        ),
        attack_paths=tuple(
            path
            for path in attack_paths
            if not path.asset_ids or target_asset.asset_id in path.asset_ids
        ),
        chain_id=chain_id,
        chain_step=chain_step,
        chain_total=chain_total,
        chain_evidence_refs=chain_evidence_refs,
        evidence_refs=package.evidence_refs,
        skill_refs=skill_refs,
        risk_mode=risk_mode or scope_snapshot.risk_mode,
        run_isolation=RunIsolation(
            run_namespace=f"host_{target_asset.asset_id}_{handoff_id}",
            evidence_namespace=f"evidence_{target_asset.asset_id}_{handoff_id}",
            approval_queue_id=f"approval_{target_asset.asset_id}_{handoff_id}",
        ),
    )


def _stable_handoff_id(
    engagement_id: str,
    target_asset: Asset,
    chain_id: str | None,
    chain_step: int | None,
    chain_total: int | None,
) -> str:
    key = ":".join(
        (
            engagement_id,
            target_asset.asset_id,
            str(target_asset.value or ""),
            str(chain_id or ""),
            str(chain_step if chain_step is not None else ""),
            str(chain_total if chain_total is not None else ""),
        )
    )
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    return f"handoff_{digest}"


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
    if asset.asset_type is AssetType.SERVICE:
        host, port, service = _parse_service_asset_value(asset.value)
        if _looks_like_ip(host):
            return PentestTarget(asset_id=asset.asset_id, ip=host, port=port, service=service)
        return PentestTarget(asset_id=asset.asset_id, host=host, port=port, service=service)
    raise ContractViolation(f"asset type {asset.asset_type.value} cannot be used as a Host Pentest target yet")


def _default_port(scheme: str) -> int | None:
    if scheme == "http":
        return 80
    if scheme == "https":
        return 443
    return None


def _service_findings_from_web_surface(
    package: AssetAssessmentPackage,
    *,
    observations: tuple[Any, ...] | None = None,
) -> tuple[dict, ...]:
    selected_observations = (
        package.web_surface.service_observations
        if observations is None
        else observations
    )
    if selected_observations:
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
            for observation in selected_observations
        )
    return tuple({"service": service} for service in package.web_surface.services)


def _service_observation_matches_target(observation: Any, target: PentestTarget) -> bool:
    target_host = str(target.ip or target.host or "").strip().lower()
    if not target_host:
        return True
    if str(observation.host or "").strip().lower() != target_host:
        return False
    return not target.port or observation.port == target.port


def _service_findings_for_target(
    package: AssetAssessmentPackage,
    *,
    target_asset: Asset,
    target: PentestTarget,
) -> tuple[dict, ...]:
    target_observations = tuple(
        observation
        for observation in package.web_surface.service_observations
        if _service_observation_matches_target(observation, target)
    )
    findings = list(
        _service_findings_from_web_surface(
            package,
            observations=target_observations,
        )
    )
    if target.port and not findings:
        findings.append(
            {
                "service_id": f"direct_{target.asset_id}_{target.port}",
                "host": target.ip or target.host,
                "port": target.port,
                "service": target.service or _service_name_from_port(target.port),
                "source": "direct_stage2_target",
                "asset_type": target_asset.asset_type.value,
            }
        )
    return tuple(findings)


def _parse_service_asset_value(value: str) -> tuple[str, int | None, str | None]:
    raw = value.strip()
    if not raw:
        raise ContractViolation("service asset value cannot be empty")
    if "://" in raw:
        parsed = urlparse(raw)
        if not parsed.hostname:
            raise ContractViolation(f"service asset {value!r} has no hostname")
        return parsed.hostname.lower(), parsed.port or _default_port(parsed.scheme), parsed.scheme or None
    match = re.fullmatch(r"(?P<host>\[[^\]]+\]|[^:/\s]+):(?P<port>\d{1,5})(?:/(?P<service>[A-Za-z0-9_.+-]+))?", raw)
    if not match:
        raise ContractViolation(f"service asset {value!r} must be an exact host:port or URL service target")
    host = match.group("host").strip("[]").lower()
    port = int(match.group("port"))
    if port < 1 or port > 65535:
        raise ContractViolation(f"service asset {value!r} has invalid port {port}")
    return host, port, match.group("service") or _service_name_from_port(port)


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _service_name_from_port(port: int) -> str | None:
    common = {
        21: "ftp",
        22: "ssh",
        25: "smtp",
        53: "dns",
        80: "http",
        110: "pop3",
        143: "imap",
        389: "ldap",
        443: "https",
        445: "smb",
        3306: "mysql",
        3389: "rdp",
        5432: "postgres",
        6379: "redis",
        8080: "http",
        8443: "https",
    }
    return common.get(port)


def _finding_applies_to_asset(finding: CandidateFinding, asset_id: str) -> bool:
    if not finding.evidence_refs:
        return True
    return any(ref.target_binding.asset_id in {None, asset_id} for ref in finding.evidence_refs)


def _hypothesis_applies_to_asset(
    hypothesis: Hypothesis,
    target_asset: Asset,
    target: PentestTarget,
) -> bool:
    """A hypothesis travels with the handoff whose target it is about.

    Binding is by evidence-reference asset id when the hypothesis carries one,
    and by host/URL match otherwise (ASM hypotheses bind to the asset value,
    e.g. ``http://host:port/`` rather than the internal asset id).
    """

    ref_assets = {
        ref.target_binding.asset_id
        for ref in hypothesis.evidence_refs
        if ref.target_binding.asset_id
    }
    if ref_assets:
        return target_asset.asset_id in ref_assets
    binding = str(hypothesis.target_binding or "").strip().lower()
    if not binding:
        return True
    host = str(target.host or target.ip or target.url or "").strip().lower()
    value = str(target_asset.value or "").strip().lower()
    if host and host in binding:
        return True
    return bool(value) and (value in binding or binding in value)


def _recommended_skill_refs(package: AssetAssessmentPackage, extra_skill_refs: tuple[str, ...]) -> tuple[str, ...]:
    refs: list[str] = []
    for path in package.recommended_paths:
        refs.extend(path.skill_refs)
    refs.extend(extra_skill_refs)
    return tuple(dict.fromkeys(ref for ref in refs if ref.strip()))
