from __future__ import annotations

from .models import Asset, AssetStatus, LayeredQuotas, PentestHandoff


class ContractViolation(ValueError):
    """Raised when a V2 contract boundary would be violated."""


_QUOTA_FIELDS = {
    "passive_candidates": "passive_candidates",
    "dns_verification": "dns_verification",
    "http_probe": "http_probe",
    "port_scan": "port_scan",
    "deep_test_targets": "deep_test_targets",
}

_FORBIDDEN_STAGE1_ACTION_TOKENS = (
    "rce",
    "exploit",
    "metasploit_exploit",
    "session",
    "shell",
    "impact",
    "crash",
    "dos",
    "credential_dump",
    "exfil",
    "persistence",
)


def require_asset_approved(asset: Asset) -> None:
    if asset.status is not AssetStatus.APPROVED:
        raise ContractViolation(f"asset {asset.asset_id} is {asset.status}; active probing requires approved")
    if not asset.scope_snapshot_id:
        raise ContractViolation(f"asset {asset.asset_id} is missing scope_snapshot_id")


def require_quota_available(quotas: LayeredQuotas, quota_name: str, requested: int = 1) -> None:
    if requested <= 0:
        raise ContractViolation("requested quota must be positive")
    field = _QUOTA_FIELDS.get(quota_name)
    if field is None:
        raise ContractViolation(f"unknown quota {quota_name}")
    available = getattr(quotas, field)
    if requested > available:
        raise ContractViolation(f"quota {quota_name} exceeded: requested {requested}, available {available}")


def require_stage1_action_allowed(action_type: str) -> None:
    normalized = action_type.strip().lower().replace("-", "_")
    if any(token in normalized for token in _FORBIDDEN_STAGE1_ACTION_TOKENS):
        raise ContractViolation(f"stage 1 Web Asset Agent cannot run high-risk action {action_type!r}")


def require_handoff_target_approved(handoff: PentestHandoff) -> None:
    if handoff.target.asset_id not in handoff.approved_asset_ids:
        raise ContractViolation("handoff target asset_id must be approved")
    if not handoff.scope_snapshot.allowed_roots:
        raise ContractViolation("handoff scope snapshot must contain allowed roots")
    if handoff.run_isolation.max_parallel_high_risk_actions != 1:
        raise ContractViolation("high-risk Host Agent actions must remain serial")
