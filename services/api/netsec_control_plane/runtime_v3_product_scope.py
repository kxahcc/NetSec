"""Authorized target resolution for project-scoped Runtime V3 runs."""

from __future__ import annotations

from typing import Any

from netsec_v2_contracts import ContractViolation

from netsec_agent_framework.runtime_v3.scope import ScopeEnvelope

from .runtime_v3_engagement_scope import expand_engagement_scope_roots


def authorize_product_scope(
    *,
    active_store: Any,
    engagement_id: str,
    task_type: str,
    requested_targets: tuple[str, ...],
    asset_ids: tuple[str, ...],
) -> tuple[str, tuple[str, ...]]:
    engagement = active_store.get_engagement(engagement_id)
    scope_snapshot = engagement.scope_snapshot
    roots = expand_engagement_scope_roots(
        tuple(str(item) for item in scope_snapshot.allowed_roots if str(item))
    )
    if not roots:
        raise ContractViolation("engagement scope has no authorized roots")
    envelope = ScopeEnvelope(roots)
    if asset_ids:
        assets = {
            asset.asset_id: asset
            for asset in active_store.list_assets(engagement_id)
        }
        selected = []
        for asset_id in dict.fromkeys(asset_ids):
            asset = assets.get(asset_id)
            if asset is None:
                raise ContractViolation(
                    f"asset {asset_id} does not belong to engagement {engagement_id}"
                )
            status = str(getattr(asset.status, "value", asset.status))
            if status != "approved":
                raise ContractViolation(
                    f"asset {asset_id} is not approved for execution"
                )
            decision = envelope.authorize(str(asset.value))
            if not decision.allowed:
                raise ContractViolation(
                    f"asset {asset_id} is outside the active authorized scope"
                )
            selected.append(asset)
        if task_type == "host" and not selected:
            raise ContractViolation(
                "Host execution requires approved target assets"
            )
        values = tuple(
            dict.fromkeys(
                str(asset.value) for asset in selected if asset.value
            )
        )
        if not values:
            raise ContractViolation(
                "approved assets have no executable target values"
            )
        scope_targets = (
            values
            if task_type == "host"
            else tuple(dict.fromkeys((*roots, *values)))
        )
        primary = next(
            (
                str(asset.value)
                for asset in selected
                if str(
                    getattr(asset.asset_type, "value", asset.asset_type)
                )
                in {"service", "url", "root_domain", "ip"}
            ),
            values[0],
        )
        return primary, scope_targets

    requested = tuple(
        dict.fromkeys(item for item in requested_targets if item)
    )
    for requested_target in requested:
        decision = envelope.authorize(requested_target)
        if not decision.allowed:
            raise ContractViolation(
                f"requested target is outside engagement scope: {requested_target}"
            )
    return (requested[0] if requested else roots[0]), roots
