from __future__ import annotations

import ipaddress
from collections.abc import Mapping, Sequence
from urllib.parse import urlsplit

from netsec_agent_framework import NetSecAgentGlobalState
from netsec_v2_contracts import (
    AgentEvent,
    Asset,
    AssetRelation,
    AssetStatus,
    AssetType,
    RelationType,
    ScopePolicySnapshot,
)
from netsec_web_intel_agent.domains import is_subdomain, registrable_domain

from .agent_framework_read_model import _strings
from .event_emitter import emit_control_plane_event
from .gate_policy import may_auto_approve_candidates
from .store import ControlPlaneStore


def _relation_rows_from_store_events(
    events: tuple[AgentEvent, ...],
) -> tuple[AssetRelation, ...]:
    relations: list[AssetRelation] = []
    for event in events:
        if event.event_type != "passive_discovery.completed":
            continue
        raw_relations = (
            event.payload.get("relations") if isinstance(event.payload, dict) else None
        )
        if not isinstance(raw_relations, (list, tuple)):
            continue
        for item in raw_relations:
            if not isinstance(item, dict):
                continue
            try:
                relations.append(AssetRelation.model_validate(item))
            except ValueError:
                continue
    return tuple(relations)


def _scope_domain_roots(snapshot: ScopePolicySnapshot) -> tuple[str, ...]:
    roots: list[str] = []
    for root in snapshot.allowed_roots:
        candidate = root.strip().rstrip(".").lower()
        if (
            not candidate
            or "/" in candidate
            or candidate.isdigit()
            or candidate.upper().startswith("AS")
        ):
            continue
        roots.append(registrable_domain(candidate))
        roots.append(candidate)
    return tuple(sorted(set(roots)))


def _host_in_scope(host: str, domain_roots: tuple[str, ...]) -> bool:
    normalized = host.strip().rstrip(".").lower()
    if not normalized:
        return False
    if is_subdomain(normalized):
        return registrable_domain(normalized) in domain_roots
    return normalized in domain_roots


def _service_host(value: str) -> str:
    stripped = value.strip()
    if stripped.startswith("["):
        return stripped[1:].split("]", 1)[0]
    if stripped.count(":") == 1:
        return stripped.split(":", 1)[0]
    return stripped


def _auto_resolve_candidate_assets(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    actor: str,
) -> None:
    """Auto-approve in-scope candidates and auto-reject out-of-scope ones.

    The operator already confirmed the scope snapshot at intake; candidates
    whose registrable domain (or resolved IP/service) is inside that scope are
    safe to approve for non-destructive Stage 1 work.  Out-of-scope rows are
    rejected so the asset review gate does not block the pipeline on noise.
    Private/reserved addresses resolved from in-scope hosts (split-horizon DNS
    leaks) are never auto-approved for an external engagement unless the
    operator explicitly authorized the exact CIDR; they are rejected and
    surfaced as an informational event.
    Boundary flags (WAF/CDN/third-party SaaS) stay visible as informational
    metadata but do not require a per-asset click in auto mode.
    """

    record = store.get_engagement(engagement_id)
    snapshot = record.scope_snapshot
    if not may_auto_approve_candidates(snapshot):
        return
    assets = tuple(store.list_assets(engagement_id))
    candidates = tuple(
        asset for asset in assets if asset.status is AssetStatus.CANDIDATE
    )
    if not candidates:
        return
    domain_roots = _scope_domain_roots(snapshot)
    relations = _relation_rows_from_store_events(store.list_events(engagement_id))
    in_scope_ids: set[str] = set()
    # Already-approved assets can also anchor IPs resolved from in-scope hosts.
    in_scope_ids.update(
        asset.asset_id for asset in assets if asset.status is AssetStatus.APPROVED
    )
    private_leak_ids: set[str] = set()

    def _domain_like(asset: Asset) -> bool:
        if asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN}:
            return _host_in_scope(asset.value, domain_roots)
        if asset.asset_type is AssetType.URL:
            host = urlsplit(
                asset.value if "://" in asset.value else f"https://{asset.value}"
            ).hostname
            return _host_in_scope(host or "", domain_roots)
        if asset.asset_type is AssetType.SERVICE:
            return _host_in_scope(_service_host(asset.value), domain_roots)
        if asset.asset_type is AssetType.CIDR:
            return asset.value in snapshot.allowed_roots
        if asset.asset_type is AssetType.ASN:
            return asset.value.upper() in {
                root.upper() for root in snapshot.allowed_roots
            }
        return False

    def _ip_in_scope(asset: Asset) -> bool:
        try:
            address = ipaddress.ip_address(asset.value)
        except ValueError:
            return False
        # Explicit CIDR roots always count: the operator can authorize a
        # private range by putting the exact CIDR in the scope snapshot.
        for root in snapshot.allowed_roots:
            if "/" not in root:
                continue
            try:
                if address in ipaddress.ip_network(root, strict=False):
                    return True
            except ValueError:
                continue
        resolved_from_in_scope = any(
            relation.relation_type in {RelationType.RESOLVES_TO, RelationType.CNAME_TO}
            and relation.to_asset_id == asset.asset_id
            and relation.from_asset_id in in_scope_ids
            for relation in relations
        )
        if not resolved_from_in_scope:
            return False
        if not address.is_global:
            # RFC1918/loopback/link-local/reserved address reached through an
            # in-scope hostname: keep the evidence visible but never approve
            # it for external probing without an explicit CIDR authorization.
            private_leak_ids.add(asset.asset_id)
            return False
        return True

    for asset in candidates:
        if asset.asset_type is AssetType.IP:
            continue
        if _domain_like(asset):
            in_scope_ids.add(asset.asset_id)
    for asset in candidates:
        if asset.asset_type is AssetType.IP and _ip_in_scope(asset):
            in_scope_ids.add(asset.asset_id)

    in_scope_ids &= {asset.asset_id for asset in candidates}
    out_of_scope_ids = tuple(
        asset.asset_id for asset in candidates if asset.asset_id not in in_scope_ids
    )
    private_leak_ids &= {asset.asset_id for asset in candidates}
    if in_scope_ids:
        store.approve_assets(
            engagement_id,
            tuple(sorted(in_scope_ids)),
            actor_id=actor,
            reason="auto in-scope approval after operator scope confirmation",
            basis="platform_auto",
        )
    if out_of_scope_ids:
        private_leak_ids &= set(out_of_scope_ids)
        if private_leak_ids:
            leak_assets = {
                asset.asset_id: asset.value
                for asset in assets
                if asset.asset_id in private_leak_ids
            }
            try:
                emit_control_plane_event(
                    store,
                    engagement_id,
                    event_type="asset_review.private_ip_leak",
                    actor=actor,
                    payload={
                        "asset_ids": sorted(private_leak_ids),
                        "values": sorted(
                            value
                            for value in leak_assets.values()
                            if isinstance(value, str)
                        )[:100],
                        "note": (
                            "Private/reserved addresses resolved from in-scope hosts "
                            "were rejected for the external engagement; add the exact "
                            "CIDR to the authorized scope to probe them explicitly."
                        ),
                    },
                )
            except Exception:  # noqa: BLE001 - evidence events are best-effort.
                pass
        generic_out_of_scope_ids = tuple(
            asset_id
            for asset_id in out_of_scope_ids
            if asset_id not in private_leak_ids
        )
        if generic_out_of_scope_ids:
            store.reject_assets(
                engagement_id,
                generic_out_of_scope_ids,
                actor_id=actor,
                reason="auto out-of-scope rejection (registrable domain / IP outside confirmed scope)",
            )
        store.reject_assets(
            engagement_id,
            tuple(sorted(private_leak_ids)),
            actor_id=actor,
            reason=(
                "auto out-of-scope rejection (private/reserved address outside "
                "external authorized scope; split-horizon DNS leak)"
            ),
        )


def _stage2_batch_selection(
    store: ControlPlaneStore,
    engagement_id: str,
    state: NetSecAgentGlobalState,
    declared: tuple[str, ...],
) -> tuple[tuple[str, ...], str]:
    """The declared targets the run's recorded obligation batch is actually about.

    The batch is the model's own order over the ledger, and its units name the targets the
    run is working on.  In open mode the auto-approved set is therefore the targets that
    batch covers -- the operator's design in one sentence: "the batch decide selected *is*
    the auto-approved project".  When nobody chose (the platform's fallback order), the
    reading says ``batch_fallback`` rather than borrowing the model's authority.

    A batch whose units name no declared target changes nothing: the caller keeps the
    readiness reading, so a stale or off-target batch cannot hand off zero targets.
    """

    if not declared:
        return (), ""
    batch = (getattr(state, "metadata", None) or {}).get("obligation_batch")
    if not isinstance(batch, Mapping):
        return (), ""
    selected = tuple(_strings(batch.get("selected")))
    if not selected:
        return (), "empty_model_batch"
    hosts = _obligation_hosts(store, engagement_id, selected)
    if not hosts:
        return (), "model_batch_no_eligible_target"
    covered = tuple(
        asset_id
        for asset_id in declared
        if _asset_host(store, engagement_id, asset_id) in hosts
    )
    if not covered:
        return (), "model_batch_no_eligible_target"
    decided_by = str(batch.get("decided_by") or "")
    source = "model_batch" if decided_by == "model" else "batch_fallback"
    return covered, source


def _obligation_hosts(
    store: ControlPlaneStore,
    engagement_id: str,
    obligation_ids: Sequence[str],
) -> frozenset[str]:
    """The hosts the named obligations' units belong to."""

    from .obligation_runtime import obligation_ledger_from_events  # noqa: PLC0415

    wanted = {str(item) for item in obligation_ids if str(item)}
    if not wanted:
        return frozenset()
    try:
        ledger = obligation_ledger_from_events(tuple(store.list_events(engagement_id)))
    except Exception:  # noqa: BLE001 - an unreadable ledger narrows nothing
        return frozenset()
    hosts = {
        _host_of(record.key.unit_id)
        for obligation_id, record in ledger.records.items()
        if obligation_id in wanted
    }
    return frozenset(host for host in hosts if host)


def _asset_host(store: ControlPlaneStore, engagement_id: str, asset_id: str) -> str:
    try:
        asset = store.get_asset(engagement_id, asset_id)
    except Exception:  # noqa: BLE001 - an unreadable asset cannot be matched to a unit
        return ""
    return _host_of(str(getattr(asset, "value", "") or ""))


def _host_of(value: str) -> str:
    """The host a unit or asset value stands for, spelled the way matching needs it."""

    text = str(value or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        text = urlsplit(text).hostname or text
    return text.split("/")[0].split(":")[0].strip()


__all__ = [
    "_asset_host",
    "_auto_resolve_candidate_assets",
    "_host_in_scope",
    "_host_of",
    "_obligation_hosts",
    "_relation_rows_from_store_events",
    "_scope_domain_roots",
    "_service_host",
    "_stage2_batch_selection",
]
