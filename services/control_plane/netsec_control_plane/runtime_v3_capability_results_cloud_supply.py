from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityAsset,
    CapabilityCoverage,
    CapabilityRelation,
    CapabilitySignal,
    Observation,
    bounded_strings as _strings,
    bounded_text as _text,
    capability_asset as _asset,
    capability_coverage as _coverage,
    capability_relation as _relation,
    capability_signal as _signal,
    mapping_rows as _mapping_list,
)


def _add_asset(
    assets: list[CapabilityAsset],
    seen: set[tuple[str, str]],
    asset_type: str,
    value: Any,
    *,
    attributes: Mapping[str, Any] | None = None,
) -> str:
    clean_type = _text(asset_type, 80)
    clean_value = _text(value, 2000)
    if not clean_type or not clean_value:
        return ""
    key = (clean_type, clean_value)
    if key not in seen:
        seen.add(key)
        assets.append(
            _asset(
                clean_type,
                clean_value,
                attributes=dict(attributes or {}),
            )
        )
    return clean_value


def _add_relation(
    relations: list[CapabilityRelation],
    seen: set[tuple[str, str, str, str, str]],
    relation_type: str,
    source_type: str,
    source_value: Any,
    target_type: str,
    target_value: Any,
    *,
    attributes: Mapping[str, Any] | None = None,
) -> None:
    source = _text(source_value, 2000)
    target = _text(target_value, 2000)
    if not source or not target or source == target:
        return
    key = (relation_type, source_type, source, target_type, target)
    if key in seen:
        return
    seen.add(key)
    relations.append(
        _relation(
            relation_type,
            source_type,
            source,
            target_type,
            target,
            attributes=dict(attributes or {}),
        )
    )


def _normalize_cloud_inventory(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    assets: list[CapabilityAsset] = []
    relation_rows: list[CapabilityRelation] = []
    signals: list[CapabilitySignal] = []
    asset_seen: set[tuple[str, str]] = set()
    relation_seen: set[tuple[str, str, str, str, str]] = set()
    provider = _text(payload.get("provider"), 32) or "unknown"
    resources = _mapping_list(payload.get("resources"), limit=2000)
    for resource in resources:
        identifier = _text(
            resource.get("identifier") or resource.get("name"),
            1024,
        )
        if not identifier:
            continue
        account = _text(resource.get("account"), 256)
        scope_value = f"{provider}:{account or 'account-unknown'}"
        _add_asset(
            assets,
            asset_seen,
            "cloud_scope",
            scope_value,
            attributes={"provider": provider, "account": account},
        )
        resource_type = _add_asset(
            assets,
            asset_seen,
            "cloud_resource",
            identifier,
            attributes={
                "provider": provider,
                "account": account,
                "region": _text(resource.get("region"), 128),
                "resource_type": _text(resource.get("resource_type"), 256),
                "name": _text(resource.get("name"), 512),
                "parent": _text(resource.get("parent"), 512),
                "tag_keys": list(_strings(resource.get("tag_keys"), limit=64)),
            },
        )
        _add_relation(
            relation_rows,
            relation_seen,
            "contains",
            "cloud_scope",
            scope_value,
            "cloud_resource",
            resource_type,
        )
    if payload.get("truncated") is True:
        signals.append(
            _signal(
                "cloud_inventory_truncated",
                summary=observation.summary,
                details={
                    "provider": provider,
                    "returned_count": payload.get("returned_count"),
                    "resource_count": payload.get("resource_count"),
                },
            )
        )
    coverage = [
        _coverage(
            "cloud_inventory",
            observation.target or provider,
            "observed" if resources else "unknown",
            summary=observation.summary,
            details={
                "provider": provider,
                "format": payload.get("format"),
                "resource_count": payload.get("resource_count", len(resources)),
                "truncated": bool(payload.get("truncated")),
            },
        )
    ]
    return assets, coverage, signals, relation_rows


def _normalize_cloud_iam(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    assets: list[CapabilityAsset] = []
    relations: list[CapabilityRelation] = []
    signals: list[CapabilitySignal] = []
    asset_seen: set[tuple[str, str]] = set()
    relation_seen: set[tuple[str, str, str, str, str]] = set()
    policy_name = _add_asset(
        assets,
        asset_seen,
        "cloud_policy",
        payload.get("policy_name") or observation.target or "iam_policy",
    )
    grants = _mapping_list(payload.get("grants"), limit=2048)
    wildcard_count = 0
    for grant in grants:
        effect = _text(grant.get("effect"), 16) or "Allow"
        actions = _strings(grant.get("actions"), limit=64)
        principals = [
            item
            for item in _strings(grant.get("principals"), limit=64)
            if item and item != "*"
        ]
        resources = [
            item
            for item in _strings(grant.get("resources"), limit=64)
            if item and "*" not in item
        ]
        wildcard = bool(grant.get("wildcard_action") or grant.get("wildcard_resource"))
        if wildcard:
            wildcard_count += 1
        attributes = {
            "effect": effect,
            "actions": list(actions),
            "wildcard_action": bool(grant.get("wildcard_action")),
            "wildcard_resource": bool(grant.get("wildcard_resource")),
            "has_condition": bool(grant.get("has_condition")),
        }
        for resource in resources:
            _add_asset(assets, asset_seen, "cloud_resource", resource)
            _add_relation(
                relations,
                relation_seen,
                "governs",
                "cloud_policy",
                policy_name,
                "cloud_resource",
                resource,
                attributes=attributes,
            )
        for principal in principals:
            _add_asset(assets, asset_seen, "cloud_identity", principal)
            for resource in resources:
                _add_relation(
                    relations,
                    relation_seen,
                    "grants_access",
                    "cloud_identity",
                    principal,
                    "cloud_resource",
                    resource,
                    attributes=attributes,
                )
                if grant.get("can_assume"):
                    _add_relation(
                        relations,
                        relation_seen,
                        "can_assume",
                        "cloud_identity",
                        principal,
                        "cloud_resource",
                        resource,
                        attributes=attributes,
                    )
                if grant.get("can_read"):
                    _add_relation(
                        relations,
                        relation_seen,
                        "can_read",
                        "cloud_identity",
                        principal,
                        "cloud_resource",
                        resource,
                        attributes=attributes,
                    )
                if grant.get("can_write"):
                    _add_relation(
                        relations,
                        relation_seen,
                        "can_write",
                        "cloud_identity",
                        principal,
                        "cloud_resource",
                        resource,
                        attributes=attributes,
                    )
    if wildcard_count:
        signals.append(
            _signal(
                "cloud_iam_wildcard_statements",
                summary=f"{wildcard_count} wildcard IAM statement(s)",
                details={"wildcard_statement_count": wildcard_count},
            )
        )
    coverage = [
        _coverage(
            "cloud_iam_relationships",
            policy_name or observation.target or "iam_policy",
            "observed" if grants else "unknown",
            summary=observation.summary,
            details={
                "statement_count": payload.get("statement_count", len(grants)),
                "grant_count": len(grants),
                "wildcard_statement_count": wildcard_count,
                "truncated": bool(payload.get("truncated")),
            },
        )
    ]
    return assets, coverage, signals, relations


def _normalize_cloud_exposure(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    relations: list[CapabilityRelation] = []
    asset_seen: set[tuple[str, str]] = set()
    relation_seen: set[tuple[str, str, str, str, str]] = set()
    provider = _text(payload.get("provider"), 32) or "unknown"
    scope_value = f"{provider}:network"
    rules = _mapping_list(payload.get("rules"), limit=4096)
    resources = _mapping_list(payload.get("resources"), limit=2000)
    if rules or resources:
        _add_asset(
            assets,
            asset_seen,
            "cloud_scope",
            scope_value,
            attributes={"provider": provider},
        )
    public_rules = 0
    for rule in rules:
        policy_id = _text(rule.get("policy_id"), 1024)
        if not policy_id:
            continue
        ports = [item for item in _strings(rule.get("ports"), limit=64) if item]
        sources = [item for item in _strings(rule.get("sources"), limit=128) if item]
        attached = [item for item in _strings(rule.get("attached_resources"), limit=256) if item]
        _add_asset(
            assets,
            asset_seen,
            "cloud_policy",
            policy_id,
            attributes={
                "provider": provider,
                "network": _text(rule.get("network"), 1024),
                "direction": _text(rule.get("direction"), 32),
                "access": _text(rule.get("access"), 32),
                "protocol": _text(rule.get("protocol"), 32),
                "ports": ports,
                "sources": sources,
                "public": bool(rule.get("public")),
            },
        )
        _add_relation(
            relations,
            relation_seen,
            "contains",
            "cloud_scope",
            scope_value,
            "cloud_policy",
            policy_id,
        )
        if rule.get("public") is True:
            public_rules += 1
            exposure_ids: list[str] = []
            for source in sources[:32]:
                for port in (ports or ["all"])[:32]:
                    exposure_id = f"{provider}:{policy_id}:{port}:{source}"
                    exposure_ids.append(exposure_id)
                    _add_asset(
                        assets,
                        asset_seen,
                        "network_exposure",
                        exposure_id,
                        attributes={
                            "provider": provider,
                            "policy_id": policy_id,
                            "protocol": _text(rule.get("protocol"), 32),
                            "port": port,
                            "source": source,
                        },
                    )
                    _add_relation(
                        relations,
                        relation_seen,
                        "exposes_publicly",
                        "cloud_policy",
                        policy_id,
                        "network_exposure",
                        exposure_id,
                    )
                    _add_relation(
                        relations,
                        relation_seen,
                        "allows_ingress",
                        "cloud_policy",
                        policy_id,
                        "network_exposure",
                        exposure_id,
                    )
            for resource_id in attached:
                _add_asset(
                    assets,
                    asset_seen,
                    "cloud_resource",
                    resource_id,
                    attributes={"provider": provider},
                )
                _add_relation(
                    relations,
                    relation_seen,
                    "attached_to",
                    "cloud_resource",
                    resource_id,
                    "cloud_policy",
                    policy_id,
                )
                for exposure_id in exposure_ids[:32]:
                    _add_relation(
                        relations,
                        relation_seen,
                        "exposes_publicly",
                        "cloud_resource",
                        resource_id,
                        "network_exposure",
                        exposure_id,
                    )
            if len(signals) < 128:
                signals.append(
                    _signal(
                        "cloud_public_ingress",
                        summary=observation.summary,
                        details={
                            "provider": provider,
                            "policy_id": policy_id,
                            "protocol": _text(rule.get("protocol"), 32),
                            "ports": ports,
                            "sources": sources[:32],
                        },
                    )
                )
        elif attached:
            for resource_id in attached:
                _add_asset(
                    assets,
                    asset_seen,
                    "cloud_resource",
                    resource_id,
                    attributes={"provider": provider},
                )
                _add_relation(
                    relations,
                    relation_seen,
                    "attached_to",
                    "cloud_resource",
                    resource_id,
                    "cloud_policy",
                    policy_id,
                )
    for resource in resources:
        resource_id = _text(resource.get("resource_id"), 1024)
        if not resource_id:
            continue
        public_ip = _text(resource.get("public_ip"), 128)
        _add_asset(
            assets,
            asset_seen,
            "cloud_resource",
            resource_id,
            attributes={
                "provider": provider,
                "network": _text(resource.get("network"), 1024),
                "public_ip": public_ip,
            },
        )
        for group_id in _strings(resource.get("groups"), limit=64):
            _add_relation(
                relations,
                relation_seen,
                "attached_to",
                "cloud_resource",
                resource_id,
                "cloud_policy",
                group_id,
            )
        if public_ip:
            exposure_id = f"{provider}:{resource_id}:public_ip:{public_ip}"
            _add_asset(
                assets,
                asset_seen,
                "network_exposure",
                exposure_id,
                attributes={"provider": provider, "public_ip": public_ip},
            )
            _add_relation(
                relations,
                relation_seen,
                "exposes_publicly",
                "cloud_resource",
                resource_id,
                "network_exposure",
                exposure_id,
            )
    if payload.get("truncated") is True:
        signals.append(
            _signal(
                "cloud_exposure_truncated",
                summary=observation.summary,
                details={
                    "provider": provider,
                    "rule_count": payload.get("rule_count"),
                    "returned_count": payload.get("returned_count"),
                },
            )
        )
    coverage.append(
        _coverage(
            "cloud_exposure",
            observation.target or f"{provider}:network",
            "observed" if rules or resources else "unknown",
            summary=observation.summary,
            details={
                "provider": provider,
                "format": payload.get("format"),
                "rule_count": payload.get("rule_count", len(rules)),
                "public_exposure_count": public_rules,
                "truncated": bool(payload.get("truncated")),
            },
        )
    )
    return assets, coverage, signals, relations


def _normalize_supply_entities(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    assets: list[CapabilityAsset] = []
    signals: list[CapabilitySignal] = []
    asset_seen: set[tuple[str, str]] = set()
    entities = _mapping_list(payload.get("entities"), limit=2000)
    for entity in entities:
        entity_type = _text(entity.get("entity_type"), 80)
        key = _text(entity.get("key"), 2000)
        attributes = entity.get("attributes")
        attributes = attributes if isinstance(attributes, Mapping) else {}
        safe_attributes = {
            str(name): value
            for name, value in attributes.items()
            if name
            in {
                "ecosystem",
                "name",
                "version",
                "scope",
                "direct",
                "purl",
                "spdx_id",
                "licenses",
                "source",
                "format",
            }
        }
        _add_asset(
            assets,
            asset_seen,
            entity_type,
            key,
            attributes=safe_attributes,
        )
    if payload.get("truncated") is True:
        signals.append(
            _signal(
                "supply_chain_entities_truncated",
                summary=observation.summary,
                details={
                    "entity_count": payload.get("entity_count"),
                    "returned_count": payload.get("returned_count"),
                },
            )
        )
    coverage = [
        _coverage(
            "supply_chain_entities",
            payload.get("source") or observation.target or "supply_chain",
            "observed" if entities else "unknown",
            summary=observation.summary,
            details={
                "input_kind": payload.get("input_kind"),
                "format": payload.get("format"),
                "entity_count": payload.get("entity_count", len(entities)),
                "truncated": bool(payload.get("truncated")),
            },
        )
    ]
    return assets, coverage, signals, []


def _normalize_supply_relations(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    assets: list[CapabilityAsset] = []
    relations: list[CapabilityRelation] = []
    signals: list[CapabilitySignal] = []
    asset_seen: set[tuple[str, str]] = set()
    relation_seen: set[tuple[str, str, str, str, str]] = set()
    document = payload.get("document")
    if isinstance(document, Mapping):
        _add_asset(
            assets,
            asset_seen,
            _text(document.get("entity_type"), 80),
            document.get("key"),
        )
    for entity in _mapping_list(payload.get("entities"), limit=2000):
        _add_asset(
            assets,
            asset_seen,
            _text(entity.get("entity_type"), 80),
            entity.get("key"),
            attributes=entity.get("attributes")
            if isinstance(entity.get("attributes"), Mapping)
            else {},
        )
    for row in _mapping_list(payload.get("relations"), limit=2000):
        source_type = _text(row.get("source_type"), 80)
        target_type = _text(row.get("target_type"), 80)
        source_value = _add_asset(assets, asset_seen, source_type, row.get("source_value"))
        target_value = _add_asset(assets, asset_seen, target_type, row.get("target_value"))
        attributes = row.get("attributes")
        _add_relation(
            relations,
            relation_seen,
            _text(row.get("relation_type"), 120),
            source_type,
            source_value,
            target_type,
            target_value,
            attributes=attributes if isinstance(attributes, Mapping) else {},
        )
    unresolved = int(payload.get("unresolved_edge_count") or 0)
    unsupported = int(payload.get("unsupported_relation_count") or 0)
    if unresolved:
        signals.append(
            _signal(
                "supply_chain_unresolved_edges",
                summary=f"{unresolved} SBOM edge endpoint(s) could not be resolved",
                details={"unresolved_edge_count": unresolved},
            )
        )
    if unsupported:
        signals.append(
            _signal(
                "supply_chain_unsupported_relations",
                summary=f"{unsupported} SBOM relationship type(s) were not mapped",
                details={"unsupported_relation_count": unsupported},
            )
        )
    if payload.get("truncated") is True:
        signals.append(
            _signal(
                "supply_chain_relations_truncated",
                summary=observation.summary,
                details={"relation_count": len(relations)},
            )
        )
    coverage = [
        _coverage(
            "supply_chain_relations",
            payload.get("source") or observation.target or "supply_chain",
            "observed" if relations else "unknown",
            summary=observation.summary,
            details={
                "input_kind": payload.get("input_kind"),
                "format": payload.get("format"),
                "relation_count": len(relations),
                "unresolved_edge_count": unresolved,
                "unsupported_relation_count": unsupported,
                "truncated": bool(payload.get("truncated")),
            },
        )
    ]
    return assets, coverage, signals, relations


def _normalize_build_provenance(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    assets: list[CapabilityAsset] = []
    relations: list[CapabilityRelation] = []
    signals: list[CapabilitySignal] = []
    asset_seen: set[tuple[str, str]] = set()
    relation_seen: set[tuple[str, str, str, str, str]] = set()
    if payload.get("supported") is not True:
        coverage = [
            _coverage(
                "supply_chain_build_provenance",
                payload.get("source") or observation.target or "provenance",
                "unknown",
                summary=observation.summary,
                details={"supported": False},
            )
        ]
        signals.append(
            _signal(
                "supply_chain_provenance_unsupported",
                summary="unsupported build provenance format",
                details={"issues": list(_strings(payload.get("issues"), limit=16))},
            )
        )
        return assets, coverage, signals, relations
    for artifact in _mapping_list(payload.get("artifacts"), limit=512):
        _add_asset(
            assets,
            asset_seen,
            "build_artifact",
            artifact.get("key"),
            attributes={
                "name": _text(artifact.get("name"), 1024),
                "digests": dict(artifact.get("digests") or {})
                if isinstance(artifact.get("digests"), Mapping)
                else {},
            },
        )
    for material in _mapping_list(payload.get("materials"), limit=512):
        _add_asset(
            assets,
            asset_seen,
            "build_material",
            material.get("key"),
            attributes={
                "uri": _text(material.get("uri"), 1024),
                "digests": dict(material.get("digests") or {})
                if isinstance(material.get("digests"), Mapping)
                else {},
            },
        )
    builder_id = _text(payload.get("builder_id"), 1024)
    if builder_id:
        _add_asset(
            assets,
            asset_seen,
            "builder",
            builder_id,
            attributes={"build_type": _text(payload.get("build_type"), 512)},
        )
    for row in _mapping_list(payload.get("relations"), limit=2000):
        source_type = _text(row.get("source_type"), 80)
        target_type = _text(row.get("target_type"), 80)
        _add_relation(
            relations,
            relation_seen,
            _text(row.get("relation_type"), 120),
            source_type,
            row.get("source_value"),
            target_type,
            row.get("target_value"),
            attributes=row.get("attributes")
            if isinstance(row.get("attributes"), Mapping)
            else {},
        )
    coverage = [
        _coverage(
            "supply_chain_build_provenance",
            payload.get("source") or observation.target or builder_id or "provenance",
            "observed" if assets else "unknown",
            summary=observation.summary,
            details={
                "format": payload.get("format"),
                "slsa_version": payload.get("slsa_version"),
                "builder_id": builder_id,
                "artifact_count": len(_mapping_list(payload.get("artifacts"), limit=512)),
                "material_count": len(_mapping_list(payload.get("materials"), limit=512)),
                "truncated": bool(payload.get("truncated")),
            },
        )
    ]
    return assets, coverage, signals, relations


def _normalize_cloud_cli(
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    assets: list[CapabilityAsset] = []
    asset_seen: set[tuple[str, str]] = set()
    resource = _text(
        observation.target or payload.get("resource") or "cloud_cli",
        1024,
    )
    if resource:
        _add_asset(
            assets,
            asset_seen,
            "cloud_scope",
            resource,
            attributes={"source": "cloud_cli"},
        )
    exit_code = payload.get("exit_code")
    stdout = payload.get("stdout")
    stderr = payload.get("stderr")
    signals = [
        _signal(
            "cloud_cli_result",
            summary=observation.summary,
            details={
                "exit_code": exit_code,
                "stdout_bytes": len(stdout.encode("utf-8")) if isinstance(stdout, str) else 0,
                "stderr_bytes": len(stderr.encode("utf-8")) if isinstance(stderr, str) else 0,
            },
        )
    ]
    state = (
        "observed"
        if exit_code == 0
        else "observed_negative"
        if isinstance(exit_code, int) and not isinstance(exit_code, bool)
        else "unknown"
    )
    coverage = [
        _coverage(
            "cloud_cli",
            resource,
            state,
            summary=observation.summary,
            details={"exit_code": exit_code},
        )
    ]
    return assets, coverage, signals, []


def _normalize_cloud_supply(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[
    list[CapabilityAsset],
    list[CapabilityCoverage],
    list[CapabilitySignal],
    list[CapabilityRelation],
]:
    if kind == "cloud_inventory":
        return _normalize_cloud_inventory(payload, observation)
    if kind == "cloud_iam_relationships":
        return _normalize_cloud_iam(payload, observation)
    if kind == "cloud_exposure_graph":
        return _normalize_cloud_exposure(payload, observation)
    if kind == "cloud_cli":
        return _normalize_cloud_cli(payload, observation)
    if kind == "supply_chain_entities":
        return _normalize_supply_entities(payload, observation)
    if kind == "supply_chain_relations":
        return _normalize_supply_relations(payload, observation)
    if kind == "supply_chain_build_provenance":
        return _normalize_build_provenance(payload, observation)
    return [], [], [], []


__all__ = ["_normalize_cloud_supply"]
