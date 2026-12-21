"""RDAP and ASN registry capability-result normalizers."""

from __future__ import annotations

import ipaddress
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

from .values import canonical_host as _canonical_host


def _record(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    raw = payload.get("record")
    return raw if isinstance(raw, Mapping) else {}


def _entity_names(record: Mapping[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    organizations: list[str] = []
    display_names: list[str] = []
    for entity in _mapping_list(record.get("entities"), limit=64):
        organizations.extend(_strings(entity.get("organizations"), limit=8))
        display_names.extend(_strings(entity.get("display_names"), limit=8))
    return (
        tuple(dict.fromkeys(organizations))[:32],
        tuple(dict.fromkeys(display_names))[:32],
    )


def _canonical_networks(record: Mapping[str, Any]) -> tuple[str, ...]:
    networks: list[str] = []
    for raw in _strings(record.get("cidrs"), limit=512):
        try:
            networks.append(str(ipaddress.ip_network(raw, strict=False)))
        except ValueError:
            continue
    return tuple(dict.fromkeys(networks))


def normalize_recon_registry_result(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[list[CapabilityAsset], list[CapabilityCoverage], list[CapabilitySignal]]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    record = _record(payload)
    query = _text(payload.get("query") or observation.target, 512)
    organizations, display_names = _entity_names(record)
    networks = _canonical_networks(record)
    for organization in organizations:
        assets.append(_asset("organization", organization))
    for display_name in display_names:
        if display_name not in organizations:
            assets.append(_asset("registry_entity", display_name))

    if kind == "recon_asn_record":
        asn = _text(payload.get("asn") or query, 64).upper()
        if asn.startswith("AS"):
            assets.append(
                _asset(
                    "asn",
                    asn,
                    attributes={
                        "name": _text(record.get("name"), 512),
                        "handle": _text(record.get("handle"), 160),
                        "country": _text(record.get("country"), 8),
                    },
                )
            )
        for network in networks:
            assets.append(_asset("cidr", network))
        coverage.append(
            _coverage(
                "asn_registry",
                asn or query,
                "observed" if record else "unknown",
                summary=observation.summary,
                details={
                    "prefix_count": len(networks),
                    "entity_count": len(_mapping_list(record.get("entities"), limit=64)),
                    "registry_status": _strings(record.get("statuses"), limit=32),
                },
            )
        )
        signals.append(
            _signal(
                "asn_registry_record",
                summary=observation.summary,
                details={
                    "asn": asn,
                    "name": _text(record.get("name"), 512),
                    "handle": _text(record.get("handle"), 160),
                    "country": _text(record.get("country"), 8),
                    "prefix_count": len(networks),
                    "entity_count": len(_mapping_list(record.get("entities"), limit=64)),
                    "event_count": len(_mapping_list(record.get("events"), limit=64)),
                },
            )
        )
        return assets, coverage, signals

    object_type = _text(payload.get("object_type"), 32).casefold()
    host = _canonical_host(query)
    if object_type == "ip":
        try:
            address = str(ipaddress.ip_address(query))
        except ValueError:
            address = query
        if address:
            assets.append(
                _asset(
                    "ip",
                    address,
                    attributes={
                        "handle": _text(record.get("handle"), 160),
                        "name": _text(record.get("name"), 512),
                        "country": _text(record.get("country"), 8),
                    },
                )
            )
    elif object_type == "domain" and host:
        assets.append(
            _asset(
                "domain",
                host,
                attributes={
                    "handle": _text(record.get("handle"), 160),
                    "name": _text(record.get("name"), 512),
                    "registry_status": _strings(record.get("statuses"), limit=32),
                },
            )
        )
    for network in networks:
        assets.append(_asset("cidr", network))
    for nameserver in _strings(record.get("nameservers"), limit=128):
        nameserver_host = _canonical_host(nameserver)
        if nameserver_host:
            assets.append(_asset("domain", nameserver_host, attributes={"role": "nameserver"}))
    coverage.append(
        _coverage(
            "rdap",
            query or observation.target,
            "observed" if record else "unknown",
            summary=observation.summary,
            details={
                "object_type": object_type,
                "prefix_count": len(networks),
                "entity_count": len(_mapping_list(record.get("entities"), limit=64)),
                "nameserver_count": len(_strings(record.get("nameservers"), limit=128)),
            },
        )
    )
    signals.append(
        _signal(
            "rdap_registry_record",
            summary=observation.summary,
            details={
                "object_type": object_type,
                "handle": _text(record.get("handle"), 160),
                "name": _text(record.get("name"), 512),
                "country": _text(record.get("country"), 8),
                "registry_status": _strings(record.get("statuses"), limit=32),
                "prefix_count": len(networks),
                "entity_count": len(_mapping_list(record.get("entities"), limit=64)),
                "event_count": len(_mapping_list(record.get("events"), limit=64)),
            },
        )
    )
    return assets, coverage, signals


def normalize_recon_registry_relations(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> list[CapabilityRelation]:
    del observation
    relations: list[CapabilityRelation] = []
    record = _record(payload)
    query = _text(payload.get("query") or payload.get("asn"), 512)
    networks = _canonical_networks(record)
    organizations, display_names = _entity_names(record)
    if kind == "recon_asn_record":
        asn = _text(payload.get("asn") or query, 64).upper()
        if not asn:
            return relations
        for network in networks:
            relations.append(
                _relation(
                    "announces",
                    "asn",
                    asn,
                    "cidr",
                    network,
                    attributes={"source": "rdap"},
                )
            )
        for organization in organizations:
            relations.append(
                _relation(
                    "operated_by",
                    "asn",
                    asn,
                    "organization",
                    organization,
                    attributes={"source": "rdap"},
                )
            )
        for display_name in display_names:
            if display_name in organizations:
                continue
            relations.append(
                _relation(
                    "attributed_to_entity",
                    "asn",
                    asn,
                    "registry_entity",
                    display_name,
                    attributes={"source": "rdap"},
                )
            )
        return relations

    object_type = _text(payload.get("object_type"), 32).casefold()
    if object_type == "domain":
        host = _canonical_host(query)
        if host:
            for nameserver in _strings(record.get("nameservers"), limit=128):
                nameserver_host = _canonical_host(nameserver)
                if nameserver_host:
                    relations.append(
                        _relation(
                            "name_server_for",
                            "domain",
                            nameserver_host,
                            "domain",
                            host,
                            attributes={"source": "rdap"},
                        )
                    )
            for organization in organizations:
                relations.append(
                    _relation(
                        "attributed_to_org",
                        "domain",
                        host,
                        "organization",
                        organization,
                        attributes={"source": "rdap"},
                    )
                )
            for display_name in display_names:
                if display_name in organizations:
                    continue
                relations.append(
                    _relation(
                        "attributed_to_entity",
                        "domain",
                        host,
                        "registry_entity",
                        display_name,
                        attributes={"source": "rdap"},
                    )
                )
    elif object_type == "ip":
        try:
            address = str(ipaddress.ip_address(query))
        except ValueError:
            address = query
        if address:
            for network in networks:
                relations.append(
                    _relation(
                        "contains",
                        "cidr",
                        network,
                        "ip",
                        address,
                        attributes={"source": "rdap"},
                    )
                )
            for organization in organizations:
                relations.append(
                    _relation(
                        "attributed_to_org",
                        "ip",
                        address,
                        "organization",
                        organization,
                        attributes={"source": "rdap"},
                    )
                )
            for display_name in display_names:
                if display_name in organizations:
                    continue
                relations.append(
                    _relation(
                        "attributed_to_entity",
                        "ip",
                        address,
                        "registry_entity",
                        display_name,
                        attributes={"source": "rdap"},
                    )
                )
    return relations


__all__ = ["normalize_recon_registry_relations", "normalize_recon_registry_result"]
