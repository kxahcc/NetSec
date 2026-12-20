"""Explicit relationship normalizers for structured Recon and Web results."""

from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from netsec_runtime_v3_contracts import (
    CapabilityRelation,
    Observation,
    bounded_strings as _strings,
    bounded_text as _text,
    capability_relation as _relation,
    integer_or_default as _integer,
    mapping_rows as _mapping_list,
)
from .values import canonical_host as _canonical_host, canonical_url as _canonical_url


def _host_asset_type(value: str) -> str:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return "domain"
    return "ip"


def normalize_recon_relations(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> list[CapabilityRelation]:
    """Project only relationships already present in structured fields."""

    relations: list[CapabilityRelation] = []
    if kind == "dns_records":
        host = _canonical_host(payload.get("host") or observation.target)
        if host:
            for address in _strings(payload.get("addresses"), limit=256):
                canonical_ip = _canonical_host(address)
                if canonical_ip:
                    relations.append(
                        _relation(
                            "resolves_to",
                            "domain",
                            host,
                            _host_asset_type(canonical_ip),
                            canonical_ip,
                            attributes={"source": "dns_record"},
                        )
                    )
    elif kind == "dns_reverse":
        address = _canonical_host(payload.get("address") or observation.target)
        hostnames = _strings(
            [payload.get("hostname"), *_strings(payload.get("aliases"))],
            limit=256,
        )
        if address:
            for name in hostnames:
                canonical = _canonical_host(name)
                if canonical:
                    relations.append(
                        _relation(
                            "resolves_to",
                            "domain",
                            canonical,
                            _host_asset_type(address),
                            address,
                            attributes={"source": "reverse_dns"},
                        )
                    )
    elif kind == "tls_certificate":
        host = _canonical_host(payload.get("host") or observation.target)
        port = _integer(payload.get("port"), 443) or 443
        if host:
            relations.append(
                _relation(
                    "exposes_service",
                    _host_asset_type(host),
                    host,
                    "service",
                    f"tls://{host}:{port}",
                    attributes={"port": port, "protocol": "tls"},
                )
            )
        dns_names = tuple(
            name
            for name in (
                _canonical_host(item) for item in payload.get("dns_names") or ()
            )
            if name
        )
        certificate = payload.get("certificate")
        if isinstance(certificate, Mapping):
            serial = _text(certificate.get("serialNumber"), 160)
            cert_value = serial or hashlib.sha256(
                str(sorted(certificate.items())).encode("utf-8")
            ).hexdigest()[:32]
            for name in dns_names:
                relations.append(
                    _relation(
                        "certificate_covers",
                        "certificate",
                        cert_value,
                        "domain",
                        name,
                        attributes={"host": host, "port": port},
                    )
                )
    elif kind == "tcp_probe":
        host = _canonical_host(payload.get("host") or observation.target)
        port = payload.get("port")
        if host and isinstance(port, int) and bool(payload.get("reachable")):
            relations.append(
                _relation(
                    "exposes_service",
                    _host_asset_type(host),
                    host,
                    "service",
                    f"tcp://{host}:{port}",
                    attributes={"port": port, "protocol": "tcp", "reachable": True},
                )
            )
    elif kind == "recon_nmap_xml":
        for host in _mapping_list(payload.get("hosts"))[:128]:
            addresses = _mapping_list(host.get("addresses"), limit=32)
            hostnames = _mapping_list(host.get("hostnames"), limit=32)
            primary = next(
                (
                    _text(item.get("address"), 128)
                    for item in addresses
                    if _text(item.get("address"), 128)
                ),
                "",
            )
            if not primary:
                continue
            for item in hostnames:
                name = _canonical_host(item.get("name"))
                if name:
                    relations.append(
                        _relation(
                            "resolves_to",
                            "domain",
                            name,
                            _host_asset_type(primary),
                            primary,
                            attributes={"source": "nmap_hostname"},
                        )
                    )
            for port in _mapping_list(host.get("ports"), limit=128):
                state = port.get("state")
                state_name = (
                    _text(state.get("state"), 32).casefold()
                    if isinstance(state, Mapping)
                    else ""
                )
                port_id = port.get("port")
                if state_name != "open" or not isinstance(port_id, int):
                    continue
                protocol = _text(port.get("protocol") or "tcp", 16).casefold()
                service = (
                    port.get("service")
                    if isinstance(port.get("service"), Mapping)
                    else {}
                )
                relations.append(
                    _relation(
                        "exposes_service",
                        _host_asset_type(primary),
                        primary,
                        "service",
                        f"{protocol}://{primary}:{port_id}",
                        attributes={
                            "port": port_id,
                            "protocol": protocol,
                            "name": _text(service.get("name"), 128),
                        },
                    )
                )
    return relations


def normalize_web_relations(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> list[CapabilityRelation]:
    relations: list[CapabilityRelation] = []
    if kind in {"http_response", "osint_http_response", "browser", "web_session"}:
        raw_url = payload.get("url") or observation.target or payload.get("href")
        url = _canonical_url(raw_url)
        host = _canonical_host(urlsplit(url).hostname) if url else ""
        if url and host:
            relations.append(
                _relation(
                    "hosted_on",
                    "url",
                    url,
                    "domain",
                    host,
                    attributes={"source": "canonical_url"},
                )
            )
    return relations


__all__ = ["normalize_recon_relations", "normalize_web_relations"]
