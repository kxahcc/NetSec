"""Recon and OSINT capability-result normalizers."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityAsset,
    CapabilityCoverage,
    CapabilitySignal,
    Observation,
    bounded_strings as _strings,
    bounded_text as _text,
    capability_asset as _asset,
    capability_coverage as _coverage,
    capability_signal as _signal,
    integer_or_default as _integer,
    mapping_rows as _mapping_list,
)
from .values import canonical_host as _canonical_host, canonical_url as _canonical_url


__all__ = ["normalize_osint_result", "normalize_recon_result"]


def normalize_recon_result(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[list[CapabilityAsset], list[CapabilityCoverage], list[CapabilitySignal]]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    if kind == "dns_records":
        host = _canonical_host(payload.get("host") or observation.target)
        addresses = _strings(payload.get("addresses"))
        if host:
            assets.append(_asset("domain", host, attributes={"port": payload.get("port")}))
        for address in addresses:
            assets.append(_asset("ip", address))
        coverage.append(
            _coverage(
                "dns",
                host or observation.target,
                "observed" if addresses else "observed_negative",
                summary=observation.summary,
                details={"address_count": len(addresses), "addresses": list(addresses[:32])},
            )
        )
    elif kind == "dns_reverse":
        address = _canonical_host(payload.get("address") or observation.target)
        hostnames = _strings(
            [payload.get("hostname"), *_strings(payload.get("aliases"))]
        )
        if address:
            assets.append(_asset("ip", address))
        primary_name = hostnames[0] if hostnames else ""
        for name in hostnames:
            canonical = _canonical_host(name)
            if canonical:
                assets.append(_asset("domain", canonical))
        coverage.append(
            _coverage(
                "reverse_dns",
                address or observation.target,
                "observed" if primary_name else "observed_negative",
                summary=observation.summary,
                details={"hostnames": list(hostnames[:32])},
            )
        )
    elif kind == "network_expansion":
        network = _text(payload.get("network") or observation.target, 128)
        hosts = _strings(payload.get("hosts"))
        if network:
            assets.append(
                _asset(
                    "cidr",
                    network,
                    attributes={
                        "expanded_host_count": len(hosts),
                        "sample_hosts": list(hosts[:32]),
                        "truncated": bool(payload.get("truncated")),
                    },
                )
            )
        coverage.append(
            _coverage(
                "network_expansion",
                network or observation.target,
                "observed",
                summary=observation.summary,
                details={
                    "expanded_host_count": len(hosts),
                    "truncated": bool(payload.get("truncated")),
                },
            )
        )
    elif kind == "tls_certificate":
        host = _canonical_host(payload.get("host") or observation.target)
        port = _integer(payload.get("port"), 443) or 443
        dns_names = tuple(
            name
            for name in (_canonical_host(item) for item in payload.get("dns_names") or ())
            if name
        )
        if host:
            assets.append(_asset("domain", host))
            assets.append(
                _asset(
                    "service",
                    f"tls://{host}:{port}",
                    attributes={
                        "version": payload.get("version"),
                        "cipher": payload.get("cipher"),
                        "dns_names": list(dns_names[:64]),
                    },
                )
            )
        for name in dns_names:
            if name != host:
                assets.append(
                    _asset("domain", name, attributes={"via_tls_for": host})
                )
        certificate = payload.get("certificate")
        if isinstance(certificate, Mapping):
            serial = _text(certificate.get("serialNumber"), 160)
            cert_value = serial or hashlib.sha256(
                str(sorted(certificate.items())).encode("utf-8")
            ).hexdigest()[:32]
            assets.append(
                _asset(
                    "certificate",
                    cert_value,
                    attributes={
                        "subject": certificate.get("subject"),
                        "issuer": certificate.get("issuer"),
                        "not_before": certificate.get("notBefore"),
                        "not_after": certificate.get("notAfter"),
                        "dns_names": list(dns_names[:64]),
                    },
                )
            )
        coverage.append(
            _coverage(
                "tls",
                f"{host}:{port}" if host else observation.target,
                "observed",
                summary=observation.summary,
                details={
                    "version": payload.get("version"),
                    "dns_name_count": len(dns_names),
                },
            )
        )
    elif kind == "tcp_probe":
        host = _canonical_host(payload.get("host") or observation.target)
        port = payload.get("port")
        reachable = bool(payload.get("reachable"))
        subject = f"{host}:{port}" if host and port else (host or observation.target)
        if host and port and reachable:
            assets.append(
                _asset(
                    "service",
                    f"tcp://{host}:{port}",
                    attributes={"reachable": True, "port": port},
                )
            )
        coverage.append(
            _coverage(
                "tcp",
                subject,
                "observed" if reachable else "observed_negative",
                summary=observation.summary,
                details={"host": host, "port": port, "reachable": reachable},
            )
        )
    elif kind == "recon_nmap_xml":
        hosts = _mapping_list(payload.get("hosts"))
        for host in hosts[:128]:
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
            for item in addresses:
                address = _text(item.get("address"), 128)
                address_type = _text(item.get("type"), 32).casefold()
                if address:
                    assets.append(
                        _asset(
                            "ip" if address_type in {"ipv4", "ipv6", "ip"} else "network_address",
                            address,
                            attributes={"vendor": item.get("vendor")},
                        )
                    )
            for item in hostnames:
                name = _canonical_host(item.get("name"))
                if name:
                    assets.append(_asset("domain", name, attributes={"for_address": primary}))
            ports = _mapping_list(host.get("ports"), limit=128)
            open_ports: list[dict[str, Any]] = []
            for port in ports:
                state = port.get("state")
                state_name = (
                    _text(state.get("state"), 32).casefold()
                    if isinstance(state, Mapping)
                    else ""
                )
                if state_name != "open":
                    continue
                port_id = port.get("port")
                protocol = _text(port.get("protocol") or "tcp", 16).casefold()
                service = port.get("service") if isinstance(port.get("service"), Mapping) else {}
                if primary and isinstance(port_id, int):
                    assets.append(
                        _asset(
                            "service",
                            f"{protocol}://{primary}:{port_id}",
                            attributes={
                                "name": _text(service.get("name"), 128),
                                "product": _text(service.get("product"), 256),
                                "version": _text(service.get("version"), 256),
                            },
                        )
                    )
                open_ports.append(
                    {
                        "port": port_id,
                        "protocol": protocol,
                        "service": _text(service.get("name"), 128),
                    }
                )
            coverage.append(
                _coverage(
                    "nmap",
                    primary
                    or _text(
                        (host.get("status") or {}).get("state")
                        if isinstance(host.get("status"), Mapping)
                        else "",
                        64,
                    )
                    or "nmap_host",
                    "observed",
                    summary=observation.summary,
                    details={
                        "open_ports": open_ports[:32],
                        "open_port_count": len(open_ports),
                        "hostnames": [
                            _canonical_host(item.get("name")) for item in hostnames[:16]
                        ],
                    },
                )
            )
    return assets, coverage, signals



def normalize_osint_result(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[list[CapabilityAsset], list[CapabilityCoverage], list[CapabilitySignal]]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    if kind == "osint_entities":
        for url in _strings(payload.get("urls"), limit=256):
            canonical = _canonical_url(url)
            if canonical:
                assets.append(_asset("url", canonical))
        for domain in _strings(payload.get("domains"), limit=256):
            canonical = _canonical_host(domain)
            if canonical:
                assets.append(_asset("domain", canonical))
        for email in _strings(payload.get("emails"), limit=256):
            assets.append(_asset("email", email))
        for cve in _strings(payload.get("cves"), limit=256):
            assets.append(_asset("cve", cve.upper()))
        for digest in _strings(payload.get("sha256"), limit=256):
            assets.append(_asset("hash", digest.casefold(), attributes={"algorithm": "sha256"}))
        coverage.append(
            _coverage(
                "osint_entities",
                observation.target or _text(payload.get("source"), 512) or "source_text",
                "observed",
                summary=observation.summary,
                details={"asset_count": len(assets)},
            )
        )
    elif kind == "osint_source_profile":
        canonical_url = _canonical_url(payload.get("canonical_url") or observation.target)
        host = _canonical_host(payload.get("host"))
        if canonical_url:
            assets.append(
                _asset(
                    "url",
                    canonical_url,
                    attributes={
                        "source_id": payload.get("source_id"),
                        "query_keys": list(_strings(payload.get("query_keys"))[:64]),
                    },
                )
            )
        if host:
            assets.append(_asset("domain", host))
        coverage.append(
            _coverage(
                "osint_source",
                canonical_url or host or observation.target,
                "observed",
                summary=observation.summary,
                details={"source_id": payload.get("source_id")},
            )
        )
    elif kind == "osint_correlation":
        groups = _mapping_list(payload.get("groups"), limit=256)
        for group in groups:
            signals.append(
                _signal(
                    "osint_correlated_claim",
                    summary=observation.summary,
                    details={
                        "value": _text(group.get("value"), 512),
                        "source_count": group.get("source_count"),
                        "combined_confidence": group.get("combined_confidence"),
                    },
                    confidence=group.get("combined_confidence")
                    if isinstance(group.get("combined_confidence"), (int, float))
                    else None,
                )
            )
        coverage.append(
            _coverage(
                "osint_correlation",
                observation.target or "correlated_claims",
                "observed",
                summary=observation.summary,
                details={"group_count": len(groups)},
            )
        )
    return assets, coverage, signals


