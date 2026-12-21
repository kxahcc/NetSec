from __future__ import annotations

import ipaddress
import json
import re
import socket
from collections.abc import Mapping
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.providers.providers import HttpAdapter
from agent.tools.capability_pack_support import bounded_int, bounded_text
from agent.tools.capability_packs import CapabilityPack
from agent.tools.nmap_results_pack import inspect_nmap_xml


RDAP_BOOTSTRAP_URLS = {
    "domain": "https://data.iana.org/rdap/dns.json",
    "ipv4": "https://data.iana.org/rdap/ipv4.json",
    "ipv6": "https://data.iana.org/rdap/ipv6.json",
    "asn": "https://data.iana.org/rdap/asn.json",
}
RDAP_RECORD_LIMIT = 8 * 1024 * 1024
RDAP_ENTITY_LIMIT = 64
RDAP_PREFIX_LIMIT = 512
RDAP_EVENT_LIMIT = 64
RDAP_LINK_LIMIT = 64
RDAP_REDIRECT_LIMIT = 3
NMAP_PORTS_PATTERN = re.compile(r"^[0-9,:-]+$")
NMAP_TARGET_PATTERN = re.compile(r"^[A-Za-z0-9._:/\[\]-]+$")
NMAP_HOST_LIMIT = 4096
_DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$"
)


def _descriptor(
    capability_id: str,
    domains: tuple[str, ...],
    description: str,
    *,
    input_schema: Mapping[str, Any],
    scope_type: str,
    risk: str = "low",
    metadata: Mapping[str, Any] | None = None,
    provider_chain: tuple[CapabilityProviderKind, ...] = (
        CapabilityProviderKind.PYTHON_RUNTIME,
    ),
) -> CapabilityDescriptor:
    return CapabilityDescriptor(
        capability_id=capability_id,
        domains=domains,
        description=description,
        input_schema=dict(input_schema),
        scope_type=scope_type,
        effect_class=EffectClass.READ_ONLY,
        risk=risk,
        supports_cleanup=False,
        provider_chain=provider_chain,
        metadata=dict(metadata or {}),
    )


def _safe_https_registry_url(
    value: str,
    *,
    require_trailing_slash: bool = True,
    resolver: Callable[[str, int], Sequence[str]] | None = None,
) -> str:
    raw = str(value or "").strip()
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise CapabilityArgumentError("RDAP registry URL is invalid") from exc
    if parsed.scheme.casefold() != "https" or not parsed.hostname:
        raise CapabilityArgumentError("RDAP registry URL must use HTTPS")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise CapabilityArgumentError("RDAP registry URL must not include credentials or query data")
    host = parsed.hostname.casefold().rstrip(".")
    if not host:
        raise CapabilityArgumentError("RDAP registry URL host is invalid")
    host_for_url = f"[{host}]" if ":" in host else host
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if (
            "." not in host
            or host == "localhost"
            or host.endswith((".local", ".internal", ".localhost"))
        ):
            raise CapabilityArgumentError("RDAP registry URL must reference a public registry")
        resolve = resolver or _resolve_public_host_addresses
        try:
            resolved = tuple(
                str(item).strip()
                for item in resolve(host, port or 443)
                if str(item).strip()
            )
        except Exception as exc:  # noqa: BLE001 - DNS failure is fail-closed egress denial
            raise CapabilityArgumentError(
                "RDAP registry host could not be resolved to public addresses"
            ) from exc
        if not resolved:
            raise CapabilityArgumentError(
                "RDAP registry host resolved to no public addresses"
            )
        for item in resolved:
            try:
                resolved_address = ipaddress.ip_address(item)
            except ValueError as exc:
                raise CapabilityArgumentError(
                    "RDAP registry host resolved to an invalid address"
                ) from exc
            if not resolved_address.is_global:
                raise CapabilityArgumentError(
                    "RDAP registry host must resolve only to public addresses"
                )
    else:
        if not address.is_global:
            raise CapabilityArgumentError("RDAP registry URL must reference a public registry")
    if port not in {None, 443}:
        raise CapabilityArgumentError("RDAP registry URL must use HTTPS port 443")
    path = parsed.path or "/"
    if require_trailing_slash and not path.endswith("/"):
        path += "/"
    return f"https://{host_for_url}{path}"


def _resolve_public_host_addresses(host: str, port: int) -> tuple[str, ...]:
    """Resolve a registry host with the platform's ordinary DNS stack."""

    infos = socket.getaddrinfo(
        host,
        port,
        type=socket.SOCK_STREAM,
    )
    return tuple(
        dict.fromkeys(
            str(info[4][0])
            for info in infos
            if isinstance(info, tuple) and len(info) >= 5
        )
    )


def _rdap_json(
    http: HttpAdapter,
    url: str,
    *,
    timeout: float,
    resolver: Callable[[str, int], Sequence[str]] | None = None,
) -> tuple[int, Mapping[str, Any]]:
    current = url
    for _ in range(RDAP_REDIRECT_LIMIT + 1):
        response = http.request("GET", current, timeout=timeout)
        if response.status in {301, 302, 303, 307, 308}:
            location = next(
                (
                    value
                    for name, value in response.headers.items()
                    if name.casefold() == "location"
                ),
                "",
            )
            if not location:
                raise CapabilityArgumentError("RDAP redirect omitted a Location header")
            current = _safe_https_registry_url(
                urljoin(current, location),
                require_trailing_slash=False,
                resolver=resolver,
            )
            continue
        if response.body_truncated or len(response.body) > RDAP_RECORD_LIMIT:
            raise CapabilityArgumentError("RDAP response exceeded the bounded size")
        if response.status != 200:
            return response.status, {}
        try:
            decoded = json.loads(response.body.decode("utf-8", errors="strict"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CapabilityArgumentError("RDAP response was not valid JSON") from exc
        if not isinstance(decoded, Mapping):
            raise CapabilityArgumentError("RDAP response must decode to an object")
        return response.status, decoded
    raise CapabilityArgumentError("RDAP redirect limit exceeded")


def _bootstrap_base_url(
    http: HttpAdapter,
    *,
    resource_kind: str,
    query_value: str,
    timeout: float,
    resolver: Callable[[str, int], Sequence[str]] | None = None,
) -> str:
    bootstrap_key = (
        "ipv4"
        if resource_kind == "ip" and ":" not in query_value
        else "ipv6"
        if resource_kind == "ip"
        else resource_kind
    )
    bootstrap_url = RDAP_BOOTSTRAP_URLS[bootstrap_key]
    status, document = _rdap_json(
        http,
        bootstrap_url,
        timeout=timeout,
        resolver=resolver,
    )
    if status != 200:
        raise CapabilityArgumentError(f"RDAP bootstrap lookup returned HTTP {status}")
    services = document.get("services")
    if not isinstance(services, list):
        raise CapabilityArgumentError("RDAP bootstrap document is missing services")
    best_prefix = -1
    best_url = ""
    for service in services:
        if not isinstance(service, (list, tuple)) or len(service) != 2:
            continue
        patterns, urls = service
        if not isinstance(patterns, list) or not isinstance(urls, list):
            continue
        base_url = next(
            (
                _safe_https_registry_url(item, resolver=resolver)
                for item in urls
                if isinstance(item, str) and item.strip()
            ),
            "",
        )
        if not base_url:
            continue
        matched = False
        prefix = 0
        if resource_kind == "domain":
            tld = query_value.rsplit(".", 1)[-1].casefold()
            matched = any(
                isinstance(pattern, str) and pattern.strip(".").casefold() == tld
                for pattern in patterns
            )
        elif resource_kind == "ip":
            address = ipaddress.ip_address(query_value)
            for pattern in patterns:
                if not isinstance(pattern, str):
                    continue
                try:
                    network = ipaddress.ip_network(pattern, strict=False)
                except ValueError:
                    continue
                if address.version == network.version and address in network:
                    matched = True
                    prefix = max(prefix, network.prefixlen)
        elif resource_kind == "asn":
            asn_number = int(query_value[2:], 10)
            for pattern in patterns:
                if not isinstance(pattern, str) or "-" not in pattern:
                    continue
                start_raw, end_raw = pattern.split("-", 1)
                try:
                    start = int(start_raw, 10)
                    end = int(end_raw, 10)
                except ValueError:
                    continue
                if start <= asn_number <= end:
                    matched = True
                    prefix = max(prefix, 1)
        if matched and prefix > best_prefix:
            best_prefix = prefix
            best_url = base_url
    if not best_url:
        raise CapabilityArgumentError(
            f"no RDAP service is advertised for {resource_kind} target"
        )
    return best_url


def _vcard_fields(value: Any) -> tuple[list[str], list[str]]:
    if not isinstance(value, list) or len(value) < 2 or not isinstance(value[1], list):
        return [], []
    display_names: list[str] = []
    organizations: list[str] = []
    for row in value[1]:
        if not isinstance(row, list) or len(row) < 4:
            continue
        key = str(row[0] or "").casefold()
        if key not in {"fn", "org"}:
            continue
        raw = row[3]
        if isinstance(raw, list):
            text = " ".join(str(item).strip() for item in raw if str(item).strip())
        else:
            text = str(raw or "").strip()
        if text:
            target = display_names if key == "fn" else organizations
            target.append(text[:256])
    return (
        list(dict.fromkeys(display_names))[:8],
        list(dict.fromkeys(organizations))[:8],
    )


def _rdap_prefixes(document: Mapping[str, Any]) -> list[str]:
    rows = document.get("cidr0_cidrs")
    if not isinstance(rows, list):
        return []
    prefixes: list[str] = []
    for row in rows[:RDAP_PREFIX_LIMIT]:
        if not isinstance(row, Mapping):
            continue
        prefix = row.get("v4Prefix") or row.get("v6Prefix") or row.get("prefix")
        length = row.get("v4Length", row.get("v6Length", row.get("length")))
        if not isinstance(prefix, str) or not isinstance(length, int):
            continue
        try:
            network = ipaddress.ip_network(f"{prefix}/{length}", strict=False)
        except ValueError:
            continue
        prefixes.append(str(network))
    return list(dict.fromkeys(prefixes))[:RDAP_PREFIX_LIMIT]


def _summarize_rdap_record(document: Mapping[str, Any]) -> dict[str, Any]:
    entities: list[dict[str, Any]] = []
    raw_entities = document.get("entities")
    if isinstance(raw_entities, list):
        for entity in raw_entities[:RDAP_ENTITY_LIMIT]:
            if not isinstance(entity, Mapping):
                continue
            display_names, organizations = _vcard_fields(entity.get("vcardArray"))
            entities.append(
                {
                    "handle": bounded_text(entity.get("handle"), 160),
                    "roles": [
                        bounded_text(item, 64).casefold()
                        for item in entity.get("roles") or ()
                        if bounded_text(item, 64)
                    ][:16],
                    "display_names": display_names,
                    "organizations": organizations,
                }
            )
    events: list[dict[str, str]] = []
    raw_events = document.get("events")
    if isinstance(raw_events, list):
        for event in raw_events[:RDAP_EVENT_LIMIT]:
            if not isinstance(event, Mapping):
                continue
            action = bounded_text(event.get("eventAction"), 80)
            date = bounded_text(event.get("eventDate"), 80)
            if action or date:
                events.append({"action": action, "date": date})
    nameservers: list[str] = []
    raw_nameservers = document.get("nameservers")
    if isinstance(raw_nameservers, list):
        for item in raw_nameservers[:128]:
            if not isinstance(item, Mapping):
                continue
            name = bounded_text(item.get("ldhName") or item.get("unicodeName"), 512).rstrip(".").casefold()
            if name:
                nameservers.append(name)
    links: list[dict[str, str]] = []
    raw_links = document.get("links")
    if isinstance(raw_links, list):
        for link in raw_links[:RDAP_LINK_LIMIT]:
            if not isinstance(link, Mapping):
                continue
            href = bounded_text(link.get("href"), 1000)
            if href.startswith(("https://", "http://")):
                links.append(
                    {
                        "rel": bounded_text(link.get("rel"), 80),
                        "type": bounded_text(link.get("type"), 120),
                        "href": href,
                    }
                )
    statuses = [
        bounded_text(item, 80)
        for item in document.get("status") or ()
        if bounded_text(item, 80)
    ][:32]
    return {
        "handle": bounded_text(document.get("handle"), 160),
        "name": bounded_text(document.get("name") or document.get("ldhName"), 512),
        "statuses": statuses,
        "country": bounded_text(document.get("country"), 8),
        "ip_version": bounded_text(document.get("ipVersion"), 16),
        "start_address": bounded_text(document.get("startAddress"), 128),
        "end_address": bounded_text(document.get("endAddress"), 128),
        "cidrs": _rdap_prefixes(document),
        "entities": entities,
        "events": events,
        "nameservers": list(dict.fromkeys(nameservers))[:128],
        "links": links,
        "truncated": any(
            isinstance(raw, list) and len(raw) > limit
            for raw, limit in (
                (raw_entities, RDAP_ENTITY_LIMIT),
                (raw_events, RDAP_EVENT_LIMIT),
                (raw_links, RDAP_LINK_LIMIT),
            )
        ),
    }


def _normalize_rdap_target(value: Any) -> tuple[str, str]:
    raw = bounded_text(value, 512).rstrip(".")
    if not raw or any(ord(char) < 32 or char.isspace() for char in raw):
        raise CapabilityArgumentError("RDAP target is invalid")
    try:
        network = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        network = None
    if network is not None:
        address = network.network_address
        return "ip", str(address)
    canonical = raw.casefold()
    if not _DOMAIN_PATTERN.fullmatch(canonical):
        raise CapabilityArgumentError("RDAP target must be a domain name, IP address or CIDR")
    return "domain", canonical


def _normalize_asn_target(value: Any) -> tuple[str, str]:
    raw = bounded_text(value, 128).strip()
    match = re.fullmatch(r"(?:asn:)?as(\d{1,10})", raw, flags=re.IGNORECASE)
    if match is None:
        raise CapabilityArgumentError("ASN target must use asn:AS<number> syntax")
    number = int(match.group(1), 10)
    if number <= 0 or number > 4_294_967_295:
        raise CapabilityArgumentError("ASN number is outside the valid 32-bit range")
    canonical = f"AS{number}"
    return canonical, canonical[2:]


def _record_payload(
    *,
    object_type: str,
    canonical_target: str,
    bootstrap_url: str,
    registry_url: str,
    record: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "query": canonical_target,
        "object_type": object_type,
        "bootstrap_url": bootstrap_url,
        "registry_url": registry_url,
        "record": dict(record),
        "truncated": bool(record.get("truncated")),
    }


def build_recon_intel_packs(
    *,
    workspace: Path,
    http_adapter: HttpAdapter | None = None,
    process_runner=None,
    process_provider: CapabilityProviderKind = CapabilityProviderKind.NATIVE_PROCESS,
    dns_resolver: Callable[[str, int], Sequence[str]] | None = None,
) -> tuple[CapabilityPack, ...]:
    http = http_adapter or HttpAdapter()

    def rdap_lookup(
        arguments: Mapping[str, Any],
        task: Any,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del task, provider
        object_type, query = _normalize_rdap_target(arguments.get("target"))
        timeout = float(arguments.get("timeout") or 15)
        if timeout < 1 or timeout > 30:
            raise CapabilityArgumentError("timeout must be between 1 and 30 seconds")
        bootstrap_url = RDAP_BOOTSTRAP_URLS["ipv4" if object_type == "ip" and ":" not in query else "ipv6" if object_type == "ip" else object_type]
        base = _bootstrap_base_url(
            http,
            resource_kind=object_type,
            query_value=query,
            timeout=timeout,
            resolver=dns_resolver,
        )
        registry_url = urljoin(base, f"{object_type}/{quote(query, safe=':.')}")
        status, document = _rdap_json(
            http,
            registry_url,
            timeout=timeout,
            resolver=dns_resolver,
        )
        if status == 404:
            return {
                "kind": "recon_rdap_record",
                "status": "unknown",
                "target": str(arguments.get("target") or ""),
                "summary": "RDAP registry returned no record",
                "payload": {
                    "query": query,
                    "object_type": object_type,
                    "bootstrap_url": bootstrap_url,
                    "registry_url": registry_url,
                    "record": {},
                    "http_status": status,
                    "truncated": False,
                },
            }
        if status != 200:
            raise CapabilityArgumentError(f"RDAP lookup returned HTTP {status}")
        record = _summarize_rdap_record(document)
        return {
            "kind": "recon_rdap_record",
            "status": "ok",
            "target": str(arguments.get("target") or ""),
            "summary": (
                f"RDAP {object_type} record retrieved"
                + (f" for {record.get('name')}" if record.get("name") else "")
            ),
            "payload": _record_payload(
                object_type=object_type,
                canonical_target=query,
                bootstrap_url=bootstrap_url,
                registry_url=registry_url,
                record=record,
            ),
        }

    def asn_inspect(
        arguments: Mapping[str, Any],
        task: Any,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del task, provider
        asn, number = _normalize_asn_target(arguments.get("target"))
        timeout = float(arguments.get("timeout") or 15)
        if timeout < 1 or timeout > 30:
            raise CapabilityArgumentError("timeout must be between 1 and 30 seconds")
        base = _bootstrap_base_url(
            http,
            resource_kind="asn",
            query_value=asn,
            timeout=timeout,
            resolver=dns_resolver,
        )
        registry_url = urljoin(base, f"autnum/{number}")
        status, document = _rdap_json(
            http,
            registry_url,
            timeout=timeout,
            resolver=dns_resolver,
        )
        if status == 404:
            return {
                "kind": "recon_asn_record",
                "status": "unknown",
                "target": str(arguments.get("target") or ""),
                "summary": f"RDAP returned no registry record for {asn}",
                "payload": {
                    "asn": asn,
                    "query": asn,
                    "bootstrap_url": RDAP_BOOTSTRAP_URLS["asn"],
                    "registry_url": registry_url,
                    "record": {},
                    "http_status": status,
                    "truncated": False,
                },
            }
        if status != 200:
            raise CapabilityArgumentError(f"ASN RDAP lookup returned HTTP {status}")
        record = _summarize_rdap_record(document)
        return {
            "kind": "recon_asn_record",
            "status": "ok",
            "target": str(arguments.get("target") or ""),
            "summary": f"ASN {asn} registry record retrieved with {len(record.get('cidrs') or ())} prefix(es)",
            "payload": {
                **(
                    _record_payload(
                        object_type="asn",
                        canonical_target=asn,
                        bootstrap_url=RDAP_BOOTSTRAP_URLS["asn"],
                        registry_url=registry_url,
                        record=record,
                    )
                ),
                "asn": asn,
            },
        }

    def nmap_scan(
        arguments: Mapping[str, Any],
        task: Any,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del task, provider
        if process_runner is None:
            raise RuntimeError("active Nmap provider requires a process runner")
        target = bounded_text(arguments.get("target"), 256).strip()
        if not target or not NMAP_TARGET_PATTERN.fullmatch(target) or target.startswith("-"):
            raise CapabilityArgumentError("Nmap target must be a host, IP address or CIDR")
        if "/" in target:
            try:
                network = ipaddress.ip_network(target, strict=False)
            except ValueError as exc:
                raise CapabilityArgumentError("Nmap CIDR target is invalid") from exc
            if network.num_addresses > NMAP_HOST_LIMIT:
                raise CapabilityArgumentError(
                    f"Nmap CIDR target exceeds {NMAP_HOST_LIMIT} addresses"
                )
        ports = bounded_text(arguments.get("ports"), 512).strip()
        if ports and not NMAP_PORTS_PATTERN.fullmatch(ports):
            raise CapabilityArgumentError("ports must contain only digits, commas, colons and hyphens")
        service_detection = bool(arguments.get("service_detection", False))
        timeout = bounded_int(
            arguments,
            "timeout",
            default=120,
            minimum=5,
            maximum=120,
        )
        argv = [
            "nmap",
            "-oX",
            "-",
            "-n",
            "-Pn",
            "--max-rate",
            "200",
            "--max-retries",
            "1",
            "--host-timeout",
            f"{timeout}s",
        ]
        if service_detection:
            argv.extend(["-sV", "--version-light"])
        if ports:
            argv.extend(["-p", ports])
        argv.append(target)
        result = process_runner.run(argv, cwd=str(workspace))
        if int(result.exit_code) != 0:
            message = bounded_text(result.stderr or result.stdout, 600)
            raise RuntimeError(
                f"nmap exited {result.exit_code}" + (f": {message}" if message else "")
            )
        parsed = inspect_nmap_xml({"data": result.stdout}, workspace)
        payload = dict(parsed.get("payload") or {})
        payload["scan_profile"] = {
            "ports": ports,
            "service_detection": service_detection,
            "timeout_seconds": timeout,
            "bounded_profile": True,
        }
        return {
            "kind": "recon_nmap_xml",
            "status": "ok",
            "target": target,
            "summary": parsed.get("summary") or "Nmap active scan completed",
            "payload": payload,
        }

    nmap_handler = (
        {process_provider: nmap_scan} if process_runner is not None else {}
    )
    return (
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="recon-intel",
                domains=("recon", "rdap", "asn", "registry"),
                description=(
                    "RDAP and ASN registry lookups with bounded record, prefix, "
                    "entity and event extraction."
                ),
                capabilities=(
                    _descriptor(
                        "recon.rdap.lookup",
                        ("recon", "rdap", "domain", "ip"),
                        "Look up an authorized domain or IP in the public RDAP registry and return bounded registrar, status, prefix, entity and event observations.",
                        scope_type="network",
                        input_schema={
                            "target": {"type": "string", "required": True},
                            "timeout": {
                                "type": "number",
                                "required": False,
                                "minimum": 1,
                                "maximum": 30,
                            },
                        },
                    ),
                    _descriptor(
                        "recon.asn.inspect",
                        ("recon", "asn", "rdap", "registry"),
                        "Look up an explicitly authorized ASN resource and return its advertised prefixes, organization entities and registry events.",
                        scope_type="resource",
                        input_schema={
                            "target": {"type": "string", "required": True},
                            "timeout": {
                                "type": "number",
                                "required": False,
                                "minimum": 1,
                                "maximum": 30,
                            },
                        },
                    ),
                ),
            ),
            {},
            capability_handlers={
                "recon.rdap.lookup": {
                    CapabilityProviderKind.PYTHON_RUNTIME: rdap_lookup,
                },
                "recon.asn.inspect": {
                    CapabilityProviderKind.PYTHON_RUNTIME: asn_inspect,
                },
            },
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="recon-active",
                domains=("recon", "nmap", "scanner", "network"),
                description=(
                    "Fixed-profile active Nmap scan provider whose XML output is "
                    "normalized by the shared recon result path."
                ),
                capabilities=(
                    _descriptor(
                        "recon.nmap.scan",
                        ("recon", "nmap", "scanner", "network"),
                        "Run a bounded non-scripting Nmap TCP scan through the selected process environment and return normalized XML observations.",
                        scope_type="network",
                        risk="medium",
                        metadata={
                            "binary": "nmap",
                            "requires_cleanup": False,
                        },
                        provider_chain=(process_provider,),
                        input_schema={
                            "target": {"type": "string", "required": True},
                            "ports": {"type": "string", "required": False},
                            "service_detection": {
                                "type": "boolean",
                                "required": False,
                            },
                            "timeout": {
                                "type": "integer",
                                "required": False,
                                "minimum": 5,
                                "maximum": 120,
                            },
                        },
                    ),
                ),
            ),
            {},
            capability_handlers={
                "recon.nmap.scan": nmap_handler,
            },
        ),
    )


__all__ = ["build_recon_intel_packs"]
