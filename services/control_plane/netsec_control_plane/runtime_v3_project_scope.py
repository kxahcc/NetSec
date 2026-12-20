"""Canonical project target normalization for Runtime V3."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from netsec_web_intel_service import (
    is_asn as _is_asn,
    is_bare_ip as _is_bare_ip,
    is_canonical_cidr as _is_canonical_cidr,
    is_domain_name as _is_domain_name,
    is_http_url as _is_http_url,
    looks_like_truncated_ip as _looks_like_truncated_ip,
    normalize_asn as _normalize_asn,
    normalize_domain as _normalize_domain,
    normalize_url as _normalize_url,
)


def classify_scope_roots(
    roots: Sequence[str],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Validate and normalize root domains, URLs, CIDRs and ASNs."""

    root_domains: list[str] = []
    root_urls: list[str] = []
    cidrs: list[str] = []
    asns: list[str] = []
    for raw in roots:
        value = str(raw or "").strip()
        if not value:
            continue
        upper = value.upper()
        if "://" in value:
            root_urls.append(value)
        elif (upper.startswith("AS") and upper[2:].isdigit()) or value.isdigit():
            asns.append(value)
        elif "/" in value:
            cidrs.append(value)
        else:
            root_domains.append(value)
    problems: list[str] = []
    for value in root_urls:
        if not _is_http_url(value):
            problems.append(f"{value!r} is not a canonical http/https URL")
    for value in root_domains:
        if _looks_like_truncated_ip(value):
            problems.append(f"{value!r} looks like a truncated IP address")
        elif not _is_bare_ip(value) and not _is_domain_name(value):
            problems.append(f"{value!r} is not a canonical domain or IP address")
    for value in cidrs:
        if not _is_canonical_cidr(value):
            problems.append(f"{value!r} is not a canonical CIDR")
    for value in asns:
        if not _is_asn(value):
            problems.append(f"{value!r} is not a canonical ASN")
    if problems:
        raise ValueError("target roots are not canonical: " + " | ".join(problems))
    return (
        tuple(sorted(set(_normalize_domain(value) for value in root_domains))),
        tuple(sorted(set(_normalize_url(value) for value in root_urls))),
        tuple(sorted(set(str(ipaddress.ip_network(value, strict=False)) for value in cidrs))),
        tuple(sorted(set(_normalize_asn(value) for value in asns))),
    )


def normalize_scope_roots(roots: Sequence[str]) -> tuple[str, ...]:
    classified = classify_scope_roots(roots)
    return tuple(sorted(set(item for group in classified for item in group)))


def expand_project_scope_roots(roots: Sequence[str]) -> tuple[str, ...]:
    """Expand bare project domains to apex plus subdomain wildcard.

    Full URLs, CIDRs, explicit wildcards and host:port entries remain exact.
    Bare IP addresses also remain exact and are never widened to wildcards.
    """

    expanded: list[str] = []
    for raw in roots:
        value = str(raw or "").strip()
        if not value:
            continue
        normalized = value.rstrip(".").casefold()
        is_bare_host = (
            "://" not in normalized
            and "/" not in normalized
            and ":" not in normalized
            and not normalized.startswith("*.")
        )
        if is_bare_host:
            try:
                ipaddress.ip_address(normalized)
            except ValueError:
                expanded.extend((normalized, f"*.{normalized}"))
                continue
        expanded.append(value)
    return tuple(dict.fromkeys(expanded))

