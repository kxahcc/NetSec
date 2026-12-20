"""Canonical project target normalization for Runtime V3."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from urllib.parse import urlsplit


def _is_bare_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _looks_like_truncated_ip(value: str) -> bool:
    labels = value.strip().strip(".").split(".")
    if len(labels) < 2 or len(labels) > 4:
        return False
    if not all(label.isdigit() and 0 <= int(label) <= 255 for label in labels):
        return False
    return not _is_bare_ip(value)


def _is_domain_name(value: str) -> bool:
    candidate = value.strip().rstrip(".").lower()
    if not candidate or len(candidate) > 253:
        return False
    labels = candidate.split(".")
    if len(labels) < 2 or all(label.isdigit() for label in labels):
        return False
    if not labels[-1].isalpha() or len(labels[-1]) < 2:
        return False
    return all(
        label
        and len(label) <= 63
        and label[0] != "-"
        and label[-1] != "-"
        and all(char.isalnum() or char == "-" for char in label)
        for label in labels
    )


def _is_http_url(value: str) -> bool:
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError:
        return False
    return parsed.scheme in {"http", "https"} and bool(parsed.hostname)


def _is_canonical_cidr(value: str) -> bool:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return "/" in value and str(network) == value.strip()


def _is_asn(value: str) -> bool:
    candidate = value.strip().upper()
    if candidate.startswith("AS"):
        candidate = candidate[2:]
    return candidate.isdigit()


def _normalize_domain(value: str) -> str:
    without_scheme = value.split("://", 1)[-1]
    host = without_scheme.split("/", 1)[0].split(":", 1)[0].strip().rstrip(".").lower()
    if not host:
        raise ValueError("domain cannot be empty")
    return host.encode("idna").decode("ascii")


def _normalize_url(value: str) -> str:
    parsed = urlsplit(value if "://" in value else f"https://{value}")
    scheme = (parsed.scheme or "https").lower()
    host = _normalize_domain(parsed.hostname or "")
    port = parsed.port
    netloc = host
    if port and not (
        (scheme == "http" and port == 80)
        or (scheme == "https" and port == 443)
    ):
        netloc = f"{host}:{port}"
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{scheme}://{netloc}{path}{query}"


def _normalize_asn(value: str) -> str:
    stripped = value.strip().upper()
    digits = stripped[2:] if stripped.startswith("AS") else stripped
    if not digits.isdigit():
        raise ValueError(f"invalid ASN {value!r}")
    return f"AS{int(digits)}"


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

