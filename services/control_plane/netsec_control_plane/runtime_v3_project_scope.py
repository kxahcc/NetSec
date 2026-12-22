"""Canonical project target normalization for Runtime V3."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from urllib.parse import unquote, urlsplit

from agent.runtime.scope import ScopeEnvelope
from netsec_web_intel_service import (
    is_asn as _is_asn,
    is_bare_ip as _is_bare_ip,
    is_canonical_cidr as _is_canonical_cidr,
    is_domain_name as _is_domain_name,
    is_http_url as _is_http_url,
    looks_like_truncated_ip as _looks_like_truncated_ip,
    normalize_asn as _normalize_asn,
    normalize_domain as _normalize_domain,
)


def _canonical_network_root(value: str) -> str:
    if any(character.isspace() or ord(character) < 32 for character in value):
        raise ValueError("contains whitespace or control characters")
    if "\\" in value or value.startswith("/"):
        raise ValueError("must not be a filesystem path or contain backslashes")
    candidate = value if "://" in value else "//" + value
    parsed = urlsplit(candidate)
    _ = parsed.port
    if ".." in unquote(parsed.path).replace("\\", "/").split("/"):
        raise ValueError("must not contain parent path references")
    decision = ScopeEnvelope((value,)).authorize(value)
    if not decision.allowed:
        raise ValueError(decision.reason or "is not an authorized target")
    return decision.normalized_target.split("?", 1)[0].split("#", 1)[0]


def _looks_like_cidr_or_invalid_cidr(value: str) -> bool:
    if "/" not in value or "://" in value or value.startswith("*."):
        return False
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        head = value.split("/", 1)[0]
        return _is_bare_ip(head)


def classify_scope_roots(
    roots: Sequence[str],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Validate root domains/IPs, URL/schemeless endpoints, CIDRs and ASNs."""

    root_domains: list[str] = []
    root_endpoints: list[str] = []
    cidrs: list[str] = []
    asns: list[str] = []
    problems: list[str] = []
    for raw in roots:
        value = str(raw or "").strip()
        if not value:
            continue
        upper = value.upper()
        if "://" in value:
            if not _is_http_url(value):
                problems.append(f"{value!r} is not a canonical http/https URL")
            else:
                root_endpoints.append(value)
        elif (upper.startswith("AS") and upper[2:].isdigit()) or value.isdigit():
            asns.append(value)
        elif _looks_like_cidr_or_invalid_cidr(value):
            cidrs.append(value)
        elif _is_bare_ip(value):
            root_domains.append(value)
        elif value.startswith("*.") or ":" in value or "/" in value:
            root_endpoints.append(value)
        else:
            root_domains.append(value)

    normalized_domains: list[str] = []
    for value in root_domains:
        if _is_bare_ip(value):
            normalized_domains.append(str(ipaddress.ip_address(value)))
        elif _looks_like_truncated_ip(value):
            problems.append(f"{value!r} looks like a truncated IP address")
        elif not _is_domain_name(value):
            problems.append(f"{value!r} is not a canonical domain or IP address")
        else:
            normalized_domains.append(_normalize_domain(value))

    normalized_endpoints: list[str] = []
    for value in root_endpoints:
        try:
            normalized_endpoints.append(_canonical_network_root(value))
        except ValueError as exc:
            problems.append(f"{value!r} is not a canonical scope endpoint: {exc}")

    for value in cidrs:
        if not _is_canonical_cidr(value):
            problems.append(f"{value!r} is not a canonical CIDR")
    for value in asns:
        if not _is_asn(value):
            problems.append(f"{value!r} is not a canonical ASN")
    if problems:
        raise ValueError("target roots are not canonical: " + " | ".join(problems))
    return (
        tuple(sorted(set(normalized_domains))),
        tuple(sorted(set(normalized_endpoints))),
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


_RESOURCE_SCOPE_NAMESPACE = re.compile(r"^[a-z][a-z0-9+_-]*:", re.IGNORECASE)


def _looks_like_network_scope_target(value: str) -> bool:
    raw = value.strip()
    lower = raw.casefold()
    if "://" in raw:
        return lower.startswith(("http://", "https://"))
    if raw.startswith("["):
        return True
    if re.fullmatch(r"as\d+", lower):
        return True
    try:
        ipaddress.ip_network(raw, strict=False)
        return True
    except ValueError:
        pass
    if ":" not in raw:
        return True
    host, _, remainder = raw.partition(":")
    port = remainder.split("/", 1)[0]
    return bool(host and port.isdigit())


def normalize_task_resource_scope_targets(
    allowed_roots: Sequence[str],
    targets: Sequence[str],
) -> tuple[str, ...]:
    """Validate explicit task resource scopes without confusing them with network scope.

    Resource namespaces (``aws:account:...``, ``supply:org/repo``, ``s3://bucket``)
    are operator-declared task scope and are frozen into the Run. Network-shaped
    values remain validated against the project's authorized roots for backward
    compatibility with existing task contracts.
    """

    requested = tuple(
        str(item or "").strip()
        for item in targets
        if str(item or "").strip()
    )
    if not requested:
        return ()
    network_envelope = ScopeEnvelope(expand_project_scope_roots(tuple(allowed_roots)))
    normalized: list[str] = []
    for value in requested:
        if _looks_like_network_scope_target(value):
            decision = network_envelope.authorize(value)
            if not decision.allowed:
                raise ValueError(f"requested target is outside project scope: {value}")
            normalized.append(decision.normalized_target)
            continue
        _namespace, separator, remainder = value.partition(":")
        if (
            not separator
            or not remainder.strip("/")
            or len(value) > 1024
            or not _RESOURCE_SCOPE_NAMESPACE.match(value)
            or any(char.isspace() or ord(char) < 32 for char in value)
        ):
            raise ValueError(f"resource scope target is invalid: {value}")
        normalized.append(value.rstrip("/"))
    return tuple(dict.fromkeys(normalized))

