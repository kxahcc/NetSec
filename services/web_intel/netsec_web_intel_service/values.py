"""Canonical target-value parsing shared by web intelligence and product scope."""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlsplit, urlunsplit


def canonical_host(value: Any) -> str:
    host = str(value or "").strip().casefold().rstrip(".")
    if not host or " " in host or "/" in host:
        return ""
    return host[:512]


def canonical_url(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return ""
    if not parsed.hostname:
        return ""
    host = parsed.hostname.casefold().rstrip(".")
    try:
        port = parsed.port
    except ValueError:
        return ""
    scheme = parsed.scheme.casefold() or "https"
    if port is None or (scheme == "http" and port == 80) or (
        scheme == "https" and port == 443
    ):
        netloc = host
    else:
        netloc = f"{host}:{port}"
    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def provenance_target(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        return raw[:2000]
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError:
        return ""
    if not parsed.scheme or not parsed.hostname:
        return ""
    host = parsed.hostname.casefold().rstrip(".")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default_port = 443 if parsed.scheme.casefold() == "https" else 80
    netloc = host if port in {None, default_port} else f"{host}:{port}"
    return urlunsplit(
        (parsed.scheme.casefold(), netloc, parsed.path or "/", "", "")
    )[:2000]


def is_bare_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def looks_like_truncated_ip(value: str) -> bool:
    labels = value.strip().strip(".").split(".")
    if len(labels) < 2 or len(labels) > 4:
        return False
    if not all(label.isdigit() and 0 <= int(label) <= 255 for label in labels):
        return False
    return not is_bare_ip(value)


def is_domain_name(value: str) -> bool:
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


def is_http_url(value: str) -> bool:
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError:
        return False
    return parsed.scheme in {"http", "https"} and bool(parsed.hostname)


def is_canonical_cidr(value: str) -> bool:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return "/" in value and str(network) == value.strip()


def is_asn(value: str) -> bool:
    candidate = value.strip().upper()
    if candidate.startswith("AS"):
        candidate = candidate[2:]
    return candidate.isdigit()


def normalize_domain(value: str) -> str:
    without_scheme = value.split("://", 1)[-1]
    host = without_scheme.split("/", 1)[0].split(":", 1)[0].strip().rstrip(".").lower()
    if not host:
        raise ValueError("domain cannot be empty")
    return host.encode("idna").decode("ascii")


def normalize_url(value: str) -> str:
    parsed = urlsplit(value if "://" in value else f"https://{value}")
    scheme = (parsed.scheme or "https").lower()
    host = normalize_domain(parsed.hostname or "")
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


def normalize_asn(value: str) -> str:
    stripped = value.strip().upper()
    digits = stripped[2:] if stripped.startswith("AS") else stripped
    if not digits.isdigit():
        raise ValueError(f"invalid ASN {value!r}")
    return f"AS{int(digits)}"
