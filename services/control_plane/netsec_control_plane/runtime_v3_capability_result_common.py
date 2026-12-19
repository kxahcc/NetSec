"""Shared helpers for structured capability-result normalization."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .runtime_v3_capability_result_models import (
    CapabilityAsset,
    CapabilityCoverage,
    CapabilitySignal,
)


def _text(value: Any, limit: int = 512) -> str:
    return str(value or "").strip()[:limit]


def _canonical_host(value: Any) -> str:
    host = str(value or "").strip().casefold().rstrip(".")
    if not host or " " in host or "/" in host:
        return ""
    return host[:512]


def _canonical_url(value: Any) -> str:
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


def _provenance_target(value: Any) -> str:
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


def _asset(
    asset_type: str,
    value: Any,
    *,
    attributes: Mapping[str, Any] | None = None,
    confidence: float | None = None,
) -> CapabilityAsset:
    return CapabilityAsset(
        asset_type=asset_type,
        value=str(value).strip()[:2000],
        attributes=dict(attributes or {}),
        confidence=confidence,
    )


def _coverage(
    surface: str,
    subject: Any,
    state: str,
    *,
    summary: str = "",
    details: Mapping[str, Any] | None = None,
) -> CapabilityCoverage:
    return CapabilityCoverage(
        surface=surface[:100],
        subject=str(subject or surface).strip()[:2000] or surface,
        state=state,  # type: ignore[arg-type]
        summary=str(summary or "")[:2000],
        details=dict(details or {}),
    )


def _signal(
    signal_type: str,
    *,
    summary: str = "",
    details: Mapping[str, Any] | None = None,
    confidence: float | None = None,
) -> CapabilitySignal:
    return CapabilitySignal(
        signal_type=signal_type[:120],
        summary=str(summary or "")[:2000],
        details=dict(details or {}),
        confidence=confidence,
    )


def _mapping_list(value: Any, *, limit: int = 256) -> list[Mapping[str, Any]]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        return []
    return [item for item in value[:limit] if isinstance(item, Mapping)]


def _strings(value: Any, *, limit: int = 256) -> tuple[str, ...]:
    if isinstance(value, str):
        values: Iterable[Any] = (value,)
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        values = value
    else:
        values = ()
    cleaned = tuple(
        dict.fromkeys(str(item).strip()[:1000] for item in values if str(item).strip())
    )
    return cleaned[:limit]


def _integer(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


