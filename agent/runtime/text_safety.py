"""Core-safe text and URL normalization helpers."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote_plus, urlsplit, urlunsplit


_SENSITIVE_QUERY_KEY_FRAGMENTS = (
    "apikey",
    "accesskey",
    "privatekey",
    "secretkey",
    "authorization",
    "password",
    "passwd",
    "credential",
    "sessionid",
    "cookie",
    "secret",
    "token",
)
_SENSITIVE_QUERY_EXACT_KEYS = frozenset(
    {"auth", "key", "sig", "signature", "session", "sid"}
)


def bounded_text(value: Any, limit: int = 512) -> str:
    return str(value or "").strip()[:limit]


def _is_sensitive_query_key(name: str) -> bool:
    decoded = unquote_plus(str(name or "")).strip()
    normalized = re.sub(r"[^a-z0-9]+", "", decoded.casefold())
    return normalized in _SENSITIVE_QUERY_EXACT_KEYS or any(
        fragment in normalized for fragment in _SENSITIVE_QUERY_KEY_FRAGMENTS
    )


def _redact_query(query: str) -> str:
    if not query:
        return ""
    parts: list[str] = []
    for part in query.split("&"):
        name, separator, _value = part.partition("=")
        if separator and _is_sensitive_query_key(name):
            parts.append(f"{name}=[REDACTED]")
        else:
            parts.append(part)
    return "&".join(parts)


def safe_url(
    value: Any,
    limit: int = 2048,
    *,
    preserve_query: bool = False,
) -> str:
    raw = bounded_text(value, limit)
    if not raw:
        return ""
    if "://" in raw:
        try:
            parsed = urlsplit(raw)
            host = parsed.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            port = f":{parsed.port}" if parsed.port else ""
            query = _redact_query(parsed.query) if preserve_query else ""
            return urlunsplit(
                (parsed.scheme, f"{host}{port}", parsed.path, query, "")
            )[:limit]
        except ValueError:
            return "[redacted-url]"
    if "@" in raw:
        prefix, _, host = raw.rpartition("@")
        if ":" in prefix and prefix.casefold() != "git":
            return f"[redacted]@{host}"[:512]
    return raw[:512]


__all__ = ["bounded_text", "safe_url"]
