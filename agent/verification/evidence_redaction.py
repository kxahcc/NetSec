from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from agent.tools.capability_pack_support import bounded_text, safe_url


_SECRET_KEY_FRAGMENT = (
    r"(?:api[_-]?key|access[_-]?key|private[_-]?key|secret[_-]?key|"
    r"authorization|cookie|password|passwd|secret|token|credentials?)"
)
_URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_TRAILING_URL_PUNCTUATION = ".,;:!?)]}"
_QUOTED_SECRET_ASSIGNMENT = re.compile(
    rf"(?i)(?P<prefix>"
    rf"(?:\"[^\"\r\n]{{0,64}}{_SECRET_KEY_FRAGMENT}[^\"\r\n]{{0,64}}\"|"
    rf"'[^'\r\n]{{0,64}}{_SECRET_KEY_FRAGMENT}[^'\r\n]{{0,64}}')"
    r"\s*[:=]\s*)"
    r"(?P<value>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\s,;}]+)"
)
_ESCAPED_QUOTED_SECRET_ASSIGNMENT = re.compile(
    rf"(?i)(?P<prefix>\\\"(?:[^\"\\\r\n]|\\.){{0,64}}"
    rf"{_SECRET_KEY_FRAGMENT}"
    r"(?:[^\"\\\r\n]|\\.){0,64}\\\"\s*[:=]\s*\\?\")"
    r"(?P<value>(?:\\.|[^\"\\])*?)"
    r"(?P<suffix>\\?\")"
)
_SECRET_ASSIGNMENT = re.compile(
    rf"(?i)(?P<name>(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{{0,64}}"
    rf"{_SECRET_KEY_FRAGMENT}[A-Za-z0-9_.-]{{0,64}})"
    r"(?P<separator>\s*[:=]\s*)"
    r"(?P<value>(?:(?:bearer|basic)\s+)?[^\s,;&]+)"
)
_SECRET_CLI_FLAG = re.compile(
    rf"(?i)(?P<name>--[A-Za-z0-9_-]{{0,64}}"
    rf"{_SECRET_KEY_FRAGMENT}[A-Za-z0-9_-]{{0,64}})"
    r"(?P<separator>\s+|=)"
    r"(?P<value>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\s,;]+)"
)
_AUTH_SCHEME = re.compile(
    r"(?i)\b(?P<scheme>bearer|basic)\s+(?P<token>[A-Za-z0-9._~+/\-=]+)"
)
_SECRET_VALUE_PATTERNS = (
    re.compile(r"(?<![A-Za-z0-9])(?:sk|pk|rk)-[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{12,}"),
    re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}"),
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?"
        r"-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        re.DOTALL,
    ),
)
_SENSITIVE_KEY_PARTS = (
    "apikey",
    "accesskey",
    "privatekey",
    "secretkey",
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "credential",
)


def is_sensitive_key(value: Any) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "", str(value or "").casefold())
    return any(part in normalized for part in _SENSITIVE_KEY_PARTS)


def _redact_url(match: re.Match[str]) -> str:
    raw = match.group(0)
    trailing = ""
    while raw and raw[-1] in _TRAILING_URL_PUNCTUATION:
        trailing = raw[-1] + trailing
        raw = raw[:-1]
    return safe_url(raw, preserve_query=True) + trailing


def _quoted_replacement(match: re.Match[str]) -> str:
    value = match.group("value")
    if value.startswith('"'):
        replacement = '"[REDACTED]"'
    elif value.startswith("'"):
        replacement = "'[REDACTED]'"
    else:
        replacement = "[REDACTED]"
    return match.group("prefix") + replacement


def redact_evidence_text(value: Any, limit: int = 1024) -> str:
    text = str(value or "")
    if not text:
        return ""
    text = _URL_PATTERN.sub(_redact_url, text)
    text = _QUOTED_SECRET_ASSIGNMENT.sub(_quoted_replacement, text)
    text = _ESCAPED_QUOTED_SECRET_ASSIGNMENT.sub(
        lambda match: (
            f"{match.group('prefix')}[REDACTED]{match.group('suffix')}"
        ),
        text,
    )
    text = _SECRET_ASSIGNMENT.sub(
        lambda match: (
            f"{match.group('name')}{match.group('separator')}[REDACTED]"
        ),
        text,
    )
    text = _SECRET_CLI_FLAG.sub(
        lambda match: (
            f"{match.group('name')}{match.group('separator')}[REDACTED]"
        ),
        text,
    )
    text = _AUTH_SCHEME.sub(
        lambda match: f"{match.group('scheme')} [REDACTED]",
        text,
    )
    for pattern in _SECRET_VALUE_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return bounded_text(text, limit)


def redact_evidence_value(
    value: Any,
    *,
    key: str = "",
    max_items: int = 32,
    max_text: int = 1024,
    depth: int = 0,
) -> Any:
    if key and is_sensitive_key(key):
        return "[REDACTED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_evidence_text(value, max_text)
    if isinstance(value, Mapping):
        if depth >= 4:
            return {"truncated": True, "field_count": len(value)}
        result: dict[str, Any] = {}
        keys = sorted(str(item) for item in value)
        for child_key in keys[:max_items]:
            child = value.get(child_key)
            if child is None and child_key not in value:
                matches = [raw for raw in value if str(raw) == child_key]
                child = value[matches[0]] if matches else None
            result[child_key] = redact_evidence_value(
                child,
                key=child_key,
                max_items=max_items,
                max_text=max_text,
                depth=depth + 1,
            )
        if len(keys) > max_items:
            result["_omitted_fields"] = len(keys) - max_items
        return result
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        projected = [
            redact_evidence_value(
                item,
                max_items=max_items,
                max_text=max_text,
                depth=depth + 1,
            )
            for item in value[:max_items]
        ]
        if len(value) > max_items:
            return {"items": projected, "omitted_items": len(value) - max_items}
        return projected
    return redact_evidence_text(value, max_text)
