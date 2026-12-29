from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from agent.runtime.text_safety import safe_url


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
    r"(?P<value>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"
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
_MODEL_VISIBLE_FLAG_LITERAL = re.compile(
    r"(?i)\b(?:flag|ctf|picoctf|htb)\{[^}\r\n]{1,256}\}"
)
_SECRET_ASSIGNMENT_OMISSION = re.compile(
    rf"(?i)\b[A-Za-z0-9_.-]{{0,64}}{_SECRET_KEY_FRAGMENT}[A-Za-z0-9_.-]{{0,64}}"
    r"\s*[:=]\s*[\"']?\[REDACTED\][\"']?"
)
_SECRET_CLI_OMISSION = re.compile(
    rf"(?i)--[A-Za-z0-9_-]{{0,64}}{_SECRET_KEY_FRAGMENT}[A-Za-z0-9_-]{{0,64}}"
    r"(?:\s+|=)[\"']?\[REDACTED\][\"']?"
)
_AUTH_SCHEME_OMISSION = re.compile(r"(?i)\b(?:bearer|basic)\s+\[REDACTED\]")
_EMPTY_REDACTED_WRAPPER = re.compile(r"[（(\[]\s*(?:\*{3})?\s*[)）\]]")
_LEGACY_REDACTION_LABEL = re.compile(
    r"[（(]\s*(?:敏感内容已隐去|sensitive(?: content| value) removed|"
    r"内部标识已略|internal identifier omitted|摘要已略|digest omitted|"
    r"未验证候选结果已隐去|unverified candidate omitted)\s*[)）]",
    re.IGNORECASE,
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


def is_model_flag_literal(value: Any) -> bool:
    text = str(value or "").strip()
    return bool(text and _MODEL_VISIBLE_FLAG_LITERAL.fullmatch(text))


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


def _redact_evidence_text_base(text: str, limit: int) -> str:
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
    return str(text or "")[:limit]


def redact_evidence_text(
    value: Any,
    limit: int = 1024,
    *,
    preserve_flags: bool = False,
) -> str:
    text = str(value or "")
    if not text:
        return ""
    if not preserve_flags:
        return _redact_evidence_text_base(text, limit)
    chunks: list[str] = []
    cursor = 0
    for match in _MODEL_VISIBLE_FLAG_LITERAL.finditer(text):
        if match.start() > cursor:
            segment = text[cursor : match.start()]
            chunks.append(
                _redact_evidence_text_base(
                    segment,
                    max(1024, len(segment) + 1),
                )
            )
        chunks.append(match.group(0))
        cursor = match.end()
    if cursor < len(text):
        segment = text[cursor:]
        chunks.append(
            _redact_evidence_text_base(
                segment,
                max(1024, len(segment) + 1),
            )
        )
    return "".join(chunks)[: max(0, int(limit))]


def clean_omitted_text(value: Any) -> str:
    """Remove redaction placeholders from prose while preserving readable spacing."""

    text = str(value or "")
    text = _SECRET_CLI_OMISSION.sub("", text)
    text = _SECRET_ASSIGNMENT_OMISSION.sub("", text)
    text = _AUTH_SCHEME_OMISSION.sub("", text)
    text = _LEGACY_REDACTION_LABEL.sub("", text)
    text = text.replace("[REDACTED]", "")
    text = text.replace("[encoded data omitted]", "")
    text = text.replace("[binary data omitted]", "")
    text = _EMPTY_REDACTED_WRAPPER.sub("", text)
    text = re.sub(r"[ \t]{2,}", " ", text)
    text = re.sub(r"\s+([,.;:!?，。；：！？])", r"\1", text)
    text = re.sub(r"([,;:，；：])\s*([.!?。！？])", r"\2", text)
    text = re.sub(r"\n[ \t]+", "\n", text)
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def redact_evidence_value(
    value: Any,
    *,
    key: str = "",
    max_items: int = 32,
    max_text: int = 1024,
    depth: int = 0,
    preserve_flags: bool = False,
) -> Any:
    if key and is_sensitive_key(key):
        if preserve_flags and isinstance(value, str) and is_model_flag_literal(value):
            return redact_evidence_text(
                value,
                max(max_text, len(value) + 1),
                preserve_flags=True,
            )
        return "[REDACTED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_evidence_text(
            value,
            max_text,
            preserve_flags=preserve_flags,
        )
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
                preserve_flags=preserve_flags,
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
                preserve_flags=preserve_flags,
            )
            for item in value[:max_items]
        ]
        if len(value) > max_items:
            return {"items": projected, "omitted_items": len(value) - max_items}
        return projected
    return redact_evidence_text(
        value,
        max_text,
        preserve_flags=preserve_flags,
    )


def redact_model_visible_value(value: Any, *, key: str = "") -> Any:
    """Redact credentials for live model context while preserving target flags."""

    if key and is_sensitive_key(key):
        if isinstance(value, str) and is_model_flag_literal(value):
            return redact_evidence_text(
                value,
                max(4096, len(value) + 1),
                preserve_flags=True,
            )
        return "[REDACTED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_evidence_text(
            value,
            max(4096, len(value) + 1),
            preserve_flags=True,
        )
    if isinstance(value, (bytes, bytearray)):
        return f"[BINARY:{len(value)}]"
    if isinstance(value, Mapping):
        return {
            str(child_key): redact_model_visible_value(
                child,
                key=str(child_key),
            )
            for child_key, child in value.items()
        }
    if isinstance(value, Sequence) and not isinstance(
        value, (str, bytes, bytearray)
    ):
        return [redact_model_visible_value(item) for item in value]
    return redact_evidence_text(
        str(value),
        4096,
        preserve_flags=True,
    )
