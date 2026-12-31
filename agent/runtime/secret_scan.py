"""High-confidence inline credential detection for operator-provided text."""

from __future__ import annotations

import re


_INLINE_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{24,}"),
    re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}"),
    re.compile(
        r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    ),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{24,}"),
    re.compile(
        r"(?i)\b(?:api[_-]?key|access[_-]?token|secret|password)\b"
        r"\s*[:=]\s*['\"]?[A-Za-z0-9_./+=-]{24,}"
    ),
)


def contains_inline_secret(text: str) -> bool:
    """Reject obvious credentials while allowing documented placeholders."""

    sanitized = (
        str(text or "")
        .replace("${ENV:", "")
        .replace("{{", "")
        .replace("}}", "")
    )
    return any(pattern.search(sanitized) for pattern in _INLINE_SECRET_PATTERNS)


__all__ = ["contains_inline_secret"]
