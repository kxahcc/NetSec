"""Small shared utilities for the NetSec agent runtime.

These helpers exist so equivalent private helpers are not re-implemented in
every module. Each helper is intentionally behavior-explicit: callers pick the
exact normalization/truncation semantics they need, and no call site silently
changes behavior during migration.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable


def utc_now_iso() -> str:
    """Current UTC time as an ISO-8601 string (matching legacy utc_now())."""
    return datetime.now(timezone.utc).isoformat()


def safe_int(value: Any, *, default: int = 0) -> int:
    """Best-effort integer coercion; returns default on non-integer input."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def dedupe_strings(
    values: Iterable[Any],
    *,
    collapse_whitespace: bool = False,
    as_tuple: bool = False,
    none_as_string: bool = False,
) -> list[str] | tuple[str, ...]:
    """Return non-empty strings once, preserving first-seen order.

    By default each item is stripped; set collapse_whitespace=True to first
    fold all internal whitespace runs into single spaces (the historical
    proposal-guard behavior). Set none_as_string=True to preserve the legacy
    ``str(None)`` behavior instead of treating None as empty.
    """
    seen: set[str] = set()
    result: list[str] = []
    for raw in values:
        text = str(raw) if none_as_string else str(raw or "")
        if collapse_whitespace:
            text = " ".join(text.split())
        else:
            text = text.strip()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return tuple(result) if as_tuple else result


def compact_text(
    value: Any,
    *,
    limit: int,
    collapse_whitespace: bool = False,
    marker: str = " ...[truncated]",
    reserve_marker: bool = True,
) -> str:
    """Bounded text rendering with an explicit truncation marker.

    reserve_marker=True keeps the final length <= limit by reserving marker
    space; reserve_marker=False keeps the first ``limit`` chars and appends the
    marker (legacy plain/envelope behavior).
    """
    if value is None:
        return ""
    text = str(value or "")
    if collapse_whitespace:
        text = " ".join(text.split())
    if len(text) <= limit:
        return text
    if reserve_marker:
        head = text[: max(0, limit - len(marker))].rstrip()
    else:
        head = text[:limit]
    return head + marker


def compact_collapsed(value: Any, *, limit: int) -> str:
    """Whitespace-collapsed bounded text with a reserved truncation marker."""
    return compact_text(value, limit=limit, collapse_whitespace=True)


def compact_plain_lines(value: Any, *, limit: int) -> str:
    """Line-preserving bounded text with the newline-prefixed marker."""
    return compact_text(
        value,
        limit=limit,
        marker="\n...[truncated]",
        reserve_marker=False,
    )
