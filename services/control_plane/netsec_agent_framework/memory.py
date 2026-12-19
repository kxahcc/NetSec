from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any


MEMORY_FACT_LIMIT = 64
MEMORY_FACT_TEXT_LIMIT = 600
MEMORY_FACT_SOURCE_LIMIT = 8


def _bounded_text(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: limit - 3].rstrip() + "..."


def normalize_memory_fact(value: Any) -> dict[str, Any] | None:
    """Normalize one durable cross-node fact without accepting a transcript."""

    if not isinstance(value, Mapping):
        return None
    fact_id = _bounded_text(value.get("fact_id"), 160)
    fact = _bounded_text(value.get("fact"), MEMORY_FACT_TEXT_LIMIT)
    if not fact_id or not fact:
        return None
    source_refs = tuple(
        dict.fromkeys(
            _bounded_text(item, 200)
            for item in value.get("source_refs") or ()
            if _bounded_text(item, 200)
        )
    )[:MEMORY_FACT_SOURCE_LIMIT]
    return {
        "fact_id": fact_id,
        "fact": fact,
        "source_refs": list(source_refs),
        "scope": _bounded_text(value.get("scope") or "mission", 80),
        "updated_at": _bounded_text(value.get("updated_at"), 80),
    }


def merge_memory_facts(*groups: Iterable[Any]) -> list[dict[str, Any]]:
    """Merge durable facts by id, letting a later update replace an older row."""

    merged: dict[str, dict[str, Any]] = {}
    for group in groups:
        for value in group or ():
            normalized = normalize_memory_fact(value)
            if normalized is None:
                continue
            fact_id = normalized["fact_id"]
            merged.pop(fact_id, None)
            merged[fact_id] = normalized
    return list(merged.values())[:MEMORY_FACT_LIMIT]
