"""Generic projection of frozen coverage rubrics and dynamic gaps for a Run."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import CoverageRubricItem, Observation, TaskSpec


def _bounded_strings(value: Any, *, limit: int, text_limit: int = 160) -> tuple[str, ...]:
    if isinstance(value, str):
        rows: Sequence[Any] = (value,)
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        rows = value
    else:
        rows = ()
    return tuple(
        dict.fromkeys(
            str(item).strip()[:text_limit]
            for item in rows[: max(1, int(limit))]
            if str(item).strip()
        )
    )


def coverage_blueprint_refs(task: TaskSpec) -> tuple[str, ...]:
    return _bounded_strings(
        task.metadata.get("coverage_blueprint_refs"),
        limit=16,
    )


def coverage_rubric_items(task: TaskSpec) -> tuple[CoverageRubricItem, ...]:
    raw = task.metadata.get("coverage_rubric")
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        return ()
    items: list[CoverageRubricItem] = []
    for row in raw[:32]:
        if not isinstance(row, Mapping):
            continue
        dimension_id = str(row.get("dimension_id") or "").strip()[:120]
        if not dimension_id:
            continue
        items.append(
            CoverageRubricItem(
                dimension_id=dimension_id,
                coverage_surfaces=_bounded_strings(
                    row.get("coverage_surfaces"),
                    limit=16,
                    text_limit=80,
                ),
                result_kinds=_bounded_strings(
                    row.get("result_kinds"),
                    limit=32,
                    text_limit=120,
                ),
                required=bool(row.get("required", True)),
            )
        )
    return tuple(items)


def coverage_gap_dimensions(
    task: TaskSpec,
    observations: Sequence[Observation],
) -> tuple[str, ...]:
    rubric = coverage_rubric_items(task)
    if not rubric:
        return ()
    completed = set(
        _bounded_strings(
            task.metadata.get("coverage_completed_dimensions"),
            limit=64,
        )
    )
    observed_kinds = {
        str(item.kind)
        for item in observations
        if str(item.kind)
        and str(item.status or "ok") in {"ok", "partial"}
    }
    return tuple(
        item.dimension_id
        for item in rubric
        if item.required
        and item.dimension_id not in completed
        and not (set(item.result_kinds) & observed_kinds)
    )


__all__ = [
    "coverage_blueprint_refs",
    "coverage_gap_dimensions",
    "coverage_rubric_items",
]
