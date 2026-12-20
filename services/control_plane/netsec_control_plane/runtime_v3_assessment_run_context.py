"""Freeze coverage rubric metadata for a WorkItem-backed Runtime Run."""

from __future__ import annotations

from typing import Any

from .runtime_v3_assessment_registry import coverage_blueprint
from .runtime_v3_product_models import ProjectReadModel


def coverage_run_metadata(
    *,
    coverage_blueprint_refs: tuple[str, ...],
    read_model: ProjectReadModel,
) -> dict[str, Any]:
    rubric: list[dict[str, Any]] = []
    completed: set[str] = set()
    covered_states = {"observed", "observed_negative"}
    for ref in coverage_blueprint_refs:
        blueprint = coverage_blueprint(ref)
        for dimension in blueprint.dimensions:
            rubric.append(
                {
                    "dimension_id": dimension.dimension_id,
                    "coverage_surfaces": list(dimension.coverage_surfaces),
                    "result_kinds": list(dimension.result_kinds),
                    "required": dimension.required,
                }
            )
            if any(
                str(record.surface) in set(dimension.coverage_surfaces)
                and str(record.state) in covered_states
                for record in read_model.coverage
            ):
                completed.add(dimension.dimension_id)
    return {
        "coverage_blueprint_refs": list(coverage_blueprint_refs),
        "coverage_rubric": rubric,
        "coverage_completed_dimensions": sorted(completed),
    }


__all__ = ["coverage_run_metadata"]
