"""Project-level projection of explicit capability-result relationships."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from .runtime_v3_assessment_models import (
    ProjectRelationProjection,
    ProjectRelationRecord,
)
from .runtime_v3_product_utils import canonical_sha256, stable_id
from .runtime_v3_project_read_model import canonical_asset_key


def build_project_relations(
    project_id: str,
    capability_results: Sequence[Any],
) -> tuple[ProjectRelationRecord, ...]:
    del project_id
    merged: dict[str, ProjectRelationRecord] = {}
    for result in capability_results:
        observed_at = result.observed_at
        for relation in getattr(result, "relations", ()) or ():
            source_key = canonical_asset_key(
                relation.source_type,
                relation.source_value,
            )
            target_key = canonical_asset_key(
                relation.target_type,
                relation.target_value,
            )
            relation_key = stable_id(
                "rel",
                [relation.relation_type, source_key, target_key],
            )
            availability = (
                "partial" if bool(getattr(result, "truncated", False)) else "observed"
            )
            existing = merged.get(relation_key)
            if existing is None:
                merged[relation_key] = ProjectRelationRecord(
                    relation_key=relation_key,
                    relation_type=relation.relation_type,
                    source_asset_key=source_key,
                    source_type=relation.source_type,
                    source_value=relation.source_value,
                    target_asset_key=target_key,
                    target_type=relation.target_type,
                    target_value=relation.target_value,
                    attributes=dict(relation.attributes),
                    confidence=relation.confidence,
                    run_ids=(str(result.run_id),) if result.run_id else (),
                    observation_ids=(
                        (str(result.observation_id),)
                        if result.observation_id
                        else ()
                    ),
                    evidence_ids=tuple(str(item) for item in result.evidence_ids),
                    capabilities=(
                        (str(result.capability_id),)
                        if result.capability_id
                        else ()
                    ),
                    result_kinds=(
                        (str(result.result_kind),)
                        if result.result_kind
                        else ()
                    ),
                    first_seen_at=observed_at,
                    last_seen_at=observed_at,
                    availability=availability,
                )
                continue
            confidence = (
                relation.confidence
                if relation.confidence is not None
                and (
                    existing.confidence is None
                    or relation.confidence >= existing.confidence
                )
                else existing.confidence
            )
            merged[relation_key] = existing.model_copy(
                update={
                    "attributes": {**existing.attributes, **relation.attributes},
                    "confidence": confidence,
                    "run_ids": tuple(
                        sorted(
                            {
                                *existing.run_ids,
                                *([str(result.run_id)] if result.run_id else []),
                            }
                        )
                    ),
                    "observation_ids": tuple(
                        sorted(
                            {
                                *existing.observation_ids,
                                *(
                                    [str(result.observation_id)]
                                    if result.observation_id
                                    else []
                                ),
                            }
                        )
                    ),
                    "evidence_ids": tuple(
                        sorted(
                            {
                                *existing.evidence_ids,
                                *[
                                    str(item)
                                    for item in result.evidence_ids
                                ],
                            }
                        )
                    ),
                    "capabilities": tuple(
                        sorted(
                            {
                                *existing.capabilities,
                                *(
                                    [str(result.capability_id)]
                                    if result.capability_id
                                    else []
                                ),
                            }
                        )
                    ),
                    "result_kinds": tuple(
                        sorted(
                            {
                                *existing.result_kinds,
                                *(
                                    [str(result.result_kind)]
                                    if result.result_kind
                                    else []
                                ),
                            }
                        )
                    ),
                    "first_seen_at": min(existing.first_seen_at, observed_at),
                    "last_seen_at": max(existing.last_seen_at, observed_at),
                    "availability": (
                        "partial"
                        if existing.availability == "partial"
                        or availability == "partial"
                        else "observed"
                    ),
                }
            )
    return tuple(
        merged[key]
        for key in sorted(
            merged,
            key=lambda item: (
                merged[item].relation_type,
                merged[item].source_asset_key,
                merged[item].target_asset_key,
            ),
        )
    )


def build_project_relation_projection(
    project_id: str,
    capability_results: Sequence[Any],
    *,
    relation_type: str = "",
    offset: int = 0,
    limit: int = 200,
) -> ProjectRelationProjection:
    records = build_project_relations(project_id, capability_results)
    if relation_type:
        records = tuple(
            item for item in records if item.relation_type == relation_type
        )
    total = len(records)
    start = max(0, int(offset))
    size = max(1, min(int(limit), 500))
    page = records[start : start + size]
    projection_sha = canonical_sha256(
        {
            "project_id": project_id,
            "relation_type": relation_type,
            "relations": [
                {
                    "relation_key": item.relation_key,
                    "availability": item.availability,
                    "first_seen_at": item.first_seen_at,
                    "last_seen_at": item.last_seen_at,
                    "run_ids": item.run_ids,
                    "evidence_ids": item.evidence_ids,
                }
                for item in records
            ],
        }
    )
    return ProjectRelationProjection(
        project_id=project_id,
        relations=page,
        total=total,
        offset=start,
        limit=size,
        truncated=start + len(page) < total,
        projection_sha256=projection_sha,
    )


__all__ = [
    "build_project_relation_projection",
    "build_project_relations",
]
