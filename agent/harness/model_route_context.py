"""Bounded, stable-prefix model route manifest for one AgentInstance."""

from __future__ import annotations

import json
from collections.abc import Mapping

from netsec_runtime_v3_contracts import AvailableModelRoute, TaskSpec


def model_route_manifest(task: TaskSpec) -> tuple[AvailableModelRoute, ...]:
    raw = task.metadata.get("available_model_routes")
    if not isinstance(raw, (list, tuple)):
        return ()
    routes: list[AvailableModelRoute] = []
    for item in raw[:64]:
        if not isinstance(item, Mapping):
            continue
        try:
            routes.append(AvailableModelRoute.model_validate(item))
        except ValueError:
            continue
    return tuple(routes)


def model_route_manifest_json(task: TaskSpec) -> str:
    return json.dumps(
        [item.model_dump(mode="json") for item in model_route_manifest(task)],
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


__all__ = ["model_route_manifest", "model_route_manifest_json"]
