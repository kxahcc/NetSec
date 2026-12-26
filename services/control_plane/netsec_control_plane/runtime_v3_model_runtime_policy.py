"""Resolve and freeze one Run's model bindings and execution budgets."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .runtime_v3_budget_policy import (
    apply_run_budget_policy,
    freeze_execution_budget_manifest,
)
from .runtime_v3_model_bindings import (
    apply_task_model_overrides,
    binding_effective_context_window,
    freeze_role_bindings,
    model_route_id,
    primary_model_role,
)


@dataclass(frozen=True)
class FrozenRunModelRuntime:
    model_bindings: dict[str, Any]
    execution_budget: dict[str, Any]
    primary_role: str
    context_window_tokens: int


def resolve_frozen_run_model_runtime(
    *,
    task: Any,
    request: Any,
    registered_roles: Sequence[str],
    model_status_provider: Callable[[str], Any],
    route_status_provider: Callable[[Any, str], Any] | None,
    root_instance_id: str,
    run_id: str,
    domain_role_names: Sequence[str],
) -> FrozenRunModelRuntime:
    primary_role = primary_model_role(task)
    model_bindings = freeze_role_bindings(
        model_status_provider,
        primary_role=primary_role,
        roles=registered_roles,
    )
    allowed_rows = task.metadata.get("allowed_model_routes")
    if request.model_route is not None and isinstance(allowed_rows, (list, tuple)):
        allowed_ids = {
            model_route_id(item)
            for item in allowed_rows
            if isinstance(item, Mapping)
        }
        if allowed_ids and model_route_id(request.model_route) not in allowed_ids:
            raise ValueError(
                "requested model route is outside the frozen project/session "
                "model boundary"
            )
    model_bindings = apply_task_model_overrides(
        model_bindings,
        primary_role=primary_role,
        model_route=request.model_route,
        reasoning_effort=request.reasoning_effort,
        route_status_provider=route_status_provider,
        roles=registered_roles,
        selection_source=str(
            task.metadata.get("model_selection_source") or "run_override"
        ),
    )
    execution_budget = freeze_execution_budget_manifest(
        status_provider=model_status_provider,
        primary_role=primary_role,
        roles=domain_role_names,
        run_id=run_id,
        root_instance_id=root_instance_id,
    )
    execution_budget = apply_run_budget_policy(
        execution_budget,
        (request.metadata or {}).get("run_budget_policy")
        or task.metadata.get("run_budget_policy"),
    )
    return FrozenRunModelRuntime(
        model_bindings=model_bindings,
        execution_budget=execution_budget,
        primary_role=primary_role,
        context_window_tokens=binding_effective_context_window(
            model_bindings.get("planner")
        ),
    )


__all__ = ["FrozenRunModelRuntime", "resolve_frozen_run_model_runtime"]
