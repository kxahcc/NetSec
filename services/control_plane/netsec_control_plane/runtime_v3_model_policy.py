"""Resolve model/session/project boundaries into one frozen Run configuration."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from agent.providers.llm.reasoning import normalize_reasoning_effort
from .model_provider_catalog import model_provider_capability
from .model_provider_types import ModelProviderRoute
from .runtime_v3_model_bindings import freeze_model_binding, model_route_id
from .runtime_v3_memory_policy import validate_memory_execution_defaults
from .runtime_v3_product_models import ProjectConfigSnapshot, ProjectModelPolicy
from .runtime_v3_resource_inventory import ResourceInventory
from .runtime_v3_work_session_models import WorkSessionExecutionDefaults


def _route_identity(route: ModelProviderRoute) -> tuple[str, str, str, str, str, str]:
    return (
        route.provider.strip(),
        (route.backend or "auto").strip() or "auto",
        route.model.strip(),
        (route.base_url or "").strip(),
        (route.api_path or "").strip(),
        (route.auth_env or "").strip(),
    )


def _configured_routes(model_store: Any) -> tuple[ModelProviderRoute, ...]:
    if model_store is None:
        return ()
    available: list[ModelProviderRoute] = []
    for route in model_store.list_configured_routes():
        try:
            status = model_store.get_route_status(route, "main_agent")
        except (KeyError, ValueError):
            continue
        if bool(getattr(status, "configured", False)):
            available.append(route)
    return tuple(available)


def _selection_ids(selection: Any, global_ids: tuple[str, ...]) -> set[str]:
    mode = getattr(getattr(selection, "mode", ""), "value", getattr(selection, "mode", ""))
    if mode == "none" or mode == "none":
        return set()
    if mode == "all_installed":
        return set(global_ids)
    return set(selection.ids) & set(global_ids)


def validate_work_session_execution_defaults(
    defaults: WorkSessionExecutionDefaults,
    *,
    project_config: ProjectConfigSnapshot,
    inventory: ResourceInventory,
    model_store: Any | None,
) -> None:
    validate_memory_execution_defaults(
        defaults.memory_policy,
        project_config=project_config,
    )
    configured = _configured_routes(model_store)
    if defaults.allowed_model_routes and model_store is None:
        raise ValueError("model configuration catalog is unavailable")
    configured_by_id = {_route_identity(route): route for route in configured}
    project_allowed = (
        tuple(project_config.model_policy.allowed_model_routes)
        if project_config.model_policy.allowed_model_routes
        else configured
    )
    project_model_ids = {_route_identity(route) for route in project_allowed}
    if defaults.allowed_model_routes:
        outside = [
            route
            for route in defaults.allowed_model_routes
            if _route_identity(route) not in project_model_ids
            or _route_identity(route) not in configured_by_id
        ]
        if outside:
            raise ValueError(
                "session allowed_model_routes must stay inside the configured "
                "project model boundary"
            )
        session_model_ids = {
            _route_identity(route) for route in defaults.allowed_model_routes
        }
    else:
        session_model_ids = project_model_ids
    if defaults.model_route is not None and _route_identity(defaults.model_route) not in session_model_ids:
        raise ValueError(
            "session model_route must stay inside the session/project model boundary"
        )
    if (
        defaults.allowed_model_routes
        and defaults.model_route is None
        and project_config.model_policy.default_model_route is not None
        and _route_identity(project_config.model_policy.default_model_route)
        not in session_model_ids
    ):
        raise ValueError(
            "session allowed_model_routes excludes the project default route; "
            "set an explicit session model_route"
        )

    project_environments = _selection_ids(
        project_config.resource_policy.environment_profiles,
        inventory.environment_profiles,
    )
    if defaults.allowed_environment_profiles:
        if not set(defaults.allowed_environment_profiles) <= project_environments:
            raise ValueError(
                "session allowed_environment_profiles must stay inside the "
                "project environment boundary"
            )
        session_environments = set(defaults.allowed_environment_profiles)
    else:
        session_environments = project_environments
    if defaults.environment_profile and defaults.environment_profile not in session_environments:
        raise ValueError(
            "session environment_profile must stay inside the project boundary"
        )

    project_packs = _selection_ids(
        project_config.resource_policy.capability_packs,
        inventory.capability_packs,
    )
    if defaults.allowed_capability_packs:
        if not set(defaults.allowed_capability_packs) <= project_packs:
            raise ValueError(
                "session allowed_capability_packs must stay inside the project "
                "capability-pack boundary"
            )
        session_packs = set(defaults.allowed_capability_packs)
    else:
        session_packs = project_packs
    if not set(defaults.capability_packs) <= session_packs:
        raise ValueError(
            "session capability_packs must stay inside the session/project boundary"
        )
    if defaults.environment_profile:
        environment_packs = inventory.allowed_packs_for_environment(
            defaults.environment_profile
        )
        if environment_packs is not None and not set(defaults.capability_packs) <= set(environment_packs):
            raise ValueError(
                "session capability_packs are not allowed by the selected "
                "execution environment"
            )

    policy = _effective_budget_policy(
        project_config.model_policy,
        defaults,
    )
    for session_value, project_value, field in (
        (
            defaults.max_cost_usd,
            project_config.model_policy.max_cost_usd,
            "max_cost_usd",
        ),
        (
            defaults.max_uncached_tokens,
            project_config.model_policy.max_uncached_tokens,
            "max_uncached_tokens",
        ),
        (
            defaults.max_tool_calls,
            project_config.model_policy.max_tool_calls,
            "max_tool_calls",
        ),
    ):
        if (
            session_value is not None
            and project_value is not None
            and session_value > project_value
        ):
            raise ValueError(
                f"session {field} exceeds the project budget ceiling"
            )
    if model_store is not None:
        status = model_store.get_status()
        for value, global_value, field in (
            (policy.max_cost_usd, status.global_cost_budget_usd, "max_cost_usd"),
            (
                policy.max_uncached_tokens,
                status.global_uncached_token_budget,
                "max_uncached_tokens",
            ),
            (
                policy.max_tool_calls,
                status.global_tool_call_budget,
                "max_tool_calls",
            ),
        ):
            if value is not None and global_value and value > global_value:
                raise ValueError(
                    f"{field} exceeds the global budget ceiling"
                )


def _effective_budget_policy(
    project_policy: ProjectModelPolicy,
    session: WorkSessionExecutionDefaults | None,
) -> ProjectModelPolicy:
    if session is None:
        return project_policy

    def tighten(project: int | float | None, session_value: int | float | None):
        values = [value for value in (project, session_value) if value is not None]
        return min(values) if values else None

    return project_policy.model_copy(
        update={
            "allowed_model_routes": (
                session.allowed_model_routes
                or project_policy.allowed_model_routes
            ),
            "max_cost_usd": tighten(
                project_policy.max_cost_usd,
                session.max_cost_usd,
            ),
            "max_uncached_tokens": tighten(
                project_policy.max_uncached_tokens,
                session.max_uncached_tokens,
            ),
            "max_tool_calls": tighten(
                project_policy.max_tool_calls,
                session.max_tool_calls,
            ),
        }
    )


@dataclass(frozen=True)
class ResolvedRunModelPolicy:
    model_route: ModelProviderRoute | None
    reasoning_effort: str
    selection_source: str
    reasoning_source: str
    allowed_model_routes: tuple[ModelProviderRoute, ...]
    allowed_model_bindings: dict[str, dict[str, Any]]
    available_models: tuple[dict[str, Any], ...]
    max_cost_usd: float | None
    max_uncached_tokens: int | None
    max_tool_calls: int | None
    budget_sources: dict[str, str]


def resolve_run_model_policy(
    *,
    project_config: ProjectConfigSnapshot,
    model_store: Any | None,
    requested_model_route: ModelProviderRoute | None = None,
    requested_reasoning_effort: str = "",
    session_defaults: WorkSessionExecutionDefaults | None = None,
    requested_max_cost_usd: float | None = None,
    requested_max_uncached_tokens: int | None = None,
    requested_max_tool_calls: int | None = None,
) -> ResolvedRunModelPolicy:
    configured = _configured_routes(model_store)
    configured_by_id = {_route_identity(route): route for route in configured}
    project_allowed = (
        tuple(project_config.model_policy.allowed_model_routes)
        if project_config.model_policy.allowed_model_routes
        else configured
    )
    project_ids = {_route_identity(route) for route in project_allowed}
    if session_defaults is not None and session_defaults.allowed_model_routes:
        session_allowed = tuple(
            route
            for route in session_defaults.allowed_model_routes
            if _route_identity(route) in project_ids
        )
        if len(session_allowed) != len(session_defaults.allowed_model_routes):
            raise ValueError(
                "session allowed_model_routes exceeds the project model boundary"
            )
    else:
        session_allowed = project_allowed
    effective_ids = {_route_identity(route) for route in session_allowed}
    effective_routes = tuple(
        configured_by_id[identity]
        for identity in sorted(effective_ids)
        if identity in configured_by_id
    )

    selected_route: ModelProviderRoute | None = None
    selection_source = "role_default"
    candidates: tuple[tuple[str, ModelProviderRoute | None], ...] = (
        ("run_override", requested_model_route),
        (
            "session_default",
            session_defaults.model_route if session_defaults is not None else None,
        ),
        ("project_default", project_config.model_policy.default_model_route),
    )
    for source, candidate in candidates:
        if candidate is None:
            continue
        canonical = configured_by_id.get(_route_identity(candidate))
        if canonical is None or _route_identity(canonical) not in effective_ids:
            raise ValueError(
                f"{source} model route is outside the configured project/session boundary"
            )
        selected_route = canonical
        selection_source = source
        break
    if (
        selected_route is None
        and effective_routes
        and (
            project_config.model_policy.allowed_model_routes
            or (
                session_defaults is not None
                and session_defaults.allowed_model_routes
            )
        )
    ):
        raise ValueError(
            "model allowlist requires a configured default model route"
        )

    reasoning_value = ""
    reasoning_source = "role_default"
    for source, candidate in (
        ("run_override", requested_reasoning_effort),
        (
            "session_default",
            session_defaults.reasoning_effort if session_defaults is not None else "",
        ),
        ("project_default", project_config.model_policy.default_reasoning_effort),
    ):
        normalized = normalize_reasoning_effort(str(candidate or ""))
        if normalized:
            reasoning_value = normalized
            reasoning_source = source
            break

    allowed_bindings: dict[str, dict[str, Any]] = {}
    available_models: list[dict[str, Any]] = []
    if model_store is not None:
        for route in effective_routes:
            status = model_store.get_route_status(route, "main_agent")
            if not bool(getattr(status, "configured", False)):
                continue
            route_id = model_route_id(route)
            allowed_bindings[route_id] = freeze_model_binding(
                status,
                role="main_agent",
                include_fallback=False,
            )
            capability = model_provider_capability(status)
            available_models.append(
                {
                    "route_id": route_id,
                    "label": str(route.label or f"{route.provider} · {route.model}"),
                    "provider": route.provider,
                    "model": route.model,
                    "supports_reasoning": bool(capability.supports_reasoning),
                    "reasoning_effort_options": list(
                        capability.reasoning_effort_options or ()
                    ),
                    "context_window_tokens": capability.context_window_tokens,
                    "max_output_tokens": capability.max_output_tokens,
                }
            )

    inherited_budget = _effective_budget_policy(
        project_config.model_policy,
        session_defaults,
    )
    global_status = model_store.get_status() if model_store is not None else None

    def tighten(
        name: str,
        requested: int | float | None,
        inherited: int | float | None,
        global_limit: int | float | None,
        session_value: int | float | None,
        project_value: int | float | None,
    ) -> tuple[int | float | None, str]:
        if requested is not None:
            if inherited is not None and requested > inherited:
                raise ValueError(
                    f"requested {name} exceeds the project/session budget ceiling"
                )
            if global_limit and requested > global_limit:
                raise ValueError(
                    f"requested {name} exceeds the global budget ceiling"
                )
            return requested, "run_override"
        if inherited is not None:
            if global_limit and inherited > global_limit:
                raise ValueError(
                    f"{name} exceeds the global budget ceiling"
                )
            source = "session_default" if session_value is not None else (
                "project_default" if project_value is not None else "global_default"
            )
            return inherited, source
        return None, "global_default"

    max_cost_usd, cost_source = tighten(
        "max_cost_usd",
        requested_max_cost_usd,
        inherited_budget.max_cost_usd,
        global_status.global_cost_budget_usd if global_status is not None else 0,
        session_defaults.max_cost_usd if session_defaults is not None else None,
        project_config.model_policy.max_cost_usd,
    )
    max_uncached_tokens, uncached_source = tighten(
        "max_uncached_tokens",
        requested_max_uncached_tokens,
        inherited_budget.max_uncached_tokens,
        global_status.global_uncached_token_budget if global_status is not None else 0,
        session_defaults.max_uncached_tokens if session_defaults is not None else None,
        project_config.model_policy.max_uncached_tokens,
    )
    max_tool_calls, tools_source = tighten(
        "max_tool_calls",
        requested_max_tool_calls,
        inherited_budget.max_tool_calls,
        global_status.global_tool_call_budget if global_status is not None else 0,
        session_defaults.max_tool_calls if session_defaults is not None else None,
        project_config.model_policy.max_tool_calls,
    )
    return ResolvedRunModelPolicy(
        model_route=selected_route,
        reasoning_effort=reasoning_value,
        selection_source=selection_source,
        reasoning_source=reasoning_source,
        allowed_model_routes=effective_routes,
        allowed_model_bindings=allowed_bindings,
        available_models=tuple(
            sorted(available_models, key=lambda item: str(item["route_id"]))
        ),
        max_cost_usd=max_cost_usd,  # type: ignore[arg-type]
        max_uncached_tokens=max_uncached_tokens,  # type: ignore[arg-type]
        max_tool_calls=max_tool_calls,  # type: ignore[arg-type]
        budget_sources={
            "max_cost_usd": cost_source,
            "max_uncached_tokens": uncached_source,
            "max_tool_calls": tools_source,
        },
    )
