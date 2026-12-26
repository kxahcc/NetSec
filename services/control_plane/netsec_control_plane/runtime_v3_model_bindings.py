from __future__ import annotations

import copy
import hashlib
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from agent.providers.llm.reasoning import normalize_reasoning_effort
from netsec_runtime_v3_contracts import TaskSpec
from .model_provider_types import ModelProviderRoute


def status_value(value: Any, key: str, default: str = "") -> str:
    if isinstance(value, Mapping):
        return str(value.get(key) or default)
    return str(getattr(value, key, default) or default)


def optional_positive_int(value: Any, key: str) -> int | None:
    raw = value.get(key) if isinstance(value, Mapping) else getattr(value, key, None)
    if raw is None or isinstance(raw, bool):
        return None
    try:
        parsed = int(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if parsed > 0 else None


def optional_float(value: Any, key: str) -> float | None:
    raw = value.get(key) if isinstance(value, Mapping) else getattr(value, key, None)
    if raw is None or isinstance(raw, bool):
        return None
    try:
        parsed = float(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if parsed >= 0 else None


def freeze_model_binding(
    value: Any,
    *,
    role: str,
    include_fallback: bool = True,
) -> dict[str, Any]:
    configured = (
        value.get("configured", True)
        if isinstance(value, Mapping)
        else getattr(value, "configured", True)
    )
    binding = {
        "role": role,
        "configured": bool(configured),
        "provider": status_value(value, "provider", "configured-provider"),
        "model": status_value(value, "model", "configured-model"),
        "base_url": status_value(value, "base_url"),
        "api_path": status_value(value, "api_path", "/chat/completions"),
        "auth_env": status_value(value, "auth_env"),
        "backend": status_value(value, "backend", "auto"),
    }
    binding["route_id"] = model_route_id(binding)
    for key in (
        "max_context_tokens",
        "context_window_tokens",
        "max_output_tokens",
        "per_run_token_budget",
        "max_tool_calls",
    ):
        parsed = optional_positive_int(value, key)
        if parsed is not None:
            binding[key] = parsed
        elif key == "max_tool_calls":
            raw = (
                value.get(key)
                if isinstance(value, Mapping)
                else getattr(value, key, None)
            )
            if raw == 0:
                binding[key] = 0
    temperature = optional_float(value, "temperature")
    if temperature is not None:
        binding["temperature"] = temperature
    reasoning_effort = status_value(value, "reasoning_effort").strip()
    if reasoning_effort:
        binding["reasoning_effort"] = reasoning_effort
    if include_fallback:
        raw_fallbacks = (
            value.get("fallback_chain")
            if isinstance(value, Mapping)
            else getattr(value, "fallback_chain", ())
        )
        if isinstance(raw_fallbacks, (list, tuple)):
            binding["fallback_chain"] = [
                freeze_model_binding(
                    item,
                    role=f"fallback_{index}",
                    include_fallback=False,
                )
                for index, item in enumerate(raw_fallbacks, start=1)
                if item is not None
            ]
    return binding


def role_status(
    status_provider: Callable[[str], Any],
    *roles: str,
) -> Any:
    last_error: Exception | None = None
    for role in roles:
        try:
            return status_provider(role)
        except (KeyError, ValueError) as exc:
            last_error = exc
    if last_error is not None:
        raise last_error
    return status_provider(roles[-1])


def primary_model_role(task: TaskSpec) -> str:
    profile = getattr(task, "agent_profile", None)
    role = str(getattr(profile, "role", "") or "").strip()
    return role or "main_agent"


def freeze_role_bindings(
    status_provider: Callable[[str], Any],
    *,
    primary_role: str = "main_agent",
    roles: Sequence[str] = (),
) -> dict[str, Any]:
    registered_roles = sorted(
        {
            *(str(item).strip() for item in roles if str(item).strip()),
            "main_agent",
            "evidence_judge",
            "objective_verifier",
        }
    )
    bindings_by_role: dict[str, dict[str, Any]] = {}
    for role in registered_roles:
        fallback_chain = (
            ("objective_verifier", "evidence_judge", "main_agent")
            if role == "objective_verifier"
            else ("evidence_judge", "main_agent")
            if role == "evidence_judge"
            else (role, primary_role, "main_agent")
        )
        status = role_status(status_provider, *fallback_chain)
        bindings_by_role[role] = freeze_model_binding(status, role=role)
    primary_binding = bindings_by_role.get(primary_role) or bindings_by_role[
        "main_agent"
    ]
    planner = {**primary_binding, "role": "planner"}
    judge = {**bindings_by_role["evidence_judge"], "role": "judge"}
    verifier = {
        **bindings_by_role["objective_verifier"],
        "role": "objective_verifier",
    }
    return {
        "primary_role": primary_role,
        "planner": planner,
        "judge": judge,
        "objective_verifier": verifier,
        "roles": bindings_by_role,
    }


def binding_effective_context_window(binding: Any) -> int:
    if not isinstance(binding, Mapping):
        return 0
    budget = optional_positive_int(binding, "max_context_tokens") or 0
    provider_window = optional_positive_int(binding, "context_window_tokens") or 0
    if budget and provider_window:
        return min(budget, provider_window)
    return budget or provider_window


_MODEL_ROUTE_FIELDS = (
    "provider",
    "backend",
    "model",
    "base_url",
    "api_path",
    "auth_env",
)


def _route_field(value: Any, key: str) -> str:
    raw = value.get(key) if isinstance(value, Mapping) else getattr(value, key, "")
    return str(raw or "").strip()


def model_route_key(value: Any) -> tuple[str, ...]:
    return tuple(_route_field(value, field) for field in _MODEL_ROUTE_FIELDS)


def model_route_id(value: Any) -> str:
    identity = "|".join(model_route_key(value))
    return "model-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]


def _candidate_bindings(bindings: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    candidates: list[Mapping[str, Any]] = []

    def add(binding: Any) -> None:
        if not isinstance(binding, Mapping):
            return
        candidates.append(binding)
        raw_fallbacks = binding.get("fallback_chain")
        if isinstance(raw_fallbacks, (list, tuple)):
            for fallback in raw_fallbacks:
                add(fallback)

    roles = bindings.get("roles")
    if isinstance(roles, Mapping):
        for role in sorted(str(item) for item in roles):
            add(roles.get(role))
    for key in ("planner", "judge", "objective_verifier"):
        add(bindings.get(key))
    return candidates


def apply_task_model_overrides(
    bindings: Mapping[str, Any],
    *,
    primary_role: str,
    model_route: ModelProviderRoute | None = None,
    reasoning_effort: str = "",
    route_status_provider: Callable[[ModelProviderRoute, str], Any] | None = None,
    roles: Sequence[str] = (),
    selection_source: str = "run_override",
) -> dict[str, Any]:
    """Apply a configured model route and reasoning effort to one Run only."""

    updated = copy.deepcopy(dict(bindings))
    selected_route_id = ""
    if model_route is not None:
        requested = model_route_key(model_route)
        selected_route_id = model_route_id(model_route)
        if route_status_provider is not None:
            registered_roles = (
                tuple(dict.fromkeys(str(item) for item in roles if str(item)))
                or tuple(sorted((updated.get("roles") or {}).keys()))
            )
            role_bindings = dict(updated.get("roles") or {})
            for role in registered_roles:
                status = route_status_provider(model_route, role)
                if not bool(getattr(status, "configured", False)):
                    raise ValueError(
                        "requested model route is not configured in model settings"
                    )
                role_bindings[role] = freeze_model_binding(status, role=role)
            if not role_bindings:
                raise ValueError(
                    "requested model route cannot be bound to any model role"
                )
            primary = role_bindings.get(primary_role) or role_bindings.get(
                "main_agent"
            ) or next(iter(role_bindings.values()))
            updated["planner"] = {**primary, "role": "planner"}
            updated["roles"] = role_bindings
        else:
            selected = next(
                (
                    binding
                    for binding in _candidate_bindings(updated)
                    if binding.get("configured") is not False
                    and model_route_key(binding) == requested
                ),
                None,
            )
            if selected is None:
                raise ValueError(
                    "requested model route is not configured in model settings"
                )
            selected_binding = copy.deepcopy(dict(selected))
            planner = {**selected_binding, "role": "planner"}
            role_binding = {**selected_binding, "role": primary_role}
            updated["planner"] = planner
            role_bindings = dict(updated.get("roles") or {})
            role_bindings[primary_role] = role_binding
            updated["roles"] = role_bindings

    effort = normalize_reasoning_effort(reasoning_effort)
    if effort:
        planner = dict(updated.get("planner") or {})
        planner["reasoning_effort"] = effort
        updated["planner"] = planner
        roles = dict(updated.get("roles") or {})
        primary = dict(roles.get(primary_role) or planner)
        primary.update({"role": primary_role, "reasoning_effort": effort})
        roles[primary_role] = primary
        updated["roles"] = roles
    if selected_route_id or effort:
        updated["selection"] = {
            "source": selection_source,
            "route_id": selected_route_id,
            "reasoning_effort": effort,
        }
    return updated


__all__ = [
    "apply_task_model_overrides",
    "binding_effective_context_window",
    "freeze_model_binding",
    "freeze_role_bindings",
    "model_route_key",
    "model_route_id",
    "optional_float",
    "optional_positive_int",
    "primary_model_role",
    "role_status",
    "status_value",
]
