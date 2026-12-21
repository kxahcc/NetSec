from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import TaskSpec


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
