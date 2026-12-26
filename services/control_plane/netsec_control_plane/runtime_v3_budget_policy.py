"""Freeze model-configured budgets into a Runtime V3 Run manifest."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
import copy
from typing import Any

from agent.kernel.execution_budget import (
    ExecutionBudgetLedger,
    ExecutionBudgetLimits,
)


CORE_BUDGET_ROLES = ("main_agent", "evidence_judge", "objective_verifier")


def _value(status: Any, key: str, default: Any = None) -> Any:
    if isinstance(status, Mapping):
        return status.get(key, default)
    return getattr(status, key, default)


def _positive_int_or_zero(value: Any) -> int:
    if value is None or isinstance(value, bool):
        return 0
    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0
    return parsed if parsed > 0 else 0


def _non_negative_float(value: Any) -> float:
    if value is None or isinstance(value, bool):
        return 0.0
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return parsed if parsed > 0 else 0.0


def freeze_execution_budget_manifest(
    *,
    status_provider: Callable[[str], Any],
    primary_role: str,
    roles: Iterable[str],
    run_id: str,
    root_instance_id: str,
) -> dict[str, Any]:
    """Resolve current model/role caps once and freeze them into the Run."""

    role_names = sorted(
        {
            str(item or "").strip()
            for item in (*CORE_BUDGET_ROLES, primary_role, *roles)
            if str(item or "").strip()
        }
    )

    def role_status(role: str) -> Any:
        for candidate in (role, primary_role, "main_agent"):
            if not candidate:
                continue
            try:
                return status_provider(candidate)
            except (KeyError, ValueError):
                continue
        return {}

    primary_status = role_status(primary_role)
    run_limits = {
        "max_uncached_tokens": _positive_int_or_zero(
            _value(primary_status, "global_uncached_token_budget")
        ),
        "max_cost_usd": _non_negative_float(
            _value(primary_status, "global_cost_budget_usd")
        ),
        "max_tool_calls": _positive_int_or_zero(
            _value(primary_status, "global_tool_call_budget")
        ),
    }
    role_limits: dict[str, dict[str, int | float]] = {}
    for role in role_names:
        status = primary_status if role == primary_role else role_status(role)
        role_limits[role] = {
            "max_total_tokens": _positive_int_or_zero(
                _value(status, "per_run_token_budget")
            ),
            "max_cost_usd": 0.0,
            "max_tool_calls": _positive_int_or_zero(
                _value(status, "max_tool_calls")
            ),
        }
    return {
        "schema_version": "netsec.runtime_v3_execution_budget/1",
        "run_id": str(run_id),
        "root_instance_id": str(root_instance_id),
        "root_role": str(primary_role),
        "run_limits": run_limits,
        "agent_limits_by_role": role_limits,
        "source": {
            "kind": "model_provider_config",
            "config_path": str(_value(primary_status, "config_path") or ""),
            "frozen_at": "run_creation",
        },
    }


def apply_run_budget_policy(
    manifest: Mapping[str, Any],
    policy: Any,
) -> dict[str, Any]:
    """Tighten a frozen budget manifest by project/session/Run ceilings."""

    result = copy.deepcopy(dict(manifest))
    if not isinstance(policy, Mapping):
        return result
    run_limits = result.get("run_limits")
    if not isinstance(run_limits, dict):
        run_limits = {}
        result["run_limits"] = run_limits
    for key, parser in (
        ("max_cost_usd", float),
        ("max_uncached_tokens", int),
        ("max_tool_calls", int),
    ):
        raw = policy.get(key)
        if raw is None or isinstance(raw, bool):
            continue
        try:
            cap = parser(raw)
        except (TypeError, ValueError, OverflowError):
            continue
        if cap <= 0:
            continue
        existing = run_limits.get(key)
        try:
            existing_value = parser(existing) if existing is not None else 0
        except (TypeError, ValueError, OverflowError):
            existing_value = 0
        run_limits[key] = (
            min(existing_value, cap)
            if existing_value and existing_value > 0
            else cap
        )
    source = result.get("source")
    if isinstance(source, dict):
        source["run_budget_policy"] = dict(policy)
    else:
        result["source"] = {"run_budget_policy": dict(policy)}
    return result


def budget_limits_for_role(
    manifest: Mapping[str, Any] | None,
    role: str,
) -> ExecutionBudgetLimits:
    raw_roles = (manifest or {}).get("agent_limits_by_role")
    if not isinstance(raw_roles, Mapping):
        return ExecutionBudgetLimits()
    raw = raw_roles.get(str(role or ""))
    return ExecutionBudgetLimits.from_mapping(
        raw if isinstance(raw, Mapping) else None
    )


def build_execution_budget_ledger(
    manifest: Mapping[str, Any] | None,
    *,
    event_reader: Callable[[str], Iterable[Any]] | None = None,
) -> ExecutionBudgetLedger | None:
    if not isinstance(manifest, Mapping):
        return None
    ledger = ExecutionBudgetLedger.from_manifest(manifest)
    run_id = str(manifest.get("run_id") or "")
    if event_reader is not None and run_id:
        try:
            events = tuple(event_reader(run_id))
        except Exception:  # noqa: BLE001 - recovery remains best-effort accounting
            events = ()
        ledger.hydrate(
            events,
            root_instance_id=str(manifest.get("root_instance_id") or ""),
        )
    return ledger


__all__ = [
    "apply_run_budget_policy",
    "CORE_BUDGET_ROLES",
    "budget_limits_for_role",
    "build_execution_budget_ledger",
    "freeze_execution_budget_manifest",
]
