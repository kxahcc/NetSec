"""Generic execution budget limits and accounting for one Runtime V3 Run."""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from threading import RLock
from typing import Any

from netsec_runtime_v3_contracts import (
    EvaluatorFeedback,
    Observation,
    RunStatus,
    TaskSpec,
    TerminationReason,
)

from agent.kernel.errors import ModelBudgetExhaustedError

FINALIZATION_RESERVE_RATIO = 0.05
BUDGET_PROJECTION_HEADROOM_RATIO = 0.05
BUDGET_PROJECTION_ABSOLUTE_HEADROOM_USD = 0.005
CONVERGENCE_WARNING_RATIO = 0.25
STEP_FINALIZATION_RESERVE_RATIO = 0.10
STEP_CONVERGENCE_WARNING_RATIO = 0.35


def _optional_positive_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if parsed > 0 else None


def _optional_positive_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(parsed) or parsed <= 0:
        return None
    return parsed


def _non_negative_int(value: Any) -> int:
    if value is None or isinstance(value, bool):
        return 0
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0


def _non_negative_float(value: Any) -> float:
    if value is None or isinstance(value, bool):
        return 0.0
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return parsed if math.isfinite(parsed) and parsed > 0 else 0.0


@dataclass(frozen=True)
class ExecutionBudgetLimits:
    """Optional ceilings. ``None``/zero means no ceiling for that metric."""

    max_total_tokens: int | None = None
    max_uncached_tokens: int | None = None
    max_cost_usd: float | None = None
    max_tool_calls: int | None = None

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | None) -> "ExecutionBudgetLimits":
        value = raw or {}
        return cls(
            max_total_tokens=_optional_positive_int(value.get("max_total_tokens")),
            max_uncached_tokens=_optional_positive_int(
                value.get("max_uncached_tokens")
            ),
            max_cost_usd=_optional_positive_float(value.get("max_cost_usd")),
            max_tool_calls=_optional_positive_int(value.get("max_tool_calls")),
        )

    def as_dict(self) -> dict[str, int | float]:
        return {
            "max_total_tokens": int(self.max_total_tokens or 0),
            "max_uncached_tokens": int(self.max_uncached_tokens or 0),
            "max_cost_usd": float(self.max_cost_usd or 0.0),
            "max_tool_calls": int(self.max_tool_calls or 0),
        }


def budget_limits_for_role(
    manifest: Mapping[str, Any] | None,
    role: str,
) -> ExecutionBudgetLimits:
    """Resolve one role ceiling from a frozen execution-budget manifest."""

    raw_roles = (manifest or {}).get("agent_limits_by_role")
    if not isinstance(raw_roles, Mapping):
        return ExecutionBudgetLimits()
    raw = raw_roles.get(str(role or ""))
    return ExecutionBudgetLimits.from_mapping(
        raw if isinstance(raw, Mapping) else None
    )


@dataclass(frozen=True)
class ExecutionBudgetViolation:
    scope: str
    metric: str
    limit: float
    used: float
    source: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "scope": self.scope,
            "metric": self.metric,
            "limit": self.limit,
            "used": self.used,
            "source": self.source,
        }


class ExecutionBudgetReservationError(RuntimeError):
    """Raised when a TaskBoard reservation would exceed an execution ceiling."""

    def __init__(self, violation: ExecutionBudgetViolation) -> None:
        self.violation = violation
        super().__init__(
            f"{violation.scope} {violation.metric} reservation would exceed "
            f"{violation.limit} (projected {violation.used})"
        )


@dataclass(frozen=True)
class _BudgetReservation:
    instance_id: str
    max_total_tokens: int = 0
    max_uncached_tokens: int = 0
    max_cost_usd: float = 0.0
    max_tool_calls: int = 0


@dataclass
class _Usage:
    prompt_tokens: int = 0
    cached_prompt_tokens: int = 0
    uncached_prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated_cost_usd: float = 0.0
    tool_calls: int = 0
    model_calls: int = 0
    usage_reported_calls: int = 0
    usage_estimated_calls: int = 0
    cost_estimate_calls: int = 0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    @property
    def uncached_tokens(self) -> int:
        return self.uncached_prompt_tokens + self.completion_tokens

    def as_dict(self) -> dict[str, int | float]:
        usage_unavailable_calls = max(
            0,
            self.model_calls
            - self.usage_reported_calls
            - self.usage_estimated_calls,
        )
        cost_unavailable_calls = max(
            0,
            self.model_calls - self.cost_estimate_calls,
        )
        return {
            "prompt_tokens": self.prompt_tokens,
            "cached_prompt_tokens": self.cached_prompt_tokens,
            "uncached_prompt_tokens": self.uncached_prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "uncached_tokens": self.uncached_tokens,
            "estimated_cost_usd": round(self.estimated_cost_usd, 6),
            "tool_calls": self.tool_calls,
            "model_calls": self.model_calls,
            "usage_reported_calls": self.usage_reported_calls,
            "usage_estimated_calls": self.usage_estimated_calls,
            "usage_unavailable_calls": usage_unavailable_calls,
            "cost_estimate_calls": self.cost_estimate_calls,
            "cost_unavailable_calls": cost_unavailable_calls,
        }


class ExecutionBudgetLedger:
    """Thread-safe counters shared by a root AgentInstance and its descendants."""

    def __init__(
        self,
        *,
        run_limits: ExecutionBudgetLimits | None = None,
        root_instance_id: str = "",
        instance_limits: Mapping[str, ExecutionBudgetLimits] | None = None,
    ) -> None:
        self.run_limits = run_limits or ExecutionBudgetLimits()
        self.root_instance_id = str(root_instance_id or "")
        self._limits: dict[str, ExecutionBudgetLimits] = {
            str(instance_id): limits
            for instance_id, limits in (instance_limits or {}).items()
            if str(instance_id)
        }
        self._usage: dict[str, _Usage] = {}
        self._run_usage = _Usage()
        self._reservations: dict[str, _BudgetReservation] = {}
        self._lock = RLock()

    @classmethod
    def from_manifest(cls, manifest: Mapping[str, Any]) -> "ExecutionBudgetLedger":
        raw_limits = manifest.get("agent_limits_by_role")
        role_limits = (
            {
                str(role): ExecutionBudgetLimits.from_mapping(value)
                for role, value in raw_limits.items()
                if isinstance(value, Mapping)
            }
            if isinstance(raw_limits, Mapping)
            else {}
        )
        root_instance_id = str(manifest.get("root_instance_id") or "")
        root_role = str(manifest.get("root_role") or "")
        instance_limits: dict[str, ExecutionBudgetLimits] = {}
        if root_instance_id:
            instance_limits[root_instance_id] = role_limits.get(
                root_role,
                ExecutionBudgetLimits(),
            )
        return cls(
            run_limits=ExecutionBudgetLimits.from_mapping(
                manifest.get("run_limits") if isinstance(manifest.get("run_limits"), Mapping) else {}
            ),
            root_instance_id=root_instance_id,
            instance_limits=instance_limits,
        )

    def register_instance(
        self,
        instance_id: str,
        limits: ExecutionBudgetLimits | None = None,
    ) -> None:
        key = str(instance_id or "")
        if not key:
            return
        with self._lock:
            if limits is not None:
                self._limits[key] = limits
            else:
                self._limits.setdefault(key, ExecutionBudgetLimits())
            self._usage.setdefault(key, _Usage())

    def record_model_usage(
        self,
        instance_id: str,
        usage: Mapping[str, Any] | None,
        *,
        count_call: bool = True,
    ) -> None:
        if not count_call:
            return
        payload = dict(usage or {})
        prompt = _non_negative_int(payload.get("prompt_tokens"))
        completion = _non_negative_int(payload.get("completion_tokens"))
        cached = _non_negative_int(
            payload.get("cached_prompt_tokens")
            or payload.get("prompt_cache_hit_tokens")
            or payload.get("cache_read_input_tokens")
        )
        cached = min(cached, prompt)
        raw_uncached = payload.get("uncached_prompt_tokens")
        if raw_uncached is None:
            raw_uncached = payload.get("prompt_cache_miss_tokens")
        uncached = (
            _non_negative_int(raw_uncached)
            if raw_uncached is not None
            else max(0, prompt - cached)
        )
        uncached = min(uncached, max(0, prompt - cached)) if prompt else 0
        cost_raw = payload.get("estimated_cost_usd")
        cost = _non_negative_float(cost_raw)
        usage_estimated = payload.get("usage_estimated") is True
        with self._lock:
            key = str(instance_id or self.root_instance_id or "")
            local = self._usage.setdefault(key, _Usage())
            for target in (local, self._run_usage):
                target.prompt_tokens += prompt
                target.cached_prompt_tokens += cached
                target.uncached_prompt_tokens += uncached
                target.completion_tokens += completion
                target.estimated_cost_usd += cost
                target.model_calls += 1
                if prompt > 0 or completion > 0:
                    if usage_estimated:
                        target.usage_estimated_calls += 1
                    else:
                        target.usage_reported_calls += 1
                if cost_raw is not None:
                    target.cost_estimate_calls += 1

    def record_tool_call(self, instance_id: str) -> None:
        with self._lock:
            key = str(instance_id or self.root_instance_id or "")
            local = self._usage.setdefault(key, _Usage())
            local.tool_calls += 1
            self._run_usage.tool_calls += 1

    def reserve_budget(
        self,
        reservation_id: str,
        instance_id: str,
        *,
        max_cost_usd: float = 0.0,
        max_total_tokens: int = 0,
        max_uncached_tokens: int = 0,
        max_tool_calls: int = 0,
    ) -> None:
        """Reserve future spend without changing actual usage counters."""

        key = str(reservation_id or "").strip()
        agent_id = str(instance_id or self.root_instance_id or "").strip()
        if not key:
            raise ValueError("reservation_id is required")
        if not agent_id:
            raise ValueError("instance_id is required")
        cost = _optional_positive_float(max_cost_usd) or 0.0
        total_tokens = _optional_positive_int(max_total_tokens) or 0
        uncached_tokens = _optional_positive_int(max_uncached_tokens) or 0
        tool_calls = _optional_positive_int(max_tool_calls) or 0
        requested = _BudgetReservation(
            instance_id=agent_id,
            max_total_tokens=total_tokens,
            max_uncached_tokens=uncached_tokens,
            max_cost_usd=cost,
            max_tool_calls=tool_calls,
        )
        with self._lock:
            existing = self._reservations.get(key)
            if existing is not None:
                if existing == requested:
                    return
                raise ValueError(
                    f"budget reservation {key} is already bound to a different request"
                )
            run_reserved = _BudgetReservation(instance_id="")
            local_reserved = _BudgetReservation(instance_id=agent_id)
            for item in self._reservations.values():
                run_reserved = _BudgetReservation(
                    instance_id="",
                    max_total_tokens=(
                        run_reserved.max_total_tokens + item.max_total_tokens
                    ),
                    max_uncached_tokens=(
                        run_reserved.max_uncached_tokens + item.max_uncached_tokens
                    ),
                    max_cost_usd=run_reserved.max_cost_usd + item.max_cost_usd,
                    max_tool_calls=run_reserved.max_tool_calls + item.max_tool_calls,
                )
                if item.instance_id == agent_id:
                    local_reserved = _BudgetReservation(
                        instance_id=agent_id,
                        max_total_tokens=(
                            local_reserved.max_total_tokens + item.max_total_tokens
                        ),
                        max_uncached_tokens=(
                            local_reserved.max_uncached_tokens
                            + item.max_uncached_tokens
                        ),
                        max_cost_usd=(
                            local_reserved.max_cost_usd + item.max_cost_usd
                        ),
                        max_tool_calls=(
                            local_reserved.max_tool_calls + item.max_tool_calls
                        ),
                    )
            local = self._usage.get(agent_id, _Usage())
            limits = self._limits.get(agent_id, ExecutionBudgetLimits())
            checks: tuple[tuple[str, str, float, float, str], ...] = (
                (
                    "run",
                    "total_tokens",
                    float(self.run_limits.max_total_tokens or 0),
                    float(
                        self._run_usage.total_tokens
                        + run_reserved.max_total_tokens
                        + requested.max_total_tokens
                    ),
                    "task_campaign_budget",
                ),
                (
                    "run",
                    "uncached_tokens",
                    float(self.run_limits.max_uncached_tokens or 0),
                    float(
                        self._run_usage.uncached_tokens
                        + run_reserved.max_uncached_tokens
                        + requested.max_uncached_tokens
                    ),
                    "task_campaign_budget",
                ),
                (
                    "run",
                    "cost_usd",
                    float(self.run_limits.max_cost_usd or 0),
                    float(
                        self._run_usage.estimated_cost_usd
                        + run_reserved.max_cost_usd
                        + requested.max_cost_usd
                    ),
                    "task_campaign_budget",
                ),
                (
                    "run",
                    "tool_calls",
                    float(self.run_limits.max_tool_calls or 0),
                    float(
                        self._run_usage.tool_calls
                        + run_reserved.max_tool_calls
                        + requested.max_tool_calls
                    ),
                    "task_campaign_budget",
                ),
                (
                    "agent",
                    "total_tokens",
                    float(limits.max_total_tokens or 0),
                    float(
                        local.total_tokens
                        + local_reserved.max_total_tokens
                        + requested.max_total_tokens
                    ),
                    "intent_worker_budget",
                ),
                (
                    "agent",
                    "uncached_tokens",
                    float(limits.max_uncached_tokens or 0),
                    float(
                        local.uncached_tokens
                        + local_reserved.max_uncached_tokens
                        + requested.max_uncached_tokens
                    ),
                    "intent_worker_budget",
                ),
                (
                    "agent",
                    "cost_usd",
                    float(limits.max_cost_usd or 0),
                    float(
                        local.estimated_cost_usd
                        + local_reserved.max_cost_usd
                        + requested.max_cost_usd
                    ),
                    "intent_worker_budget",
                ),
                (
                    "agent",
                    "tool_calls",
                    float(limits.max_tool_calls or 0),
                    float(
                        local.tool_calls
                        + local_reserved.max_tool_calls
                        + requested.max_tool_calls
                    ),
                    "intent_worker_budget",
                ),
            )
            for scope, metric, limit, projected, source in checks:
                if limit > 0 and projected > limit:
                    raise ExecutionBudgetReservationError(
                        ExecutionBudgetViolation(
                            scope=scope,
                            metric=metric,
                            limit=limit,
                            used=projected,
                            source=source,
                        )
                    )
            self._reservations[key] = requested

    def release_budget_reservation(self, reservation_id: str) -> bool:
        with self._lock:
            return self._reservations.pop(str(reservation_id or ""), None) is not None

    def reservation_ids(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._reservations)

    def effective_limits(self, instance_id: str) -> ExecutionBudgetLimits:
        """Return the tightest positive run/agent limits for planning."""

        key = str(instance_id or self.root_instance_id or "")
        with self._lock:
            local = self._limits.get(key)
        run = self.run_limits

        def tight(primary: int | float | None, secondary: int | float | None):
            values = [
                float(value)
                for value in (primary, secondary)
                if value is not None and float(value) > 0
            ]
            if not values:
                return None
            return min(values)

        cost = tight(local.max_cost_usd if local else None, run.max_cost_usd)
        total = tight(local.max_total_tokens if local else None, run.max_total_tokens)
        uncached = tight(
            local.max_uncached_tokens if local else None,
            run.max_uncached_tokens,
        )
        tools = tight(local.max_tool_calls if local else None, run.max_tool_calls)
        return ExecutionBudgetLimits(
            max_total_tokens=int(total) if total is not None else None,
            max_uncached_tokens=(
                int(uncached) if uncached is not None else None
            ),
            max_cost_usd=cost,
            max_tool_calls=int(tools) if tools is not None else None,
        )

    def check(self, instance_id: str) -> ExecutionBudgetViolation | None:
        key = str(instance_id or self.root_instance_id or "")
        with self._lock:
            local = self._usage.get(key, _Usage())
            run = self._run_usage
            limits = self._limits.get(key, ExecutionBudgetLimits())
            checks: tuple[tuple[str, str, float, float, str], ...] = (
                (
                    "run",
                    "total_tokens",
                    float(self.run_limits.max_total_tokens or 0),
                    float(run.total_tokens),
                    "global_run_budget",
                ),
                (
                    "run",
                    "uncached_tokens",
                    float(self.run_limits.max_uncached_tokens or 0),
                    float(run.uncached_tokens),
                    "global_run_budget",
                ),
                (
                    "run",
                    "cost_usd",
                    float(self.run_limits.max_cost_usd or 0),
                    float(run.estimated_cost_usd),
                    "global_run_budget",
                ),
                (
                    "run",
                    "tool_calls",
                    float(self.run_limits.max_tool_calls or 0),
                    float(run.tool_calls),
                    "global_run_budget",
                ),
                (
                    "agent",
                    "total_tokens",
                    float(limits.max_total_tokens or 0),
                    float(local.total_tokens),
                    "role_agent_budget",
                ),
                (
                    "agent",
                    "uncached_tokens",
                    float(limits.max_uncached_tokens or 0),
                    float(local.uncached_tokens),
                    "role_agent_budget",
                ),
                (
                    "agent",
                    "cost_usd",
                    float(limits.max_cost_usd or 0),
                    float(local.estimated_cost_usd),
                    "role_agent_budget",
                ),
                (
                    "agent",
                    "tool_calls",
                    float(limits.max_tool_calls or 0),
                    float(local.tool_calls),
                    "role_agent_budget",
                ),
            )
            for scope, metric, limit, used, source in checks:
                if limit > 0 and used >= limit:
                    return ExecutionBudgetViolation(
                        scope=scope,
                        metric=metric,
                        limit=limit,
                        used=used,
                        source=source,
                    )
        return None

    def check_projection(
        self,
        instance_id: str,
        usage: Mapping[str, Any],
    ) -> ExecutionBudgetViolation | None:
        """Check one planned model invocation without mutating usage totals."""

        key = str(instance_id or self.root_instance_id or "")
        prompt = _non_negative_int(usage.get("prompt_tokens"))
        completion = _non_negative_int(usage.get("completion_tokens"))
        cached = min(
            _non_negative_int(usage.get("cached_prompt_tokens")),
            prompt,
        )
        projected_uncached = max(0, prompt - cached) + completion
        projected_total = prompt + completion
        projected_cost = _non_negative_float(usage.get("estimated_cost_usd"))
        with self._lock:
            local = self._usage.get(key, _Usage())
            run = self._run_usage
            limits = self._limits.get(key, ExecutionBudgetLimits())
            checks: tuple[tuple[str, str, float, float, str], ...] = (
                (
                    "run",
                    "total_tokens",
                    float(self.run_limits.max_total_tokens or 0),
                    float(run.total_tokens + projected_total),
                    "global_run_budget",
                ),
                (
                    "run",
                    "uncached_tokens",
                    float(self.run_limits.max_uncached_tokens or 0),
                    float(run.uncached_tokens + projected_uncached),
                    "global_run_budget",
                ),
                (
                    "run",
                    "cost_usd",
                    float(self.run_limits.max_cost_usd or 0),
                    float(run.estimated_cost_usd + projected_cost),
                    "global_run_budget",
                ),
                (
                    "agent",
                    "total_tokens",
                    float(limits.max_total_tokens or 0),
                    float(local.total_tokens + projected_total),
                    "role_agent_budget",
                ),
                (
                    "agent",
                    "uncached_tokens",
                    float(limits.max_uncached_tokens or 0),
                    float(local.uncached_tokens + projected_uncached),
                    "role_agent_budget",
                ),
                (
                    "agent",
                    "cost_usd",
                    float(limits.max_cost_usd or 0),
                    float(local.estimated_cost_usd + projected_cost),
                    "role_agent_budget",
                ),
            )
            for scope, metric, limit, projected, source in checks:
                if limit > 0 and projected > limit:
                    return ExecutionBudgetViolation(
                        scope=scope,
                        metric=metric,
                        limit=limit,
                        used=projected,
                        source=source,
                    )
        return None

    def usage(self, instance_id: str) -> dict[str, int | float]:
        key = str(instance_id or self.root_instance_id or "")
        with self._lock:
            return self._usage.get(key, _Usage()).as_dict()

    def instance_usage(
        self,
        instance_id: str,
    ) -> dict[str, int | float] | None:
        """Return observed usage only when this ledger knows the instance."""

        key = str(instance_id or self.root_instance_id or "")
        with self._lock:
            usage = self._usage.get(key)
            return usage.as_dict() if usage is not None else None

    def remaining(self, instance_id: str) -> dict[str, int | float | None]:
        """Return the tightest remaining run/agent limits for model planning."""

        key = str(instance_id or self.root_instance_id or "")
        with self._lock:
            local = self._usage.get(key, _Usage())
            run = self._run_usage
            limits = self._limits.get(key, ExecutionBudgetLimits())

            def minimum_remaining(
                pairs: tuple[tuple[float, float], ...],
                *,
                integer: bool = False,
            ) -> int | float | None:
                values = [
                    max(0.0, limit - used)
                    for limit, used in pairs
                    if limit > 0
                ]
                if not values:
                    return None
                remaining = min(values)
                return int(remaining) if integer else round(remaining, 9)

            return {
                "cost_usd": minimum_remaining(
                    (
                        (float(self.run_limits.max_cost_usd or 0), run.estimated_cost_usd),
                        (float(limits.max_cost_usd or 0), local.estimated_cost_usd),
                    )
                ),
                "total_tokens": minimum_remaining(
                    (
                        (float(self.run_limits.max_total_tokens or 0), run.total_tokens),
                        (float(limits.max_total_tokens or 0), local.total_tokens),
                    ),
                    integer=True,
                ),
                "uncached_tokens": minimum_remaining(
                    (
                        (
                            float(self.run_limits.max_uncached_tokens or 0),
                            run.uncached_tokens,
                        ),
                        (
                            float(limits.max_uncached_tokens or 0),
                            local.uncached_tokens,
                        ),
                    ),
                    integer=True,
                ),
            }

    def capacity_remaining(
        self,
        instance_id: str,
        *,
        reserve_ratio: float = 0.0,
    ) -> dict[str, int | float | None]:
        """Return capacity available for new reservations after usage/floor."""

        key = str(instance_id or self.root_instance_id or "")
        floor_ratio = max(0.0, min(1.0, float(reserve_ratio)))
        with self._lock:
            local = self._usage.get(key, _Usage())
            run = self._run_usage
            limits = self._limits.get(key, ExecutionBudgetLimits())
            run_reserved = _BudgetReservation(instance_id="")
            local_reserved = _BudgetReservation(instance_id=key)
            for item in self._reservations.values():
                run_reserved = _BudgetReservation(
                    instance_id="",
                    max_total_tokens=(
                        run_reserved.max_total_tokens + item.max_total_tokens
                    ),
                    max_uncached_tokens=(
                        run_reserved.max_uncached_tokens
                        + item.max_uncached_tokens
                    ),
                    max_cost_usd=run_reserved.max_cost_usd + item.max_cost_usd,
                    max_tool_calls=(
                        run_reserved.max_tool_calls + item.max_tool_calls
                    ),
                )
                if item.instance_id == key:
                    local_reserved = _BudgetReservation(
                        instance_id=key,
                        max_total_tokens=(
                            local_reserved.max_total_tokens
                            + item.max_total_tokens
                        ),
                        max_uncached_tokens=(
                            local_reserved.max_uncached_tokens
                            + item.max_uncached_tokens
                        ),
                        max_cost_usd=(
                            local_reserved.max_cost_usd + item.max_cost_usd
                        ),
                        max_tool_calls=(
                            local_reserved.max_tool_calls + item.max_tool_calls
                        ),
                    )

            def available(
                pairs: tuple[tuple[float, float, float], ...],
                *,
                integer: bool,
            ) -> int | float | None:
                values: list[float] = []
                for limit, used, reserved in pairs:
                    if limit <= 0:
                        continue
                    floor = limit * floor_ratio
                    values.append(
                        max(0.0, limit - used - reserved - floor)
                    )
                if not values:
                    return None
                value = min(values)
                return int(value) if integer else round(value, 9)

            return {
                "cost_usd": available(
                    (
                        (
                            float(self.run_limits.max_cost_usd or 0),
                            run.estimated_cost_usd,
                            run_reserved.max_cost_usd,
                        ),
                        (
                            float(limits.max_cost_usd or 0),
                            local.estimated_cost_usd,
                            local_reserved.max_cost_usd,
                        ),
                    ),
                    integer=False,
                ),
                "total_tokens": available(
                    (
                        (
                            float(self.run_limits.max_total_tokens or 0),
                            run.total_tokens,
                            run_reserved.max_total_tokens,
                        ),
                        (
                            float(limits.max_total_tokens or 0),
                            local.total_tokens,
                            local_reserved.max_total_tokens,
                        ),
                    ),
                    integer=True,
                ),
                "uncached_tokens": available(
                    (
                        (
                            float(self.run_limits.max_uncached_tokens or 0),
                            run.uncached_tokens,
                            run_reserved.max_uncached_tokens,
                        ),
                        (
                            float(limits.max_uncached_tokens or 0),
                            local.uncached_tokens,
                            local_reserved.max_uncached_tokens,
                        ),
                    ),
                    integer=True,
                ),
                "tool_calls": available(
                    (
                        (
                            float(self.run_limits.max_tool_calls or 0),
                            run.tool_calls,
                            run_reserved.max_tool_calls,
                        ),
                        (
                            float(limits.max_tool_calls or 0),
                            local.tool_calls,
                            local_reserved.max_tool_calls,
                        ),
                    ),
                    integer=True,
                ),
            }

    def snapshot(self, instance_id: str) -> dict[str, Any]:
        key = str(instance_id or self.root_instance_id or "")
        with self._lock:
            agents: dict[str, Any] = {}
            for agent_id in sorted(set(self._usage) | set(self._limits)):
                limits = self._limits.get(agent_id, ExecutionBudgetLimits())
                agents[agent_id] = {
                    "limits": limits.as_dict(),
                    "usage": self._usage.get(agent_id, _Usage()).as_dict(),
                }
            return {
                "schema_version": "netsec.execution_budget_snapshot/1",
                "root_instance_id": self.root_instance_id,
                "instance_id": key,
                "run": {
                    "limits": self.run_limits.as_dict(),
                    "usage": self._run_usage.as_dict(),
                },
                "agents": agents,
            }

    def hydrate(
        self,
        events: Iterable[Any],
        *,
        root_instance_id: str = "",
    ) -> None:
        """Reconstruct counters from durable events after process recovery."""

        root_id = str(root_instance_id or self.root_instance_id or "")
        seen_events: set[str] = set()
        for event in events:
            event_id = str(getattr(event, "event_id", "") or "")
            if event_id and event_id in seen_events:
                continue
            if event_id:
                seen_events.add(event_id)
            raw_type = getattr(event, "event_type", "")
            event_type = str(getattr(raw_type, "value", raw_type) or "")
            payload = getattr(event, "payload", {}) or {}
            if not isinstance(payload, Mapping):
                continue
            instance_id = str(payload.get("agent_instance_id") or root_id)
            if event_type == "model.decision":
                self.record_model_usage(
                    instance_id,
                    payload.get("usage"),
                    count_call=bool(payload.get("model_invocation", True)),
                )
            elif event_type == "verdict.recorded":
                verdict_usage = payload.get("usage")
                if isinstance(verdict_usage, Mapping) and verdict_usage:
                    self.record_model_usage(instance_id, verdict_usage)
            elif event_type == "tool.started":
                self.record_tool_call(instance_id)
            elif event_type == "observation.recorded":
                observation = payload.get("observation")
                if not isinstance(observation, Mapping):
                    continue
                kind = str(observation.get("kind") or "")
                if kind not in {
                    "verification",
                    "provider_error",
                    "model_protocol_error",
                }:
                    continue
                observation_payload = observation.get("payload")
                if isinstance(observation_payload, Mapping):
                    observation_usage = observation_payload.get("usage")
                    if isinstance(observation_usage, Mapping) and observation_usage:
                        self.record_model_usage(instance_id, observation_usage)
                    elif observation_payload.get("model_invocation_attempted") is True:
                        self.record_model_usage(instance_id, None)


def budget_instance_id(
    ledger: ExecutionBudgetLedger | None,
    *,
    task: TaskSpec,
    run_id: str,
) -> str:
    return str(
        task.agent_instance_id
        or (ledger.root_instance_id if ledger is not None else "")
        or run_id
    )


def record_budget_model_usage(
    ledger: ExecutionBudgetLedger | None,
    *,
    task: TaskSpec,
    run_id: str,
    usage: Mapping[str, Any] | None,
    model: Any | None = None,
) -> None:
    if ledger is None:
        return
    payload = dict(usage or {})
    if model is not None and not payload and not bool(
        getattr(model, "last_model_invocation", False)
    ):
        return
    ledger.record_model_usage(
        budget_instance_id(ledger, task=task, run_id=run_id),
        payload,
    )


def execution_budget_snapshot(
    ledger: ExecutionBudgetLedger | None,
    *,
    task: TaskSpec,
    run_id: str,
) -> dict[str, Any] | None:
    if ledger is None:
        return None
    return ledger.snapshot(budget_instance_id(ledger, task=task, run_id=run_id))


def execution_budget_remaining(
    ledger: ExecutionBudgetLedger | None,
    *,
    task: TaskSpec,
    run_id: str,
) -> dict[str, int | float | None]:
    if ledger is None:
        return {}
    return ledger.remaining(budget_instance_id(ledger, task=task, run_id=run_id))


def bounded_completion_tokens(
    *,
    remaining_budget: Mapping[str, Any] | None,
    prompt_tokens: int,
    cached_prompt_tokens: int,
    maximum_completion_tokens: int,
    estimated_cost: Callable[[int], float],
) -> tuple[int, float]:
    """Return a conservative completion cap and its unbuffered projected cost.

    Provider-reported usage can differ slightly from the local prompt/cache
    estimate. Keep a small cost headroom for the next call so that a series of
    individually projected calls cannot drift past a hard Run budget. The
    returned projected cost remains the honest unbuffered estimate; the ledger
    records the provider-reported usage after the call.
    """

    prompt = max(0, int(prompt_tokens))
    cached = min(max(0, int(cached_prompt_tokens)), prompt)
    uncached_prompt = prompt - cached
    cap = max(0, int(maximum_completion_tokens))

    def safe_estimate(completion_tokens: int) -> float:
        try:
            return max(0.0, float(estimated_cost(max(0, int(completion_tokens)))))
        except Exception:  # noqa: BLE001 - pricing failure cannot invent spend
            return 0.0

    remaining = dict(remaining_budget or {})
    remaining_total = remaining.get("total_tokens")
    if isinstance(remaining_total, (int, float)):
        cap = min(cap, max(0, int(remaining_total) - prompt))
    remaining_uncached = remaining.get("uncached_tokens")
    if isinstance(remaining_uncached, (int, float)):
        cap = min(cap, max(0, int(remaining_uncached) - uncached_prompt))
    remaining_cost = remaining.get("cost_usd")
    if isinstance(remaining_cost, (int, float)):
        remaining_cost = max(0.0, float(remaining_cost))
        spendable_cost = max(
            0.0,
            remaining_cost
            * (1.0 - BUDGET_PROJECTION_HEADROOM_RATIO)
            - BUDGET_PROJECTION_ABSOLUTE_HEADROOM_USD,
        )
        if safe_estimate(0) > spendable_cost:
            raise ModelBudgetExhaustedError(
                "remaining cost budget cannot fund the next prompt after "
                "projection headroom"
            )
        low = 0
        high = int(cap)
        while low < high:
            middle = (low + high + 1) // 2
            if safe_estimate(middle) <= spendable_cost:
                low = middle
            else:
                high = middle - 1
        cap = low
    cap = max(0, int(cap))
    if cap < 32:
        raise ModelBudgetExhaustedError(
            "remaining budget cannot fund a bounded model response "
            f"(completion tokens available: {cap})"
        )
    projected_cost = safe_estimate(cap)
    if isinstance(remaining_cost, (int, float)):
        projected_cost = min(projected_cost, max(0.0, float(remaining_cost)))
    return cap, round(projected_cost, 6)


def enforce_execution_budget(
    kernel: Any,
    *,
    task: TaskSpec,
    run_id: str,
    step: int,
    observations: list[Observation],
    latest_evaluator: EvaluatorFeedback | None,
    projection: Mapping[str, Any] | None = None,
) -> Any:
    """Return a terminal KernelResult when the next action exceeds budget."""

    ledger = getattr(kernel, "execution_budget", None)
    if ledger is None:
        return None
    instance_id = budget_instance_id(ledger, task=task, run_id=run_id)
    violation = (
        ledger.check_projection(instance_id, projection)
        if projection is not None
        else ledger.check(instance_id)
    )
    if violation is None:
        return None
    observation = Observation(
        observation_id=f"obs-{run_id}-{step}-budget",
        run_id=run_id,
        step=step,
        kind="budget_exhausted",
        status="blocked",
        retryable=False,
        source_capability="platform",
        trust_level="platform",
        summary=(
            (
                "execution budget reserve denied the next model call: "
                if projection is not None
                else "execution budget exhausted: "
            )
            + f"{violation.scope} {violation.metric} "
            + ("projected " if projection is not None else "")
            + f"{violation.used:g}/{violation.limit:g}"
        ),
        payload={
            "violation": violation.as_dict(),
            "execution_budget": ledger.snapshot(instance_id),
            "projected_usage": (
                dict(projection) if projection is not None else None
            ),
        },
    )
    observations.append(observation)
    kernel._record_observation(  # noqa: SLF001 - kernel-owned durable observation
        run_id,
        step,
        observation,
        next_step=step + 1,
        observations=observations,
        latest_evaluator=latest_evaluator,
    )
    return kernel._terminal(  # noqa: SLF001 - kernel owns terminal close
        task=task,
        run_id=run_id,
        status=RunStatus.PARTIAL,
        reason=TerminationReason.BUDGET_EXHAUSTED,
        step=step,
        observations=observations,
        latest_evaluator=latest_evaluator,
    )


def plan_auxiliary_model_call(
    kernel: Any,
    *,
    task: TaskSpec,
    run_id: str,
    step: int,
    observations: list[Observation],
    latest_evaluator: EvaluatorFeedback | None,
    planner: Callable[[Mapping[str, Any]], Mapping[str, Any] | None],
) -> Any:
    """Reserve budget for a Judge/Verifier call before touching a provider."""

    ledger = getattr(kernel, "execution_budget", None)
    if ledger is None:
        return None
    try:
        planned = planner(
            execution_budget_remaining(ledger, task=task, run_id=run_id)
        )
    except ModelBudgetExhaustedError as exc:
        return kernel._budget_reserve_terminal(  # noqa: SLF001
            task=task,
            run_id=run_id,
            step=step,
            observations=observations,
            latest_evaluator=latest_evaluator,
            summary=str(exc),
        )
    projected = (
        planned.get("projected_usage")
        if isinstance(planned, Mapping)
        else None
    )
    if not isinstance(projected, Mapping) or not projected:
        return None
    return enforce_execution_budget(
        kernel,
        task=task,
        run_id=run_id,
        step=step,
        observations=observations,
        latest_evaluator=latest_evaluator,
        projection=projected,
    )


def _format_budget_value(metric: str, value: float) -> str:
    if metric == "cost_usd":
        return f"${value:.4f}"
    return f"{int(round(value)):,}"


def _budget_constraint(
    snapshot: Mapping[str, Any],
    metric: str,
) -> tuple[str, float, float, float, float] | None:
    """Return the tightest run/agent constraint for one metric."""
    run = snapshot.get("run") if isinstance(snapshot.get("run"), Mapping) else {}
    run_limits = run.get("limits") if isinstance(run.get("limits"), Mapping) else {}
    run_usage = run.get("usage") if isinstance(run.get("usage"), Mapping) else {}
    agents = snapshot.get("agents") if isinstance(snapshot.get("agents"), Mapping) else {}
    instance_id = str(snapshot.get("instance_id") or "")
    agent = agents.get(instance_id) if isinstance(agents.get(instance_id), Mapping) else {}
    agent_limits = agent.get("limits") if isinstance(agent.get("limits"), Mapping) else {}
    agent_usage = agent.get("usage") if isinstance(agent.get("usage"), Mapping) else {}
    metric_specs = {
        "total_tokens": ("max_total_tokens", "total_tokens"),
        "uncached_tokens": ("max_uncached_tokens", "uncached_tokens"),
        "cost_usd": ("max_cost_usd", "estimated_cost_usd"),
        "tool_calls": ("max_tool_calls", "tool_calls"),
    }
    limit_key, usage_key = metric_specs[metric]
    candidates: list[tuple[str, float, float]] = []
    for scope, limits, usage in (
        ("run", run_limits, run_usage),
        ("agent", agent_limits, agent_usage),
    ):
        try:
            limit = float(limits.get(limit_key) or 0)
            used = float(usage.get(usage_key) or 0)
        except (TypeError, ValueError):
            continue
        if math.isfinite(limit) and limit > 0:
            candidates.append((scope, limit, max(0.0, used)))
    if not candidates:
        return None
    scope, limit, used = min(
        candidates,
        key=lambda item: max(0.0, item[1] - item[2]) / item[1],
    )
    raw_reserve = limit * FINALIZATION_RESERVE_RATIO
    reserve = (
        raw_reserve
        if metric == "cost_usd"
        else min(limit, max(1.0, float(math.ceil(raw_reserve))))
    )
    remaining = max(0.0, limit - used)
    return scope, limit, used, remaining, reserve


def execution_budget_guidance(
    snapshot: Mapping[str, Any] | None,
    *,
    max_steps: int | None = None,
    remaining_steps: int | None = None,
) -> tuple[str, ...]:
    """Produce cache-safe convergence reminders for current-state projection."""
    if not isinstance(snapshot, Mapping):
        return ()
    messages: list[str] = []
    for metric in ("total_tokens", "uncached_tokens", "cost_usd", "tool_calls"):
        constraint = _budget_constraint(snapshot, metric)
        if constraint is None:
            continue
        scope, limit, _used, remaining, reserve = constraint
        warning_floor = max(reserve, limit * CONVERGENCE_WARNING_RATIO)
        if remaining > warning_floor:
            continue
        remaining_percent = (remaining / limit) * 100.0
        label = (
            f"{scope} {metric}: {_format_budget_value(metric, remaining)} "
            f"of {_format_budget_value(metric, limit)} remaining "
            f"({remaining_percent:.1f}%)"
        )
        if remaining <= reserve:
            messages.append(
                "FINALIZATION RESERVE reached for "
                f"{label}. Stop optional exploration now; use the remaining "
                "capacity only to close missing comprehensive evidence, complete "
                "verification and finish. Otherwise the hard budget stop can only "
                "return a truthful partial result."
            )
        else:
            messages.append(
                f"Budget convergence warning for {label}. Begin consolidating "
                "evidence and preserve headroom for claim, verification and finish."
            )
    if (
        max_steps is not None
        and remaining_steps is not None
        and max_steps > 0
        and 0 < remaining_steps < max_steps
    ):
        reserve = max(1, min(4, math.ceil(max_steps * STEP_FINALIZATION_RESERVE_RATIO)))
        warning_floor = max(
            reserve,
            math.ceil(max_steps * STEP_CONVERGENCE_WARNING_RATIO),
        )
        if remaining_steps <= warning_floor:
            if remaining_steps <= reserve:
                messages.append(
                    f"FINALIZATION RESERVE reached for steps: {remaining_steps} "
                    f"of {max_steps} remaining. Do not start optional tool "
                    "exploration; complete missing claims/verification now and "
                    "reserve the last step for finish."
                )
            else:
                messages.append(
                    f"Budget convergence warning for steps: {remaining_steps} of "
                    f"{max_steps} remaining. Stop optional exploration and preserve "
                    "the final steps for claim, verification and finish."
                )
    return tuple(messages[:8])


def context_budget_guidance(
    ledger: ExecutionBudgetLedger | None,
    *,
    task: TaskSpec,
    run_id: str,
    max_steps: int,
    step: int,
) -> tuple[str, ...]:
    """Build the cache-safe budget projection used by the Kernel context call."""
    return execution_budget_guidance(
        execution_budget_snapshot(ledger, task=task, run_id=run_id),
        max_steps=max_steps,
        remaining_steps=max(0, max_steps - step),
    )


def record_model_context_usage(
    ledger: ExecutionBudgetLedger | None,
    model: Any,
    *,
    task: TaskSpec | None,
    run_id: str,
    prompt_samples: dict[str, int],
) -> None:
    """Update context sampling and shared execution-budget usage in one place."""
    from agent.harness.context_compaction import model_prompt_tokens

    prompt_tokens = model_prompt_tokens(model)
    if prompt_tokens:
        prompt_samples[run_id] = prompt_tokens
    if task is not None and bool(getattr(model, "last_model_invocation", True)):
        record_budget_model_usage(
            ledger,
            task=task,
            run_id=run_id,
            usage=dict(getattr(model, "last_usage", {}) or {}),
        )


__all__ = [
    "BUDGET_PROJECTION_HEADROOM_RATIO",
    "BUDGET_PROJECTION_ABSOLUTE_HEADROOM_USD",
    "budget_limits_for_role",
    "budget_instance_id",
    "bounded_completion_tokens",
    "context_budget_guidance",
    "enforce_execution_budget",
    "execution_budget_snapshot",
    "execution_budget_guidance",
    "execution_budget_remaining",
    "plan_auxiliary_model_call",
    "record_model_context_usage",
    "record_budget_model_usage",
    "ExecutionBudgetLedger",
    "ExecutionBudgetLimits",
    "ExecutionBudgetReservationError",
    "ExecutionBudgetViolation",
]
