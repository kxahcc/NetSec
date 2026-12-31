"""Adaptive shared budget allocation for headless competition campaigns."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .competition_progress import VERIFIED_PROGRESS_SIGNAL_VERSION


AGGREGATE_LIMIT_FIELDS = (
    "max_cost_usd",
    "max_uncached_tokens",
    "max_total_tokens",
    "max_tool_calls",
)
USAGE_KEY_BY_LIMIT = {
    "max_cost_usd": "estimated_cost_usd",
    "max_uncached_tokens": "uncached_tokens",
    "max_total_tokens": "total_tokens",
    "max_tool_calls": "tool_calls",
}
VIOLATION_METRIC_BY_LIMIT = {
    "max_cost_usd": "cost_usd",
    "max_uncached_tokens": "uncached_tokens",
    "max_total_tokens": "total_tokens",
    "max_tool_calls": "tool_calls",
}
_COST_UNIT = 0.000001


class CompetitionBudgetPolicy(BaseModel):
    """Bounded opt-in policy for sharing one campaign budget pool."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: Literal["adaptive_shared", "verified_progress"] = "adaptive_shared"
    adaptive_continuation: bool = False
    max_continuations_per_task: int = Field(default=2, ge=0, le=10)
    continuation_fraction: float = Field(
        default=0.5,
        gt=0.0,
        le=2.0,
        allow_inf_nan=False,
    )
    max_task_multiplier: float = Field(
        default=2.0,
        gt=1.0,
        le=8.0,
        allow_inf_nan=False,
    )
    min_extension_fraction: float = Field(
        default=0.5,
        gt=0.0,
        le=1.0,
        allow_inf_nan=False,
    )
    min_progress_gain: float = Field(
        default=1.0,
        ge=0.0,
        le=1000.0,
        allow_inf_nan=False,
    )
    min_expected_value_per_cost: float = Field(
        default=0.25,
        ge=0.0,
        le=1000000.0,
        allow_inf_nan=False,
    )
    exploration_coefficient: float = Field(
        default=0.5,
        ge=0.0,
        le=2.0,
        allow_inf_nan=False,
    )
    productive_prior_alpha: float = Field(
        default=1.0,
        gt=0.0,
        le=100.0,
        allow_inf_nan=False,
    )
    productive_prior_beta: float = Field(
        default=1.0,
        gt=0.0,
        le=100.0,
        allow_inf_nan=False,
    )

    @model_validator(mode="after")
    def validate_continuation_bounds(self) -> CompetitionBudgetPolicy:
        if (
            self.max_continuations_per_task > 0
            and self.max_task_multiplier <= 1.0
        ):
            raise ValueError(
                "max_task_multiplier must be greater than 1 when continuation is enabled"
            )
        if self.mode == "verified_progress" and self.min_progress_gain <= 0:
            raise ValueError(
                "verified_progress requires a positive min_progress_gain"
            )
        return self


def _positive(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(parsed) or parsed <= 0:
        return None
    return parsed


def _floor_units(field: str, value: float) -> int | float:
    if field == "max_cost_usd":
        normalized = round(max(0.0, value), 9)
        return round(
            math.floor(normalized / _COST_UNIT) * _COST_UNIT,
            6,
        )
    return max(0, int(math.floor(max(0.0, value))))


def _ceil_units(field: str, value: float) -> int | float:
    if field == "max_cost_usd":
        normalized = round(max(0.0, value), 9)
        return round(
            math.ceil(normalized / _COST_UNIT) * _COST_UNIT,
            6,
        )
    return max(0, int(math.ceil(max(0.0, value))))


def _minimum_unit(field: str) -> int | float:
    return _COST_UNIT if field == "max_cost_usd" else 1


def _round_money(value: float) -> float:
    return round(float(value), 6)


def _normalize_limit(field: str, value: float) -> int | float:
    return _round_money(value) if field == "max_cost_usd" else int(value)


def _waterfill_allocations(
    field: str,
    budget: float,
    caps: Mapping[str, float | None],
) -> dict[str, int | float]:
    """Allocate one metric by deterministic max-min fairness."""

    ordered = sorted(
        caps,
        key=lambda entry_id: (
            caps[entry_id] is None,
            caps[entry_id] if caps[entry_id] is not None else math.inf,
            entry_id,
        ),
    )
    remaining = float(budget)
    allocations: dict[str, int | float] = {}
    for position, entry_id in enumerate(ordered):
        count = len(ordered) - position
        share = remaining / max(1, count)
        cap = caps[entry_id]
        requested = share if cap is None else min(float(cap), share)
        allocated = _floor_units(field, requested)
        allocations[entry_id] = _normalize_limit(field, float(allocated))
        remaining = max(0.0, remaining - float(allocated))

    if field != "max_cost_usd":
        remainder = int(math.floor(remaining))
        for entry_id in ordered:
            if remainder <= 0:
                break
            cap = caps[entry_id]
            current = int(allocations[entry_id])
            if cap is None or current + 1 <= int(math.floor(cap)):
                allocations[entry_id] = current + 1
                remainder -= 1
    return allocations


class CampaignBudgetPool:
    """Own campaign-level finite allocations and durable usage accounting."""

    def __init__(
        self,
        *,
        policy: CompetitionBudgetPolicy,
        campaign_limits: Mapping[str, Any],
        task_caps: Mapping[str, Mapping[str, Any]],
        scheduler_reserve: Mapping[str, Any] | None = None,
    ) -> None:
        self.policy = policy
        self.campaign_limits = {
            field: _normalize_limit(field, float(value))
            for field in AGGREGATE_LIMIT_FIELDS
            if (value := _positive(campaign_limits.get(field))) is not None
        }
        if not self.campaign_limits:
            raise ValueError(
                "budget_policy requires at least one aggregate campaign limit"
            )
        self.scheduler_reserve = {
            field: (
                _normalize_limit(field, float(value))
                if (value := _positive((scheduler_reserve or {}).get(field)))
                is not None
                else 0
            )
            for field in AGGREGATE_LIMIT_FIELDS
        }
        self.task_caps: dict[str, dict[str, float | None]] = {
            entry_id: {
                field: _positive(caps.get(field))
                for field in AGGREGATE_LIMIT_FIELDS
            }
            for entry_id, caps in task_caps.items()
        }
        if not self.task_caps:
            raise ValueError("budget_policy requires at least one campaign task")

        self.initial_allocations: dict[str, dict[str, int | float]] = {
            entry_id: {} for entry_id in self.task_caps
        }
        self.allocations: dict[str, dict[str, int | float]] = {
            entry_id: {} for entry_id in self.task_caps
        }
        self.usage: dict[str, dict[str, int | float]] = {
            entry_id: {field: 0 for field in AGGREGATE_LIMIT_FIELDS}
            for entry_id in self.task_caps
        }
        self.usage_baselines: dict[str, dict[str, int | float]] = {
            entry_id: {field: 0 for field in AGGREGATE_LIMIT_FIELDS}
            for entry_id in self.task_caps
        }
        self.continuation_counts = {
            entry_id: 0 for entry_id in self.task_caps
        }
        self.slice_observations = {
            entry_id: 0 for entry_id in self.task_caps
        }
        self.productive_slices = {
            entry_id: 0 for entry_id in self.task_caps
        }
        self.grant_records: list[dict[str, Any]] = []

        for field, total in self.campaign_limits.items():
            reserve = float(self.scheduler_reserve[field])
            available = float(total) - reserve
            minimum = _minimum_unit(field) * len(self.task_caps)
            if available < minimum:
                raise ValueError(
                    f"campaign {field} cap {total:g} cannot cover scheduler reserve "
                    f"{reserve:g} plus a positive fair allocation for every task"
                )
            caps = {
                entry_id: self.task_caps[entry_id][field]
                for entry_id in self.task_caps
            }
            allocated = _waterfill_allocations(field, available, caps)
            for entry_id, value in allocated.items():
                if float(value) < float(_minimum_unit(field)):
                    raise ValueError(
                        f"campaign {field} cannot fund a positive fair allocation "
                        f"for task {entry_id!r}"
                    )
                self.initial_allocations[entry_id][field] = value
                self.allocations[entry_id][field] = value

    @staticmethod
    def usage_from_execution_budget(
        snapshot: Mapping[str, Any] | None,
    ) -> dict[str, int | float]:
        if not isinstance(snapshot, Mapping):
            return {}
        run = snapshot.get("run")
        usage = run.get("usage") if isinstance(run, Mapping) else None
        if not isinstance(usage, Mapping):
            return {}
        values: dict[str, int | float] = {}
        for field, usage_key in USAGE_KEY_BY_LIMIT.items():
            raw = usage.get(usage_key)
            if raw is None or isinstance(raw, bool):
                continue
            try:
                parsed = float(raw)
            except (TypeError, ValueError, OverflowError):
                continue
            if not math.isfinite(parsed) or parsed < 0:
                continue
            values[field] = (
                _round_money(parsed) if field == "max_cost_usd" else int(parsed)
            )
        return values

    def record_usage(
        self,
        entry_id: str,
        snapshot: Mapping[str, Any] | None,
    ) -> None:
        for field, value in self.usage_from_execution_budget(snapshot).items():
            previous = self.usage[entry_id][field]
            self.usage[entry_id][field] = max(previous, value)

    def usage_delta(self, entry_id: str) -> dict[str, float]:
        baseline = self.usage_baselines.get(entry_id, {})
        return {
            field: max(
                0.0,
                float(self.usage[entry_id][field])
                - float(baseline.get(field, 0)),
            )
            for field in self.campaign_limits
        }

    def normalized_usage_cost(self, entry_id: str) -> float:
        delta = self.usage_delta(entry_id)
        ratios = [
            delta[field] / float(total)
            for field, total in self.campaign_limits.items()
            if float(total) > 0
        ]
        return max(ratios) if ratios else 0.0

    def posterior_productive(self, entry_id: str) -> float:
        observed = int(self.slice_observations.get(entry_id, 0))
        productive = int(self.productive_slices.get(entry_id, 0))
        alpha = float(self.policy.productive_prior_alpha) + productive
        beta = float(self.policy.productive_prior_beta) + max(0, observed - productive)
        return alpha / max(alpha + beta, 1e-9)

    def posterior_uncertainty(self, entry_id: str) -> float:
        observed = int(self.slice_observations.get(entry_id, 0))
        productive = int(self.productive_slices.get(entry_id, 0))
        alpha = float(self.policy.productive_prior_alpha) + productive
        beta = float(self.policy.productive_prior_beta) + max(0, observed - productive)
        total = max(alpha + beta, 1e-9)
        probability = alpha / total
        return math.sqrt(max(0.0, probability * (1.0 - probability) / (total + 1.0)))

    def continuation_limit_reached(self, entry_id: str) -> bool:
        count = int(self.continuation_counts.get(entry_id, 0))
        limit = int(self.policy.max_continuations_per_task)
        if self.policy.adaptive_continuation:
            return limit > 0 and count >= limit
        return limit <= 0 or count >= limit

    def record_slice_outcome(self, entry_id: str, *, productive: bool) -> None:
        if entry_id not in self.task_caps:
            return
        self.slice_observations[entry_id] = (
            int(self.slice_observations.get(entry_id, 0)) + 1
        )
        if productive:
            self.productive_slices[entry_id] = (
                int(self.productive_slices.get(entry_id, 0)) + 1
            )

    def restore_progress_state(
        self,
        entry_id: str,
        *,
        observed: int,
        productive: int,
        usage_baseline: Mapping[str, float | int] | None = None,
    ) -> None:
        if entry_id not in self.task_caps:
            return
        self.slice_observations[entry_id] = max(0, int(observed))
        self.productive_slices[entry_id] = max(
            0,
            min(int(productive), int(observed)),
        )
        if isinstance(usage_baseline, Mapping):
            for field in self.campaign_limits:
                value = usage_baseline.get(field)
                if value is None or isinstance(value, bool):
                    continue
                try:
                    parsed = float(value)
                except (TypeError, ValueError, OverflowError):
                    continue
                if math.isfinite(parsed) and parsed >= 0:
                    self.usage_baselines[entry_id][field] = (
                        _round_money(parsed)
                        if field == "max_cost_usd"
                        else int(parsed)
                    )

    def apply_to_limits(self, entry_id: str, limits: Any) -> Any:
        updates = dict(self.allocations[entry_id])
        if not updates:
            return limits
        return limits.model_copy(update=updates)

    def _committed(self, active_entry_ids: set[str]) -> dict[str, float]:
        committed: dict[str, float] = {}
        for field, total in self.campaign_limits.items():
            committed[field] = float(self.scheduler_reserve[field]) + sum(
                (
                    max(
                        float(self.usage[entry_id][field]),
                        float(self.allocations[entry_id][field]),
                    )
                    if entry_id in active_entry_ids
                    else float(self.usage[entry_id][field])
                )
                for entry_id in self.task_caps
            )
        return committed

    def remaining(self, active_entry_ids: set[str]) -> dict[str, int | float]:
        committed = self._committed(active_entry_ids)
        return {
            field: _normalize_limit(
                field,
                max(0.0, float(total) - committed[field]),
            )
            for field, total in self.campaign_limits.items()
        }

    def extension_for(
        self,
        entry_id: str,
        *,
        active_entry_ids: set[str],
        progress_gain: float,
        exhausted_fields: Sequence[str] = (),
        priority_index: float = 0.0,
        productive_posterior: float | None = None,
        normalized_cost: float | None = None,
        extension_weight: float = 1.0,
    ) -> dict[str, Any] | None:
        """Return a bounded platform-authored extension without mutating state."""

        if entry_id not in self.task_caps or entry_id not in active_entry_ids:
            return None
        if self.continuation_limit_reached(entry_id):
            return None
        if progress_gain + 1e-9 < self.policy.min_progress_gain:
            return None
        if (
            self.policy.mode == "verified_progress"
            and self.policy.min_expected_value_per_cost > 0
            and float(priority_index) + 1e-9
            < float(self.policy.min_expected_value_per_cost)
        ):
            return None

        required = [
            field
            for field in exhausted_fields
            if field in self.campaign_limits
        ]
        if self.policy.mode == "verified_progress" and not required:
            # A max-step or non-pool failure cannot be cured by granting more
            # cost/token/tool budget. Wait for an operator extension instead.
            return None
        committed = self._committed(active_entry_ids)
        available_by_field = {
            field: max(0.0, float(total) - committed[field])
            for field, total in self.campaign_limits.items()
        }
        previous = {
            field: self.allocations[entry_id][field]
            for field in self.campaign_limits
        }
        granted: dict[str, int | float] = {}
        effective: dict[str, int | float] = dict(previous)

        for field in self.campaign_limits:
            # Continuation is an investment of the campaign's unattached
            # balance, not permission to expand a task to its large declared
            # ceiling. Anchor both the increment and the absolute per-task
            # ceiling to the task's fair first-round allocation.
            reference = float(self.initial_allocations[entry_id][field])
            max_allowed = _floor_units(
                field,
                reference * self.policy.max_task_multiplier,
            )
            requested = _floor_units(
                field,
                reference * self.policy.continuation_fraction,
            )
            current = float(self.allocations[entry_id][field])
            room = max(0.0, float(max_allowed) - current)
            desired = min(float(requested), room)
            if float(desired) < float(_minimum_unit(field)):
                continue
            # Do not spend Run startup/reporting overhead on a token-sized
            # residual grant. Preserve that balance for a later wave or an
            # operator decision instead of creating a nearly useless attempt.
            if available_by_field[field] + 1e-9 < (
                float(desired) * float(self.policy.min_extension_fraction)
            ):
                continue
            delta = min(float(desired), available_by_field[field])
            normalized = _normalize_limit(field, float(_floor_units(field, delta)))
            if float(normalized) < float(_minimum_unit(field)):
                continue
            granted[field] = normalized
            effective[field] = _normalize_limit(
                field,
                current + float(normalized),
            )

        if required and any(field not in granted for field in required):
            return None
        if not granted:
            return None
        posterior = (
            self.posterior_productive(entry_id)
            if productive_posterior is None
            else max(0.0, min(1.0, float(productive_posterior)))
        )
        cost = (
            self.normalized_usage_cost(entry_id)
            if normalized_cost is None
            else max(0.0, float(normalized_cost))
        )
        return {
            "entry_id": entry_id,
            "sequence": self.continuation_counts[entry_id] + 1,
            "progress_gain": round(float(progress_gain), 6),
            "productive_posterior": round(posterior, 6),
            "normalized_cost": round(cost, 6),
            "priority_index": round(max(0.0, float(priority_index)), 6),
            "extension_weight": round(
                max(0.5, min(1.5, float(extension_weight)))
                if self.policy.adaptive_continuation
                else 1.0,
                6,
            ),
            "progress_signal_version": (
                VERIFIED_PROGRESS_SIGNAL_VERSION
                if self.policy.mode == "verified_progress"
                else ""
            ),
            "previous": previous,
            "granted": granted,
            "effective": effective,
        }

    def structure_allows_extension(
        self,
        entry_id: str,
        *,
        exhausted_fields: Sequence[str] = (),
    ) -> bool:
        """Return whether count, progress-independent caps and task ceiling allow a grant."""

        if entry_id not in self.task_caps:
            return False
        if self.continuation_limit_reached(entry_id):
            return False
        required = [
            field
            for field in exhausted_fields
            if field in self.campaign_limits
        ]
        if self.policy.mode == "verified_progress" and not required:
            return False
        rooms: set[str] = set()
        for field in self.campaign_limits:
            reference = float(self.initial_allocations[entry_id][field])
            max_allowed = float(
                _floor_units(
                    field,
                    reference * self.policy.max_task_multiplier,
                )
            )
            requested = float(
                _floor_units(
                    field,
                    reference * self.policy.continuation_fraction,
                )
            )
            room = max_allowed - float(self.allocations[entry_id][field])
            if min(requested, room) >= float(_minimum_unit(field)):
                rooms.add(field)
        if required:
            return all(field in rooms for field in required)
        return bool(rooms)

    def apply_extension(
        self,
        extension: Mapping[str, Any],
        *,
        active_entry_ids: set[str],
    ) -> dict[str, Any]:
        entry_id = str(extension["entry_id"])
        effective = dict(extension["effective"])
        for field, value in effective.items():
            if field not in self.campaign_limits:
                continue
            self.allocations[entry_id][field] = _normalize_limit(
                field,
                float(value),
            )
        self.continuation_counts[entry_id] += 1
        self.usage_baselines[entry_id] = dict(self.usage[entry_id])
        record = {
            **{key: value for key, value in extension.items() if key != "effective"},
            "effective": dict(self.allocations[entry_id]),
            "pool_remaining": self.remaining(active_entry_ids),
        }
        self.grant_records.append(record)
        return record

    def snapshot(self, active_entry_ids: set[str]) -> dict[str, Any]:
        return {
            "mode": self.policy.mode,
            "adaptive_continuation": self.policy.adaptive_continuation,
            "limits": dict(self.campaign_limits),
            "scheduler_reserve": dict(self.scheduler_reserve),
            "allocations": {
                entry_id: dict(values)
                for entry_id, values in self.allocations.items()
            },
            "usage": {
                entry_id: dict(values)
                for entry_id, values in self.usage.items()
            },
            "continuation_counts": dict(self.continuation_counts),
            "usage_baselines": {
                entry_id: dict(values)
                for entry_id, values in self.usage_baselines.items()
            },
            "slice_observations": dict(self.slice_observations),
            "productive_slices": dict(self.productive_slices),
            "productive_posteriors": {
                entry_id: round(self.posterior_productive(entry_id), 6)
                for entry_id in self.task_caps
            },
            "productive_uncertainties": {
                entry_id: round(self.posterior_uncertainty(entry_id), 6)
                for entry_id in self.task_caps
            },
            "remaining": self.remaining(active_entry_ids),
        }


__all__ = [
    "AGGREGATE_LIMIT_FIELDS",
    "CampaignBudgetPool",
    "CompetitionBudgetPolicy",
    "USAGE_KEY_BY_LIMIT",
    "VIOLATION_METRIC_BY_LIMIT",
]
