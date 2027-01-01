from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from netsec_runtime_v3_contracts import (
    RunEventType,
    TaskBudget,
    TaskIntent,
    TaskSpec,
)

from agent.kernel.execution_budget import (
    ExecutionBudgetLedger,
    ExecutionBudgetLimits,
    ExecutionBudgetReservationError,
)


@dataclass(frozen=True)
class PlannerBudgetReservation:
    reservation_id: str
    projected_usage: dict[str, Any]


class PlannerBudgetExhausted(RuntimeError):
    pass


def _usage_budget(
    usage: Mapping[str, Any] | None,
    *,
    wall_seconds: int = 0,
) -> TaskBudget:
    payload = dict(usage or {})
    prompt = max(0, int(payload.get("prompt_tokens") or 0))
    cached = min(
        prompt,
        max(0, int(payload.get("cached_prompt_tokens") or 0)),
    )
    completion = max(0, int(payload.get("completion_tokens") or 0))
    total = max(prompt + completion, max(0, int(payload.get("total_tokens") or 0)))
    raw_total_uncached = payload.get("uncached_tokens")
    if raw_total_uncached is not None:
        uncached = max(0, int(raw_total_uncached))
    else:
        raw_uncached_prompt = payload.get("uncached_prompt_tokens")
        prompt_uncached = (
            max(0, int(raw_uncached_prompt))
            if raw_uncached_prompt is not None
            else max(0, prompt - cached)
        )
        uncached = prompt_uncached + completion
    uncached = min(total, uncached)
    return TaskBudget(
        cost_usd=max(0.0, float(payload.get("estimated_cost_usd") or 0.0)),
        total_tokens=total,
        uncached_tokens=uncached,
        tool_calls=max(0, int(payload.get("tool_calls") or 0)),
        wall_seconds=max(0, int(wall_seconds)),
    )


class TaskSolvingBudget:
    """Budget projection and reservations for Planner/Worker execution."""

    def __init__(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        ledger: ExecutionBudgetLedger | None,
        config,
        event_store: Any | None = None,
    ) -> None:
        self.task = task
        self.run_id = run_id
        self.ledger = ledger
        self.config = config
        self.root_instance_id = str(
            task.agent_instance_id
            or (ledger.root_instance_id if ledger is not None else "")
            or f"{run_id}-root"
        )
        self._planner_spent = {
            "cost_usd": 0.0,
            "total_tokens": 0,
            "uncached_tokens": 0,
        }
        self._restore_planner_spend(event_store)

    def _restore_planner_spend(self, event_store: Any | None) -> None:
        if event_store is None:
            return
        try:
            events = event_store.events(self.run_id)
        except Exception:  # noqa: BLE001 - a missing history cannot fabricate spend
            return
        for event in events:
            if event.event_type is RunEventType.MODEL_DECISION:
                payload = event.payload
                if payload.get("planner") is not True:
                    continue
                usage = payload.get("usage")
            elif event.event_type is RunEventType.OBSERVATION_RECORDED:
                observation = event.payload.get("observation")
                if not isinstance(observation, Mapping):
                    continue
                payload = observation.get("payload")
                if not isinstance(payload, Mapping) or payload.get("planner") is not True:
                    continue
                usage = payload.get("usage")
            else:
                continue
            normalized = _usage_budget(
                usage if isinstance(usage, Mapping) else {}
            )
            self._planner_spent["cost_usd"] += normalized.cost_usd
            self._planner_spent["total_tokens"] += normalized.total_tokens
            self._planner_spent["uncached_tokens"] += normalized.uncached_tokens

    def effective_limits(self) -> ExecutionBudgetLimits | None:
        if self.ledger is None:
            return None
        return self.ledger.effective_limits(self.root_instance_id)

    def _capacity(
        self,
        *,
        reserve_ratio: float = 0.0,
    ) -> dict[str, int | float | None]:
        if self.ledger is None:
            return {
                "cost_usd": None,
                "total_tokens": None,
                "uncached_tokens": None,
                "tool_calls": None,
            }
        return self.ledger.capacity_remaining(
            self.root_instance_id,
            reserve_ratio=reserve_ratio,
        )

    def planner_remaining_budget(self) -> dict[str, int | float | None]:
        if self.ledger is None:
            return {}
        remaining = self.ledger.remaining(self.root_instance_id)
        return {
            "cost_usd": remaining.get("cost_usd"),
            "total_tokens": remaining.get("total_tokens"),
            "uncached_tokens": remaining.get("uncached_tokens"),
        }

    def _auxiliary_cap_remaining(self) -> dict[str, float]:
        limits = self.effective_limits()
        if limits is None:
            return {
                "cost_usd": float("inf"),
                "total_tokens": float("inf"),
                "uncached_tokens": float("inf"),
            }
        ratio = self.config.auxiliary_budget_ratio
        return {
            "cost_usd": max(
                0.0,
                float(limits.max_cost_usd or 0.0) * ratio
                - self._planner_spent["cost_usd"],
            )
            if limits.max_cost_usd
            else float("inf"),
            "total_tokens": max(
                0.0,
                float(limits.max_total_tokens or 0) * ratio
                - self._planner_spent["total_tokens"],
            )
            if limits.max_total_tokens
            else float("inf"),
            "uncached_tokens": max(
                0.0,
                float(limits.max_uncached_tokens or 0) * ratio
                - self._planner_spent["uncached_tokens"],
            )
            if limits.max_uncached_tokens
            else float("inf"),
        }

    def reserve_planner_call(
        self,
        *,
        reservation_id: str,
        context,
        source_model: Any,
    ) -> PlannerBudgetReservation | None:
        planner = getattr(source_model, "plan_invocation", None)
        if not callable(planner):
            return None
        try:
            planned = planner(
                context,
                (),
                remaining_budget=self.planner_remaining_budget(),
            )
        except Exception as exc:  # noqa: BLE001 - provider planning failure is honest
            raise PlannerBudgetExhausted(str(exc)) from exc
        projected = (
            planned.get("projected_usage") if isinstance(planned, Mapping) else None
        )
        if not isinstance(projected, Mapping) or not projected:
            limits = self.effective_limits()
            if limits is not None and any(
                value is not None and float(value) > 0
                for value in (
                    limits.max_cost_usd,
                    limits.max_total_tokens,
                    limits.max_uncached_tokens,
                    limits.max_tool_calls,
                )
            ):
                raise PlannerBudgetExhausted(
                    "auxiliary planner call has no enforceable budget projection"
                )
            return None
        projected_budget = _usage_budget(projected)
        cap = self._auxiliary_cap_remaining()
        if projected_budget.cost_usd > cap["cost_usd"] + 1e-9:
            raise PlannerBudgetExhausted("auxiliary planner cost reserve exhausted")
        if projected_budget.total_tokens > cap["total_tokens"]:
            raise PlannerBudgetExhausted(
                "auxiliary planner total-token reserve exhausted"
            )
        if projected_budget.uncached_tokens > cap["uncached_tokens"]:
            raise PlannerBudgetExhausted(
                "auxiliary planner uncached-token reserve exhausted"
            )
        if self.ledger is not None and (
            projected_budget.cost_usd
            or projected_budget.total_tokens
            or projected_budget.tool_calls
        ):
            try:
                self.ledger.reserve_budget(
                    reservation_id,
                    self.root_instance_id,
                    max_cost_usd=projected_budget.cost_usd,
                    max_total_tokens=projected_budget.total_tokens,
                    max_uncached_tokens=projected_budget.uncached_tokens,
                    max_tool_calls=projected_budget.tool_calls,
                )
            except ExecutionBudgetReservationError as exc:
                raise PlannerBudgetExhausted(str(exc)) from exc
        return PlannerBudgetReservation(
            reservation_id=reservation_id,
            projected_usage=dict(projected),
        )

    def record_planner_usage(
        self,
        usage: Mapping[str, Any] | None,
        *,
        reservation: PlannerBudgetReservation | None,
    ) -> dict[str, Any]:
        actual = dict(usage or {})
        estimated = False
        if not actual and reservation is not None:
            actual = dict(reservation.projected_usage)
            actual["usage_estimated"] = True
            estimated = True
        elif actual:
            estimated = actual.get("usage_estimated") is True
        normalized = _usage_budget(actual)
        self._planner_spent["cost_usd"] += normalized.cost_usd
        self._planner_spent["total_tokens"] += normalized.total_tokens
        self._planner_spent["uncached_tokens"] += normalized.uncached_tokens
        if self.ledger is not None:
            self.ledger.record_model_usage(
                self.root_instance_id,
                actual,
            )
        if reservation is not None and self.ledger is not None:
            self.ledger.release_budget_reservation(reservation.reservation_id)
        return {
            **actual,
            "usage_estimated": estimated,
        }

    def worker_capacity(self) -> dict[str, int | float | None]:
        capacity = self._capacity()
        if self.ledger is None:
            return capacity
        limits = self.effective_limits()
        if limits is None:
            return capacity
        aux = self._auxiliary_cap_remaining()
        for metric, limit, aux_key in (
            ("cost_usd", limits.max_cost_usd, "cost_usd"),
            ("total_tokens", limits.max_total_tokens, "total_tokens"),
            ("uncached_tokens", limits.max_uncached_tokens, "uncached_tokens"),
            ("tool_calls", limits.max_tool_calls, None),
        ):
            if capacity.get(metric) is None:
                continue
            floor = aux.get(aux_key, 0.0) if aux_key is not None else 0.0
            if not limit:
                floor = 0.0
            capacity[metric] = max(0.0, float(capacity[metric]) - float(floor))
        return capacity

    def requested_intent_budget(self) -> TaskBudget:
        limits = self.effective_limits()
        wall = self.config.max_intent_wall_seconds
        if limits is None:
            return TaskBudget(wall_seconds=wall)
        ratio = self.config.max_single_intent_budget_ratio
        cost = float(limits.max_cost_usd or 0.0) * ratio
        total = int(float(limits.max_total_tokens or 0) * ratio)
        uncached = int(float(limits.max_uncached_tokens or 0) * ratio)
        tool_calls = int(float(limits.max_tool_calls or 0) * ratio)
        if total <= 0 and uncached > 0:
            total = uncached
        uncached = min(uncached, total)
        return TaskBudget(
            cost_usd=cost,
            total_tokens=total,
            uncached_tokens=uncached,
            tool_calls=tool_calls,
            wall_seconds=wall,
        )

    def _share(
        self,
        capacity: int | float | None,
        requested: int | float,
        remaining_count: int,
    ) -> float:
        if capacity is None:
            return 0.0
        share = max(0.0, float(capacity)) / max(1, remaining_count)
        if requested > 0:
            share = min(share, float(requested))
        return share

    def grant_for_intent(
        self,
        intent: TaskIntent,
        *,
        remaining_count: int,
    ) -> TaskBudget:
        capacity = self.worker_capacity()
        requested = intent.requested_budget
        cost = self._share(
            capacity.get("cost_usd"),
            requested.cost_usd,
            remaining_count,
        )
        total = int(
            self._share(
                capacity.get("total_tokens"),
                requested.total_tokens,
                remaining_count,
            )
        )
        uncached = int(
            self._share(
                capacity.get("uncached_tokens"),
                requested.uncached_tokens,
                remaining_count,
            )
        )
        tool_calls = int(
            self._share(
                capacity.get("tool_calls"),
                requested.tool_calls,
                remaining_count,
            )
        )
        if total <= 0 and uncached > 0:
            total = uncached
        uncached = min(uncached, total)
        wall = min(
            self.config.max_intent_wall_seconds,
            requested.wall_seconds
            if requested.wall_seconds > 0
            else self.config.max_intent_wall_seconds,
        )
        return TaskBudget(
            cost_usd=round(cost, 9),
            total_tokens=total,
            uncached_tokens=uncached,
            tool_calls=tool_calls,
            wall_seconds=wall,
        )

    def register_worker(
        self,
        worker_instance_id: str,
        grant: TaskBudget,
    ) -> None:
        if self.ledger is None:
            return
        self.ledger.register_instance(
            worker_instance_id,
            ExecutionBudgetLimits(
                max_cost_usd=grant.cost_usd or None,
                max_total_tokens=grant.total_tokens or None,
                max_uncached_tokens=grant.uncached_tokens or None,
                max_tool_calls=grant.tool_calls or None,
            ),
        )

    def usage_for_worker(
        self,
        worker_instance_id: str,
        *,
        wall_seconds: int,
    ) -> TaskBudget:
        if self.ledger is None:
            return TaskBudget(wall_seconds=max(0, wall_seconds))
        return _usage_budget(
            self.ledger.usage(worker_instance_id),
            wall_seconds=wall_seconds,
        )

    def reconciled_usage_for_worker(
        self,
        worker_instance_id: str,
        *,
        wall_seconds: int,
    ) -> TaskBudget | None:
        if self.ledger is None:
            return TaskBudget(wall_seconds=max(0, wall_seconds))
        usage = self.ledger.instance_usage(worker_instance_id)
        if usage is None:
            return None
        return _usage_budget(usage, wall_seconds=max(0, wall_seconds))

    def restore_unreconciled_reservation(self, lease) -> None:
        if self.ledger is None:
            return
        budget = lease.reserved_budget
        if not any(
            (
                budget.cost_usd,
                budget.total_tokens,
                budget.tool_calls,
            )
        ):
            return
        self.ledger.reserve_budget(
            lease.lease_id,
            lease.worker_instance_id,
            max_cost_usd=budget.cost_usd,
            max_total_tokens=budget.total_tokens,
            max_uncached_tokens=budget.uncached_tokens,
            max_tool_calls=budget.tool_calls,
        )

    def below_single_worker_threshold(self) -> bool:
        limits = self.effective_limits()
        if limits is None:
            return False
        capacity = self.worker_capacity()
        ratios: list[float] = []
        for limit, remaining in (
            (limits.max_cost_usd, capacity.get("cost_usd")),
            (limits.max_total_tokens, capacity.get("total_tokens")),
            (limits.max_uncached_tokens, capacity.get("uncached_tokens")),
            (limits.max_tool_calls, capacity.get("tool_calls")),
        ):
            if limit and remaining is not None and float(limit) > 0:
                ratios.append(max(0.0, float(remaining)) / float(limit))
        if not ratios:
            return False
        return min(ratios) < self.config.single_worker_budget_threshold_ratio


__all__ = [
    "PlannerBudgetExhausted",
    "PlannerBudgetReservation",
    "TaskSolvingBudget",
]
