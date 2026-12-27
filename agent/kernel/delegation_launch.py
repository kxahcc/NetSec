"""Build one bounded delegation request from an accepted model action."""

from __future__ import annotations

from typing import Any

from netsec_runtime_v3_contracts import (
    DelegationBudget,
    DelegationRequest,
    MAX_AGENT_TOKEN_BUDGET,
    TaskSpec,
)

from agent.kernel.execution_budget import (
    ExecutionBudgetLedger,
    execution_budget_remaining,
)


def build_delegation_launch(
    *,
    action: Any,
    task: TaskSpec,
    run_id: str,
    step: int,
    max_steps: int,
    policy: Any,
    execution_budget: ExecutionBudgetLedger | None,
) -> tuple[DelegationRequest, DelegationBudget]:
    remaining = execution_budget_remaining(
        execution_budget,
        task=task,
        run_id=run_id,
    )
    remaining_tokens = remaining.get("total_tokens")
    remaining_cost = remaining.get("cost_usd")
    token_budget = (
        min(int(remaining_tokens), MAX_AGENT_TOKEN_BUDGET)
        if isinstance(remaining_tokens, (int, float)) and remaining_tokens > 0
        else None
    )
    budget = DelegationBudget(
        max_steps=policy.max_steps_per_delegation,
        remaining_parent_steps=max(0, max_steps - step - 1),
        model_route_id=action.model_route_id,
        max_tokens=token_budget,
        max_cost_usd=(
            float(remaining_cost)
            if isinstance(remaining_cost, (int, float))
            and remaining_cost > 0
            else None
        ),
    )
    request = DelegationRequest(
        role=action.role,
        objective=action.objective,
        context=action.context,
        preset_id=action.preset_id,
        reasoning_effort=action.reasoning_effort,
        model_route_id=action.model_route_id,
        max_steps=(
            min(action.max_steps, policy.max_steps_per_delegation)
            if action.max_steps > 0
            else None
        ),
        max_tokens=action.max_tokens,
        max_cost_usd=action.max_cost_usd,
    )
    return request, budget


__all__ = ["build_delegation_launch"]
