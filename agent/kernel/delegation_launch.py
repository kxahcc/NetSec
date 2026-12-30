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
    return build_delegation_launch_from_request(
        request=request,
        task=task,
        run_id=run_id,
        step=step,
        max_steps=max_steps,
        policy=policy,
        execution_budget=execution_budget,
    )


def build_delegation_launch_from_request(
    *,
    request: DelegationRequest,
    task: TaskSpec,
    run_id: str,
    step: int,
    max_steps: int,
    policy: Any,
    execution_budget: ExecutionBudgetLedger | None,
    sibling_count: int = 1,
) -> tuple[DelegationRequest, DelegationBudget]:
    """Build one bounded child launch from a concrete request.

    Parallel batches divide the remaining parent budget by sibling count so one
    child cannot consume every sibling's allowance. The shared execution ledger
    remains the final authority for the whole Run.
    """

    siblings = max(1, int(sibling_count))
    remaining = execution_budget_remaining(
        execution_budget,
        task=task,
        run_id=run_id,
    )
    remaining_tokens = remaining.get("total_tokens")
    remaining_cost = remaining.get("cost_usd")
    token_budget = None
    if isinstance(remaining_tokens, (int, float)) and remaining_tokens > 0:
        token_budget = min(
            max(1, int(remaining_tokens) // siblings),
            MAX_AGENT_TOKEN_BUDGET,
        )
    cost_budget = None
    if isinstance(remaining_cost, (int, float)) and remaining_cost > 0:
        cost_budget = round(max(0.0, float(remaining_cost) / siblings), 9)
    budget = DelegationBudget(
        max_steps=policy.max_steps_per_delegation,
        remaining_parent_steps=max(0, max_steps - step - 1),
        model_route_id=request.model_route_id,
        max_tokens=token_budget,
        max_cost_usd=cost_budget if cost_budget and cost_budget > 0 else None,
    )
    normalized_request = DelegationRequest(
        role=request.role,
        objective=request.objective,
        context=request.context,
        preset_id=request.preset_id,
        reasoning_effort=request.reasoning_effort,
        model_route_id=request.model_route_id,
        max_steps=(
            min(request.max_steps, policy.max_steps_per_delegation)
            if request.max_steps is not None and request.max_steps > 0
            else None
        ),
        max_tokens=request.max_tokens,
        max_cost_usd=request.max_cost_usd,
    )
    return normalized_request, budget


__all__ = [
    "build_delegation_launch",
    "build_delegation_launch_from_request",
]
