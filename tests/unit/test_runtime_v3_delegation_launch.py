from __future__ import annotations

from types import SimpleNamespace

from agent.kernel.delegation_launch import build_delegation_launch
from agent.kernel.execution_budget import (
    ExecutionBudgetLedger,
    ExecutionBudgetLimits,
)
from netsec_runtime_v3_contracts import MAX_AGENT_TOKEN_BUDGET, TaskSpec


def _action() -> SimpleNamespace:
    return SimpleNamespace(
        role="cryptography_analyst",
        objective="Recover the challenge key.",
        context="Use only the supplied public material.",
        preset_id="assessment",
        reasoning_effort="high",
        model_route_id="",
        max_steps=8,
        max_tokens=None,
        max_cost_usd=None,
    )


def _task() -> TaskSpec:
    return TaskSpec(
        task_id="parent-task",
        objective="Coordinate the challenge.",
        task_type="ctf",
        agent_instance_id="run-1-root",
    )


def test_delegation_budget_clamps_parent_remaining_tokens_to_contract_limit() -> None:
    ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(max_total_tokens=6_000_000),
        root_instance_id="run-1-root",
    )

    request, budget = build_delegation_launch(
        action=_action(),
        task=_task(),
        run_id="run-1",
        step=0,
        max_steps=96,
        policy=SimpleNamespace(max_steps_per_delegation=8),
        execution_budget=ledger,
    )

    assert request.max_tokens is None
    assert budget.max_tokens == MAX_AGENT_TOKEN_BUDGET == 2_000_000


def test_delegation_budget_preserves_tighter_parent_remaining_tokens() -> None:
    ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(max_total_tokens=1_250_000),
        root_instance_id="run-1-root",
    )

    _request, budget = build_delegation_launch(
        action=_action(),
        task=_task(),
        run_id="run-1",
        step=1,
        max_steps=96,
        policy=SimpleNamespace(max_steps_per_delegation=8),
        execution_budget=ledger,
    )

    assert budget.max_tokens == 1_250_000


def test_delegation_budget_keeps_unbounded_parent_explicitly_unbounded() -> None:
    ledger = ExecutionBudgetLedger(root_instance_id="run-1-root")

    _request, budget = build_delegation_launch(
        action=_action(),
        task=_task(),
        run_id="run-1",
        step=0,
        max_steps=10,
        policy=SimpleNamespace(max_steps_per_delegation=8),
        execution_budget=ledger,
    )

    assert budget.max_tokens is None
