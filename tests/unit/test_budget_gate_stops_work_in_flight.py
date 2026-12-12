"""The engagement budget gate has to reach the claim that is already running.

The gate is evaluated per poll, so it can only refuse *new* claims.  A claim already in
flight kept calling the model until its own per-task budget ran out: measured on the second
authorized full run (r28, 2026-09-21) the pool auto-paused at the $0.05 cost gate and the run
spent $0.0417 more across 12 further model calls.  "Paused" is a statement about spending, so
it has to stop the spending that is happening, not only the spending that has not started.

Three pins, each of which fails without its fix:

1. the budget pause signals the engagement's in-flight claims;
2. the reason names the dimension that ran out (a cost stop must not send the operator to the
   token budget);
3. the runner's reason table and the daemon's reason producer agree, so a rename cannot turn
   a budget stop into an unclassified ``worker_stopped``.
"""

from __future__ import annotations

from netsec_control_plane.agent_interrupts import agent_task_interrupt_requested
from netsec_legacy_v2_runtime.agent_worker_daemon import (
    AgentWorkerDaemon,
    AgentWorkerDaemonConfig,
    _budget_interrupt_reason,
)
from netsec_legacy_v2_runtime.agent_worker_runner import (
    _ENGAGEMENT_BUDGET_INTERRUPT_CATEGORIES,
    engagement_budget_interrupt,
)


class _BudgetClient:
    """A control plane that holds one running claim and two rows nobody is executing."""

    def __init__(self) -> None:
        self.puts: list[tuple[str, dict[str, object]]] = []

    def put_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        self.puts.append((path, payload))
        return {"policy": payload}

    def get_json(self, path: str) -> dict[str, object]:
        if path.endswith("/agent-runtime/worker-pool"):
            return {"policy": {"enabled": True, "paused": False}}
        return {
            "tasks": [
                {"task_id": "task.running.eng-x", "status": "running"},
                {"task_id": "task.leased.eng-x", "status": "leased"},
                {"task_id": "task.ready.eng-x", "status": "ready"},
                {"task_id": "task.done.eng-x", "status": "completed"},
            ]
        }

    def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        return {"event": {}}


def _daemon() -> AgentWorkerDaemon:
    return AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))


def test_a_budget_pause_signals_the_claims_already_in_flight() -> None:
    daemon = _daemon()
    client = _BudgetClient()

    daemon._pause_engagement_on_budget_exhaustion(
        client, "eng-x", "engagement cost budget exhausted"
    )

    assert [payload.get("paused") for _path, payload in client.puts] == [True]
    requested, reason = agent_task_interrupt_requested("eng-x", "task.running.eng-x")
    assert requested is True, "the running claim was never told to stop"
    assert reason == "engagement_cost_budget_exhausted"
    requested_leased, _ = agent_task_interrupt_requested("eng-x", "task.leased.eng-x")
    assert requested_leased is True, "a leased claim spends the same money as a running one"
    for untouched in ("task.ready.eng-x", "task.done.eng-x"):
        assert agent_task_interrupt_requested("eng-x", untouched)[0] is False, (
            f"{untouched} holds no claim; signalling it would interrupt a later claim"
        )


def test_the_reason_names_the_dimension_that_ran_out() -> None:
    assert _budget_interrupt_reason("engagement cost budget exhausted") == (
        "engagement_cost_budget_exhausted"
    )
    assert _budget_interrupt_reason("uncached token budget exhausted") == (
        "engagement_uncached_budget_exhausted"
    )
    assert _budget_interrupt_reason("tool-call budget exhausted") == (
        "engagement_tool_budget_exhausted"
    )


def test_the_runner_understands_every_reason_the_daemon_produces() -> None:
    produced = {
        _budget_interrupt_reason("uncached token budget exhausted"),
        _budget_interrupt_reason("engagement cost budget exhausted"),
        _budget_interrupt_reason("tool-call budget exhausted"),
    }
    assert produced <= set(_ENGAGEMENT_BUDGET_INTERRUPT_CATEGORIES), (
        "the daemon sends a budget reason the runner does not classify: "
        f"{sorted(produced - set(_ENGAGEMENT_BUDGET_INTERRUPT_CATEGORIES))}"
    )
    for reason in sorted(produced):
        stop = engagement_budget_interrupt(reason)
        assert stop is not None and stop[0] == reason and stop[1].endswith("budget_exhausted")
    assert engagement_budget_interrupt("agent_message") is None
    assert engagement_budget_interrupt("engagement_tool_budget_exhausted") == (
        "engagement_tool_budget_exhausted",
        "tool_budget_exhausted",
    )
