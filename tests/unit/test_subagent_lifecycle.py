"""Sub-agent lifecycle readings (design review 06 §4.4)."""

from __future__ import annotations

from netsec_control_plane.subagent_lifecycle import (
    collect_subagents,
    summarize_subagents,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _created(task_id: str, parent: str, *, profile: str = "sql_injection_validator") -> _Event:
    return _Event(
        "agent_runtime.task_created",
        {
            "task": {
                "task_id": task_id,
                "parent_task_id": parent,
                "worker_kind": "safe_validation",
                "metadata": {"profile_id": profile},
            }
        },
    )


def test_never_executed_subagents_are_counted() -> None:
    events = [
        _created("child-1", "root"),
        _Event("agent_runtime.task_updated", {"task_id": "child-1", "update": {"status": "cancelled"}}),
    ]
    tasks = collect_subagents(events)
    summary = summarize_subagents(tasks)
    assert summary["subagent_spawned_count"] == 1
    assert summary["subagent_never_executed_count"] == 1
    assert summary["subagent_executed_count"] == 0


def test_projection_tasks_with_a_parent_are_not_subagents() -> None:
    """r12 (2026-09-16): the Host stage materialises one projection task per node
    with the run agent as parent.  Counting "has a parent" reported 17 spawned
    sub-agents that were never leased -- they are deliberately never claimable --
    which is a false "produced but never executed" alarm that hides whether any
    real sub-agent was spawned at all.
    """

    events = [
        _Event(
            "agent_runtime.task_created",
            {
                "task": {
                    "task_id": "host_stage.run.eng-1.l3_safe_validation",
                    "parent_task_id": "host_stage.run.eng-1.run_agent",
                    "worker_kind": "host_pentest",
                    "metadata": {
                        "source": "host_stage_langgraph_materializer",
                        "execution_owner": "projection_only",
                    },
                }
            },
        ),
        _Event(
            "agent_runtime.task_created",
            {
                "task": {
                    "task_id": "task.web.safe_validation.eng-1",
                    "parent_task_id": "derived.supervisor.root.eng-1",
                    "worker_kind": "safe_validation",
                    "metadata": {"source": "derived_projection", "execution_owner": "projection_only"},
                }
            },
        ),
        _created("child-real", "root"),
    ]

    summary = summarize_subagents(collect_subagents(events))
    assert summary["subagent_spawned_count"] == 1, "only the real child is a sub-agent"
    assert summary["subagent_never_executed_count"] == 0


def test_results_without_a_parent_decision_are_flagged() -> None:
    events = [
        _created("child-1", "root"),
        _Event("agent_runtime.task_leased", {"task_id": "child-1"}),
        _Event(
            "agent_runtime.worker_reported",
            {"task_id": "child-1", "findings": [{"title": "candidate"}], "status": "completed"},
        ),
        _Event("agent_runtime.task_updated", {"task_id": "child-1", "update": {"status": "completed"}}),
    ]
    tasks = collect_subagents(events)
    summary = summarize_subagents(tasks)
    assert summary["subagent_executed_count"] == 1
    assert summary["subagent_results_reported_count"] == 1
    assert summary["unconsumed_subagent_result_count"] == 1, "producing but not using is the alarm"

    consumed = summarize_subagents(
        collect_subagents(events),
        [{"task_id": "child-1", "decision": "accepted", "reason": "evidence ref bound to channel"}],
    )
    assert consumed["unconsumed_subagent_result_count"] == 0
    assert consumed["subagent_results_consumed_count"] == 1
    assert consumed["consumed_without_reason"] == []


def test_agent_graph_completion_and_inbox_consumption_are_counted() -> None:
    events = [
        _created("child-1", "root"),
        _Event("agent_runtime.task_leased", {"task_id": "child-1"}),
        _Event(
            "agent_graph.completed",
            {
                "task_id": "child-1",
                "message_id": "msg-1",
                "findings": ["evidence:{\"verdict\":\"confirmed\"}"],
            },
        ),
        _Event(
            "agent_graph.message_consumed",
            {"message_id": "msg-1", "target_agent_id": "root"},
        ),
    ]

    summary = summarize_subagents(collect_subagents(events))

    assert summary["subagent_results_reported_count"] == 1
    assert summary["subagent_results_consumed_count"] == 1
    assert summary["unconsumed_subagent_result_count"] == 0


def test_consumption_without_a_reason_is_visible() -> None:
    events = [_created("child-1", "root"), _Event("agent_runtime.task_leased", {"task_id": "child-1"})]
    summary = summarize_subagents(
        collect_subagents(events), [{"task_id": "child-1", "decision": "rejected"}]
    )
    assert summary["consumed_without_reason"] == ["child-1"]


def test_root_tasks_are_not_subagents() -> None:
    events = [
        _Event("agent_runtime.task_created", {"task": {"task_id": "root", "worker_kind": "host_pentest"}})
    ]
    assert collect_subagents(events) == {}
