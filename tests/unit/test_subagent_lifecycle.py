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
