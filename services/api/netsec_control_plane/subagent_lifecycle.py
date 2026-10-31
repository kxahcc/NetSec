"""Sub-agent lifecycle and result hand-off.

A spawned sub-agent is only useful if three things hold, and each one is
observable in the recorded events:

1. it was **created with a binding** (a parent task and a worker/profile) --
   an unbound spawn cannot be attributed or budgeted;
2. it actually **executed** (a lease/attempt happened) -- r11 created four
   validators that were never leased and nobody noticed;
3. its result was **consumed** by the parent (a decision with a reason), not
   merely logged.

This module reads those facts out of the event stream and reports the counts,
including ``unconsumed_subagent_result_count``, which is the number that turns
"we fanned out" into "we fanned out and used nothing".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

SUBAGENT_LIFECYCLE_SCHEMA_VERSION = "netsec.subagent_lifecycle/1"

_TERMINAL_OK = {"completed", "succeeded"}
_TERMINAL_DEAD = {"cancelled", "failed", "superseded", "expired"}

#: A task that exists only as a read-model is not a sub-agent.  The runtime
#: materialiser creates one projection task per Host stage node with a parent
#: task, so counting "has a parent" alone reported 17 spawned sub-agents on the
# 2026-09-16 r12 run, none of which were ever leased (they are deliberately
#: never claimable) -- a false "produced but never executed" alarm that hid the
#: real question of whether any sub-agent was spawned at all.
_PROJECTION_METADATA_SOURCES = frozenset({"derived_projection", "host_stage_langgraph_materializer"})


def _is_projection_task(metadata: Mapping[str, Any]) -> bool:
    if str(metadata.get("execution_owner") or "").strip().lower() == "projection_only":
        return True
    return str(metadata.get("source") or "").strip().lower() in _PROJECTION_METADATA_SOURCES


@dataclass
class SubagentTask:
    task_id: str
    parent_task_id: str = ""
    worker_kind: str = ""
    profile_id: str = ""
    status: str = ""
    leased: bool = False
    reported_results: int = 0
    consumed: bool = False
    consume_decision: str = ""
    consume_reason: str = ""

    @property
    def executed(self) -> bool:
        return self.leased or self.reported_results > 0

    @property
    def never_executed_terminal(self) -> bool:
        return self.status in _TERMINAL_DEAD and not self.executed


def _payload_of(event: Any) -> Mapping[str, Any]:
    payload = (
        getattr(event, "payload", None)
        if not isinstance(event, Mapping)
        else event.get("payload")
    )
    if not isinstance(payload, Mapping):
        return {}
    nested = payload.get("payload")
    return nested if isinstance(nested, Mapping) else payload


def _event_type(event: Any) -> str:
    return str(
        getattr(event, "event_type", None)
        or (event.get("event_type") if isinstance(event, Mapping) else "")
        or ""
    )


def collect_subagents(events: Sequence[Any]) -> dict[str, SubagentTask]:
    """Every task that was created as a child of another task."""

    tasks: dict[str, SubagentTask] = {}
    completion_messages: dict[str, str] = {}
    for event in events:
        event_type = _event_type(event)
        body = _payload_of(event)
        if event_type == "agent_runtime.task_created":
            task = body.get("task") if isinstance(body.get("task"), Mapping) else body
            parent = str(task.get("parent_task_id") or "").strip()
            task_id = str(task.get("task_id") or "").strip()
            if not task_id or not parent:
                continue  # root tasks are not sub-agents
            metadata = task.get("metadata") if isinstance(task.get("metadata"), Mapping) else {}
            if _is_projection_task(metadata):
                continue  # a read-model with a parent is still not a sub-agent
            tasks[task_id] = SubagentTask(
                task_id=task_id,
                parent_task_id=parent,
                worker_kind=str(task.get("worker_kind") or ""),
                profile_id=str(metadata.get("profile_id") or metadata.get("subagent_profile") or ""),
            )
            continue
        if event_type == "agent_runtime.task_updated":
            task_id = str(body.get("task_id") or "").strip()
            update = body.get("update") if isinstance(body.get("update"), Mapping) else {}
            task = tasks.get(task_id)
            if task is None or not update:
                continue
            if update.get("status"):
                task.status = str(update.get("status"))
            if update.get("lease") or update.get("lease_id"):
                task.leased = True
            continue
        if event_type == "agent_runtime.task_leased":
            task_id = str(body.get("task_id") or "").strip()
            if task_id in tasks:
                tasks[task_id].leased = True
            continue
        if event_type in {"agent_runtime.worker_reported", "agent_runtime.tool_loop_turn_recorded"}:
            task_id = str(body.get("task_id") or "").strip()
            task = tasks.get(task_id)
            if task is None:
                continue
            findings = body.get("findings") or body.get("service_findings") or ()
            if isinstance(findings, (list, tuple)):
                task.reported_results += len(findings)
            judgements = body.get("evidence_judgements") or ()
            if isinstance(judgements, (list, tuple)):
                task.reported_results += len(judgements)
            continue
        if event_type == "agent_graph.completed":
            task_id = str(body.get("task_id") or "").strip()
            task = tasks.get(task_id)
            if task is None:
                continue
            findings = body.get("findings") or ()
            if isinstance(findings, (list, tuple)):
                task.reported_results += len(findings)
            message_id = str(body.get("message_id") or "").strip()
            if message_id:
                completion_messages[message_id] = task_id
            continue
        if event_type == "agent_graph.message_consumed":
            message_id = str(body.get("message_id") or "").strip()
            task_id = completion_messages.get(message_id, "")
            task = tasks.get(task_id)
            if task is None:
                continue
            task.consumed = True
            task.consume_decision = "inbox_consumed"
            task.consume_reason = "parent consumed the completion message"
    return tasks


def apply_usage_decisions(
    tasks: Mapping[str, SubagentTask],
    decisions: Iterable[Mapping[str, Any]],
) -> None:
    """Mark which sub-agent results the parent actually decided about."""

    for item in decisions:
        task_id = str(item.get("task_id") or item.get("subagent_task_id") or "").strip()
        task = tasks.get(task_id)
        if task is None:
            continue
        task.consumed = True
        task.consume_decision = str(item.get("decision") or "").strip()
        task.consume_reason = str(item.get("reason") or "").strip()


def summarize_subagents(
    tasks: Mapping[str, SubagentTask],
    decisions: Iterable[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Lifecycle readings, including the "produced but unused" alarm."""

    rows = list(tasks.values())
    apply_usage_decisions(tasks, decisions)
    unreasoned = [
        task.task_id
        for task in rows
        if task.consumed and not task.consume_reason
    ]
    return {
        "schema_version": SUBAGENT_LIFECYCLE_SCHEMA_VERSION,
        "subagent_spawned_count": len(rows),
        "subagent_executed_count": sum(1 for task in rows if task.executed),
        "subagent_never_executed_count": sum(
            1 for task in rows if task.never_executed_terminal
        ),
        "subagent_completed_count": sum(
            1 for task in rows if task.status in _TERMINAL_OK
        ),
        "subagent_results_reported_count": sum(task.reported_results for task in rows),
        "subagent_results_consumed_count": sum(1 for task in rows if task.consumed),
        "unconsumed_subagent_result_count": sum(
            1 for task in rows if task.executed and task.reported_results and not task.consumed
        ),
        "consumed_without_reason": unreasoned,
        "downstream_visible": len(rows) > 0,
    }
