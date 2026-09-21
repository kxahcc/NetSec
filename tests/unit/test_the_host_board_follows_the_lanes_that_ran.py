"""The Host node board must report the lanes that ran, not the rows that moved.

The persistent run agent owns the Host work, so executing a node does not move
that node's durable row.  Measured on the fifth acceptance run: the board said
``web_existence_validation`` and ``web_access_validation`` were ``planned`` and
then closed both as "not used on this route", while the same run held their
execution events, their concluded tool-loop turns and 149/148 validation refs.
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentEvent,
    AgentRuntimeContextWindow,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
)
from netsec_control_plane.app import _host_stage_node_task_summaries  # noqa: E402
from netsec_control_plane.app_helpers import _host_stage_node_records  # noqa: E402

RUN_ID = "host_run_1"


def _window() -> AgentRuntimeContextWindow:
    return AgentRuntimeContextWindow(
        schema_version="netsec.agent_context_window/1",
        strategy="lightweight",
        max_context_tokens=1,
        estimated_input_tokens=0,
        retained_tokens=0,
        compressed_tokens=0,
        raw_item_count=0,
        retained_item_count=0,
        compressed_item_count=0,
        overflow_state="ok",
        pinned_refs=(),
        sections=(),
    )


def _node_task(node_id: str, status: str) -> AgentRuntimeTask:
    return AgentRuntimeTask(
        task_id=f"host_stage.eng-1.{RUN_ID}.{node_id}",
        engagement_id="eng-1",
        agent_role="host_pentest",
        title=node_id,
        objective=node_id,
        status=status,
        phase="host_pentest",
        worker_kind="host_pentest",
        host_run_id=RUN_ID,
        metadata={"source": "host_stage_langgraph_materializer", "host_stage_node": node_id},
    )


def _snapshot(*tasks: AgentRuntimeTask) -> AgentRuntimeSnapshot:
    return AgentRuntimeSnapshot(
        engagement_id="eng-1",
        current_phase="host_pentest",
        current_task_id="",
        tasks=tuple(tasks),
        context_window=_window(),
        metrics={},
    )


def _event(event_type: str, payload: dict) -> AgentEvent:
    return AgentEvent(
        event_id=f"evt-{event_type}-{len(payload)}",
        engagement_id="eng-1",
        event_type=event_type,
        actor="test",
        run_id=RUN_ID,
        payload=payload,
        created_at=datetime.now(timezone.utc),
    )


def _board(snapshot: AgentRuntimeSnapshot, events: tuple[AgentEvent, ...]) -> dict[str, str]:
    return {
        summary.node_id: summary.status
        for summary in _host_stage_node_task_summaries(
            snapshot, RUN_ID, _host_stage_node_records(events)
        )
    }


def test_a_lane_that_executed_and_concluded_reads_completed() -> None:
    snapshot = _snapshot(
        _node_task("web_access_validation", "planned"),
        _node_task("l1_service_recheck", "planned"),
    )
    events = (
        _event(
            "agent_runtime.host_stage_node_executed",
            {"node_id": "web_access_validation", "status": "waiting_worker"},
        ),
        _event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "status": "completed",
                "metadata": {"host_stage_node": "web_access_validation"},
            },
        ),
    )

    board = _board(snapshot, events)

    assert board["web_access_validation"] == "completed"
    # Nothing dispatched this lane, so the row's own status still stands.
    assert board["l1_service_recheck"] == "planned"


def test_a_lane_dispatched_but_never_concluded_reads_interrupted() -> None:
    snapshot = _snapshot(_node_task("web_existence_validation", "planned"))
    events = (
        _event(
            "agent_runtime.host_stage_node_executed",
            {"node_id": "web_existence_validation", "status": "waiting_worker"},
        ),
    )

    assert _board(snapshot, events)["web_existence_validation"] == "interrupted"


def test_a_phase_name_is_not_a_node() -> None:
    """A worker report naming the phase must not create a board entry for it."""

    events = (
        _event(
            "agent_runtime.host_stage_node_executed",
            {"node_id": "host_pentest", "status": "completed"},
        ),
    )

    assert _host_stage_node_records(events) == {}


def test_the_board_is_unchanged_when_no_execution_was_recorded() -> None:
    snapshot = _snapshot(_node_task("l1_service_recheck", "cancelled"))

    assert _board(snapshot, ())["l1_service_recheck"] == "cancelled"
