from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeContextWindow,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
)
from netsec_control_plane.app import _host_stage_node_task_summaries  # noqa: E402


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


def _node_task(node_id: str) -> AgentRuntimeTask:
    return AgentRuntimeTask(
        task_id=f"task-{node_id}",
        engagement_id="eng-1",
        agent_role="host_pentest",
        title=node_id,
        objective="validate projection",
        status="completed",
        phase=node_id,
        worker_kind="host_pentest",
        host_run_id="host-1",
        metadata={
            "source": "host_stage_langgraph_materializer",
            "host_stage_node": node_id,
        },
        updated_at=datetime(2026, 10, 26, tzinfo=timezone.utc),
    )


def _snapshot() -> AgentRuntimeSnapshot:
    return AgentRuntimeSnapshot(
        engagement_id="eng-1",
        current_phase="host_high_risk_gate",
        current_task_id="task-host-high-risk-gate",
        tasks=(
            _node_task("host_high_risk_gate"),
            _node_task("l4_control_validation"),
        ),
        context_window=_window(),
        metrics={},
    )


def test_pending_gate_overrides_historical_node_records() -> None:
    records = {
        "host_high_risk_gate": {"dispatched": True, "concluded": True},
        "l4_control_validation": {"dispatched": True, "concluded": True},
    }

    historical = _host_stage_node_task_summaries(
        _snapshot(),
        "host-1",
        records,
    )
    projected = _host_stage_node_task_summaries(
        _snapshot(),
        "host-1",
        records,
        pending_node_id="host_high_risk_gate",
    )

    assert {item.node_id: item.status for item in historical} == {
        "host_high_risk_gate": "completed",
        "l4_control_validation": "completed",
    }
    assert {item.node_id: item.status for item in projected} == {
        "host_high_risk_gate": "waiting_user",
        "l4_control_validation": "planned",
    }
