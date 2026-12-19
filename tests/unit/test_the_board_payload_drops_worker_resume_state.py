"""The interactive runtime read must not ship the Agent Worker's resume buffer.

The Worker persists its own tool-loop transcript into task metadata so it can
continue a long task across claims.  That buffer is opaque replay state: no
console screen and no projection reads it.  It was still part of every
``/agent-runtime`` response, so the board polled half a megabyte of it while
rendering nothing from it (measured: 420 KB of an 842 KB payload on the fifth
acceptance run), and ``?lightweight=1`` -- the flag the console passes -- was
served the *raw* snapshot rather than the trimmed one.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeContextWindow,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
)
from netsec_control_plane.app_helpers import (  # noqa: E402
    _bounded_agent_runtime_snapshot_for_web,
)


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


def _task(metadata: dict) -> AgentRuntimeTask:
    return AgentRuntimeTask(
        task_id="task-1",
        engagement_id="eng-1",
        agent_role="host_pentest",
        title="run agent",
        objective="keep going",
        status="running",
        phase="host_pentest",
        worker_kind="host_pentest",
        metadata=metadata,
    )


def _snapshot(metadata: dict) -> AgentRuntimeSnapshot:
    return AgentRuntimeSnapshot(
        engagement_id="eng-1",
        current_phase="host_pentest",
        current_task_id="task-1",
        tasks=(_task(metadata),),
        context_window=_window(),
        metrics={},
    )


def test_the_web_projection_drops_the_resume_buffer_and_keeps_the_reading() -> None:
    snapshot = _snapshot(
        {
            "persisted_tool_loop_transcript": [{"turn": 1, "body": "x" * 5000}],
            "persisted_tool_loop_sent_message_heads": ["head"],
            "persisted_tool_loop_evidence_records": {
                "ev-1": {"artifact_uri": "artifacts/1.json", "artifact_hash": "sha256:1"}
            },
            "target_phase": "web_access_validation",
            "evidence_judgements": [{"evidence_id": "ev_tool_1"}],
        }
    )

    projected = _bounded_agent_runtime_snapshot_for_web(snapshot).tasks[0]

    assert "persisted_tool_loop_transcript" not in projected.metadata
    assert "persisted_tool_loop_sent_message_heads" not in projected.metadata
    assert "persisted_tool_loop_evidence_records" not in projected.metadata
    # The board keeps the phase reading; evidence objects remain in the
    # dedicated evidence projection instead of the task-board metadata.
    assert projected.metadata["target_phase"] == "web_access_validation"
    assert "evidence_judgements" not in projected.metadata
    # The projection copies; the authoritative in-process task keeps its buffer.
    assert "persisted_tool_loop_transcript" in snapshot.tasks[0].metadata


def test_a_task_without_resume_state_is_returned_unchanged() -> None:
    task = _task({"target_phase": "l1_service_recheck"})

    assert _bounded_agent_runtime_snapshot_for_web(
        _snapshot({"target_phase": "l1_service_recheck"})
    ).tasks[0].metadata == task.metadata
