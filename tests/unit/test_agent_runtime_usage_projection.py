from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.agent_runtime import (  # noqa: E402
    _evidence_refs_from_events,
    _reconcile_run_agent_usage_from_tool_loop_events,
)


def _task(task_id: str, metadata: dict[str, object]) -> SimpleNamespace:
    def model_copy(*, update: dict[str, object]) -> SimpleNamespace:
        return _task(task_id, dict(update["metadata"]))  # type: ignore[arg-type]

    return SimpleNamespace(task_id=task_id, metadata=metadata, model_copy=model_copy)


def _event(task_id: str, metadata: dict[str, object]) -> SimpleNamespace:
    return SimpleNamespace(
        event_type="agent_runtime.tool_loop_turn_recorded",
        payload={"task_id": task_id, "metadata": metadata},
    )


def test_latest_tool_loop_usage_survives_empty_boundary_update() -> None:
    task = _task(
        "run-agent",
        {
            "target_agent_task": True,
            "host_target_loop": True,
            "target_phase": "verify",
            "run_cumulative_llm_tokens": 0,
        },
    )
    events = (
        _event(
            "run-agent",
            {
                "run_cumulative_llm_tokens": 1_377_513,
                "run_cumulative_tool_calls": 8,
                "target_phase_model_call_count": {"verify": 3},
                "target_phase_uncached_tokens": {"verify": 22_467},
            },
        ),
        _event("run-agent", {"auto_continue_reason": "max_turns_reached"}),
    )

    result = _reconcile_run_agent_usage_from_tool_loop_events((task,), events=events)

    assert result[0].metadata["run_cumulative_llm_tokens"] == 1_377_513
    assert result[0].metadata["run_cumulative_tool_calls"] == 8
    assert result[0].metadata["target_phase_model_call_count"]["verify"] == 3
    assert result[0].metadata["target_phase_uncached_tokens"]["verify"] == 22_467


def test_usage_projection_applies_only_to_persistent_run_agents() -> None:
    task = _task("plain-worker", {"source": "worker"})
    events = (
        _event("plain-worker", {"run_cumulative_llm_tokens": 999}),
    )

    result = _reconcile_run_agent_usage_from_tool_loop_events((task,), events=events)

    assert "run_cumulative_llm_tokens" not in result[0].metadata


def test_evidence_projection_reads_nested_host_result_envelopes() -> None:
    events = (
        SimpleNamespace(
            evidence_refs=(),
            payload={
                "recent_results": [
                    {
                        "result": {
                            "evidence_refs": [
                                {"evidence_id": "evidence_host_1"},
                                {"evidence_id": "evidence_host_2"},
                            ]
                        }
                    }
                ]
            },
        ),
    )

    assert _evidence_refs_from_events(events) == (
        "evidence_host_1",
        "evidence_host_2",
    )
