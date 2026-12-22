from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.unit.g53a_metrics_support import (  # noqa: E402
    run_compaction_target,
    run_latency_percentiles,
    run_missing_telemetry,
    run_steady_context_cost,
)
from agent.harness.context_compaction import (  # noqa: E402
    COMPACTION_TARGET_RATIO,
    restore_context_compaction_state,
)
from agent.harness.harness_latency_metrics import ToolLatencyState  # noqa: E402
from agent.harness.harness_metrics import project_harness_metrics  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    RunEvent,
    RunEventType,
    TaskSpec,
)


def _event(
    sequence: int,
    event_type: RunEventType,
    payload: dict,
    *,
    run_id: str = "run-latency-state",
    occurred_at: datetime | None = None,
) -> RunEvent:
    return RunEvent(
        event_id=f"event-{sequence}",
        run_id=run_id,
        sequence=sequence,
        event_type=event_type,
        occurred_at=occurred_at or datetime(2026, 1, 1, tzinfo=timezone.utc),
        payload=payload,
    )


def _task(*, window_tokens: int = 1_000_000) -> TaskSpec:
    return TaskSpec(
        task_id="task-g53a-backcompat",
        objective="Verify G5.3A metric compatibility.",
        task_type="general",
        target="https://target.test",
        metadata={"max_context_tokens": window_tokens},
    )


def test_real_kernel_steady_workload_projects_unified_cost_cache_context_and_latency(
    tmp_path: Path,
) -> None:
    result = run_steady_context_cost(tmp_path, run_id="run-g53a-steady-unit")
    report = result["report"]

    assert result["status"] == "succeeded"
    assert result["event_counts"] == {
        "model.decision": 7,
        "tool.started": 6,
        "tool.completed": 6,
        "tool.failed": 0,
        "context.compacted": 1,
        "run.finished": 1,
    }
    assert result["summary"] == {
        "turn_count": 7,
        "model_calls": 7,
        "prompt_tokens": 1_520_000,
        "cached_prompt_tokens": 1_140_000,
        "uncached_prompt_tokens": 380_000,
        "completion_tokens": 700,
        "cache_hit_rate": 0.75,
        "estimated_cost_usd": 0.0035,
        "contract_failure_count": 0,
        "duplicate_action_count": 0,
    }
    assert report["status"] == "passed"
    assert report["cache"] == {
        "agent_invocations": 7,
        "measured_samples": 7,
        "agent_cache_samples": 7,
        "missing_telemetry_samples": 0,
        "measured_prompt_tokens": 1_520_000,
        "measured_cached_prompt_tokens": 1_140_000,
        "overall_cache_hit_rate": 0.75,
        "cold_start_samples": 1,
        "steady_state_samples": 6,
        "steady_state_prompt_tokens": 1_200_000,
        "steady_state_cached_prompt_tokens": 1_140_000,
        "steady_state_cache_hit_rate": 0.95,
    }
    context = report["context"]
    assert context["window_tokens"] == 1_000_000
    assert context["watermark_tokens"] == 320_000
    assert context["model_decisions"] == 7
    assert context["samples"] == 7
    assert context["missing_samples"] == 0
    assert context["stable_prefix_changes"] == 0
    assert context["compaction_count"] == 1
    assert context["over_watermark_samples"] == 4
    assert context["max_prompt_to_watermark_ratio"] == 1.0
    assert context["max_compaction_retained_ratio"] <= COMPACTION_TARGET_RATIO
    assert context["compaction_target_overrun_count"] == 0

    latency = report["tool_latency"]
    assert latency["samples"] == 6
    assert latency["failed_samples"] == 0
    assert latency["in_flight_samples"] == 0
    assert latency["missing_samples"] == 0
    assert latency["min_ms"] >= 0.0
    assert latency["min_ms"] <= latency["p50_ms"] <= latency["p95_ms"]
    assert latency["p95_ms"] == latency["max_ms"]
    assert latency["total_ms"] == pytest.approx(latency["mean_ms"] * 6, abs=0.006)
    assert latency["slowest_capability_id"].startswith("fixture.")
    assert all(gate["status"] != "failed" for gate in report["gates"])


def test_missing_telemetry_stays_none_and_not_measured_without_zero_filling(
    tmp_path: Path,
) -> None:
    result = run_missing_telemetry(tmp_path, run_id="run-g53a-missing-unit")
    report = result["report"]

    assert result["status"] == "incomplete_telemetry"
    assert report["status"] == "incomplete"
    cache = report["cache"]
    assert cache["agent_invocations"] == 1
    assert cache["measured_samples"] == 0
    assert cache["missing_telemetry_samples"] == 1
    assert cache["overall_cache_hit_rate"] is None
    assert cache["steady_state_cache_hit_rate"] is None

    context = report["context"]
    assert context["model_decisions"] == 1
    assert context["samples"] == 0
    assert context["missing_samples"] == 1
    assert context["max_compaction_retained_ratio"] is None
    gates = {gate["gate_id"]: gate["status"] for gate in report["gates"]}
    assert gates["steady_state_cache_hit_rate"] == "not_measured"
    assert gates["context_sample_coverage"] == "not_measured"

    latency = report["tool_latency"]
    assert latency["samples"] == 0
    assert latency["in_flight_samples"] == 1
    assert latency["missing_samples"] == 2
    for field in ("min_ms", "mean_ms", "p50_ms", "p95_ms", "max_ms"):
        assert latency[field] is None
    assert latency["total_ms"] == 0.0
    assert latency["slowest_capability_id"] == ""


def test_compaction_target_records_25_percent_watermark_goal_and_preserves_tail(
    tmp_path: Path,
) -> None:
    normal = run_compaction_target(tmp_path)
    compaction = normal["compaction"]
    assert compaction["watermark_tokens"] == 316_800
    assert compaction["target_tokens"] == 79_200
    assert compaction["retained_estimated_tokens"] <= compaction["target_tokens"]
    assert compaction["target_met"] is True
    assert compaction["overrun_reason"] == ""
    context = normal["report"]["context"]
    assert context["window_tokens"] == 900_000
    assert context["watermark_tokens"] == 316_800
    assert context["max_compaction_retained_ratio"] <= COMPACTION_TARGET_RATIO
    assert context["compaction_target_overrun_count"] == 0

    unsplittable = run_compaction_target(tmp_path, unsplittable=True)
    oversized = unsplittable["compaction"]
    assert oversized["watermark_tokens"] == 2_000
    assert oversized["target_tokens"] == 500
    assert oversized["retained_estimated_tokens"] > oversized["target_tokens"]
    assert oversized["target_met"] is False
    assert oversized["overrun_reason"] == "unsplittable_minimum_tail"
    assert oversized["retained_entry_count"] == 2
    assert oversized["through_entry_count"] % 2 == 0
    assert unsplittable["report"]["context"]["compaction_target_overrun_count"] == 1


def test_latency_percentiles_cover_failed_inflight_orphan_invalid_and_reversed_events(
    tmp_path: Path,
) -> None:
    latency = run_latency_percentiles(tmp_path)["report"]["tool_latency"]
    assert latency == {
        "samples": 5,
        "failed_samples": 1,
        "in_flight_samples": 1,
        "missing_samples": 3,
        "min_ms": 10.0,
        "mean_ms": 220.0,
        "p50_ms": 30.0,
        "p95_ms": 1_000.0,
        "max_ms": 1_000.0,
        "total_ms": 1_100.0,
        "slowest_capability_id": "fixture.delta",
    }


def test_latency_projection_requires_both_invocation_timestamps_and_identity() -> None:
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = (
        _event(
            1,
            RunEventType.TOOL_STARTED,
            {
                "action_id": "action-duplicate",
                "capability_id": "fixture.original",
                "invocation": {"started_at": start.isoformat()},
            },
        ),
        _event(
            2,
            RunEventType.TOOL_STARTED,
            {
                "action_id": "action-duplicate",
                "capability_id": "fixture.duplicate",
                "invocation": {
                    "started_at": (start + timedelta(milliseconds=20)).isoformat()
                },
            },
        ),
        _event(
            3,
            RunEventType.TOOL_COMPLETED,
            {
                "action_id": "action-duplicate",
                "capability_id": "fixture.original",
                "invocation": {
                    "completed_at": (start + timedelta(milliseconds=100)).isoformat()
                },
            },
        ),
        _event(
            4,
            RunEventType.TOOL_STARTED,
            {"action_id": "action-no-start-time", "capability_id": "fixture.invalid"},
        ),
        _event(
            5,
            RunEventType.TOOL_COMPLETED,
            {
                "action_id": "action-no-start-time",
                "capability_id": "fixture.invalid",
                "invocation": {
                    "completed_at": (start + timedelta(milliseconds=120)).isoformat()
                },
            },
        ),
        _event(
            6,
            RunEventType.TOOL_STARTED,
            {"invocation": {"started_at": start.isoformat()}},
        ),
        _event(
            7,
            RunEventType.TOOL_COMPLETED,
            {
                "invocation": {
                    "completed_at": (start + timedelta(milliseconds=130)).isoformat()
                }
            },
        ),
        _event(
            8,
            RunEventType.TOOL_STARTED,
            {
                "action_id": "action-inflight",
                "capability_id": "fixture.inflight",
                "invocation": {"started_at": start.isoformat()},
            },
        ),
    )
    state = ToolLatencyState()
    for event in events:
        state.observe_event(event)
    metrics = state.metrics()
    assert metrics.samples == 1
    assert metrics.in_flight_samples == 1
    assert metrics.missing_samples == 4
    assert metrics.p50_ms == 100.0
    assert metrics.p95_ms == 100.0
    assert metrics.slowest_capability_id == "fixture.original"


def test_legacy_v1_compaction_restores_without_inventing_target_measurements() -> None:
    run_id = "run-legacy-compaction"
    compacted_at = datetime(2026, 1, 1, tzinfo=timezone.utc).isoformat()
    legacy = {
        "schema_version": "netsec.runtime_v3_context_compaction/1",
        "run_id": run_id,
        "generation": 1,
        "through_entry_count": 2,
        "through_turn": 0,
        "trigger_reason": "entries",
        "trigger_prompt_tokens": 0,
        "retained_entry_count": 2,
        "summary": {"checkpoint": "legacy"},
        "compacted_at": compacted_at,
    }
    event = _event(
        1,
        RunEventType.CONTEXT_COMPACTED,
        {"generation": 1, "compaction": legacy},
        run_id=run_id,
    )
    restored, last_prompt = restore_context_compaction_state(
        events=(event,),
        checkpoint=None,
        run_id=run_id,
        transcript_entry_count=4,
    )
    assert restored is not None
    assert restored.generation == 1
    assert restored.watermark_tokens == 0
    assert restored.target_tokens == 0
    assert restored.retained_estimated_tokens == 0
    assert restored.target_met is None
    assert restored.overrun_reason == ""
    assert last_prompt == 0

    report = project_harness_metrics((event,), _task())
    assert report.context.compaction_count == 1
    assert report.context.max_compaction_retained_ratio is None
    assert report.context.compaction_target_overrun_count == 0
