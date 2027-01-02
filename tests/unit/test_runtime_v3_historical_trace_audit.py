from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "tests" / "tools"),
    str(ROOT / "packages" / "contracts"),
    str(ROOT / "services" / "control_plane"),
]

from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ActionKind,
    AgentAction,
    Observation,
    RunEventType,
    TaskSpec,
)
from runtime_v3_historical_trace_audit import (  # noqa: E402
    audit_historical_traces,
)


def _observation(
    *,
    run_id: str,
    step: int,
    source_capability: str,
    error_code: ActionErrorCode,
    summary: str,
) -> dict[str, object]:
    return Observation(
        observation_id=f"obs-{run_id}-{step}-{source_capability}",
        run_id=run_id,
        step=step,
        kind="tool_error",
        status="error",
        error_code=error_code,
        retryable=False,
        source_capability=source_capability,
        trust_level="capability",
        summary=summary,
    ).model_dump(mode="json")


def test_historical_trace_audit_mines_root_causes_without_mutating_database(
    tmp_path: Path,
) -> None:
    database = tmp_path / "historical" / "state" / "runtime-v3.sqlite3"
    run_id = "run-historical"
    task = TaskSpec(
        task_id="task-historical",
        objective="Audit a frozen security task trace.",
        task_type="general",
        agent_instance_id="root-agent",
    )
    store = RuntimeV3SQLiteStore(database)
    store.create_run(run_id, task)
    action = AgentAction(
        kind=ActionKind.OBSERVATION,
        observation="inspect target",
    ).model_dump(mode="json")
    for step, cached in ((0, 0), (1, 950)):
        store.append_event(
            run_id,
            RunEventType.MODEL_DECISION,
            {
                "step": step,
                "action_id": f"action-{step}",
                "action": action,
                "model_invocation": True,
                "agent_instance_id": "root-agent",
                "usage": {
                    "provider": "fixture-provider",
                    "model": "fixture-model",
                    "prompt_tokens": 1_000,
                    "cached_prompt_tokens": cached,
                    "uncached_prompt_tokens": 1_000 - cached,
                    "completion_tokens": 10,
                    "cache_telemetry_reported": True,
                    "estimated_cost_usd": 0.001,
                },
            },
            idempotency_key=f"model-{step}",
        )
    raw_failure = (
        r"FileNotFoundError: C:\\Users\\private\\artifact-0123456789abcdef "
        "password=do-not-leak"
    )
    store.append_event(
        run_id,
        RunEventType.TOOL_STARTED,
        {
            "capability_id": "exec.process.run",
            "call_id": "tool-call-1",
        },
        idempotency_key="tool-start",
    )
    store.append_event(
        run_id,
        RunEventType.TOOL_FAILED,
        {
            "capability_id": "exec.process.run",
            "summary": raw_failure,
            "invocation": {
                "capability_id": "exec.process.run",
                "error_code": ActionErrorCode.TRANSPORT_ERROR.value,
                "summary": raw_failure,
            },
        },
        idempotency_key="tool-failed",
    )
    store.append_event(
        run_id,
        RunEventType.OBSERVATION_RECORDED,
        {
            "observation": _observation(
                run_id=run_id,
                step=2,
                source_capability="artifact.read",
                error_code=ActionErrorCode.INVALID_ARGUMENT,
                summary="unknown artifact reference",
            )
        },
        idempotency_key="invalid-artifact",
    )
    store.append_event(
        run_id,
        RunEventType.OBSERVATION_RECORDED,
        {
            "observation": _observation(
                run_id=run_id,
                step=3,
                source_capability="exec.process.run",
                error_code=ActionErrorCode.INVALID_ARGUMENT,
                summary="path is outside the workspace",
            )
        },
        idempotency_key="invalid-path",
    )
    store.append_event(
        run_id,
        RunEventType.OBSERVATION_RECORDED,
        {
            "observation": _observation(
                run_id=run_id,
                step=4,
                source_capability="fixture.read",
                error_code=ActionErrorCode.TOOL_CRASHED,
                summary=(
                    "RuntimeError: disk unavailable password=do-not-leak "
                    r"at C:\\Users\\private\\cache"
                ),
            )
        },
        idempotency_key="tool-crashed",
    )
    store.close()
    before = hashlib.sha256(database.read_bytes()).hexdigest()

    report = audit_historical_traces(roots=(tmp_path,))

    assert hashlib.sha256(database.read_bytes()).hexdigest() == before
    assert report["read_only"] is True
    assert report["database_count"] == 1
    database_report = report["databases"][0]
    assert database_report["database"] == (
        "historical/state/runtime-v3.sqlite3"
    )
    assert database_report["run_count"] == 1
    run_report = database_report["runs"][0]
    assert run_report["model_calls"] == 2
    assert run_report["tool_calls"] == 1
    assert run_report["tool_failed_count"] == 1
    assert run_report["tool_crashed_count"] == 1
    assert run_report["invalid_argument_count"] == 2
    assert run_report["contract_failure_count"] == 2
    assert run_report["budget_overrun_count"] == 0
    assert run_report["cache"]["measured_samples"] == 2
    assert run_report["cache"]["steady_state_samples"] == 1
    assert run_report["cache"]["steady_state_cache_hit_rate"] == 0.95
    assert report["totals"]["tool_failed_count"] == 1
    assert report["totals"]["tool_crashed_count"] == 1
    assert report["totals"]["cache"]["steady_state_cache_hit_rate"] == 0.95

    failed = run_report["issue_classes"]["tool_failed"][0]
    assert failed["error_code"] == "transport_error"
    assert failed["capabilities"] == [
        {"capability_id": "exec.process.run", "count": 1}
    ]
    assert "<path>" in failed["normalized_error"]
    assert "C:\\Users\\private" not in failed["normalized_error"]
    invalid = {
        item["classification"]
        for item in run_report["issue_classes"]["invalid_argument"]
    }
    assert invalid == {
        "unknown_artifact_reference",
        "workspace_path_rejected",
    }
    serialized = json.dumps(report, ensure_ascii=False)
    assert "do-not-leak" not in serialized
    assert "Users" not in serialized


def test_historical_trace_audit_skips_non_runtime_sqlite_without_mutation(
    tmp_path: Path,
) -> None:
    database = tmp_path / "other.sqlite3"
    database.write_bytes(b"not a sqlite database")

    report = audit_historical_traces(roots=(tmp_path,))

    assert report["database_count"] == 0
    assert report["skipped_databases"]
    assert database.read_bytes() == b"not a sqlite database"


def test_historical_trace_audit_rejects_missing_explicit_database(
    tmp_path: Path,
) -> None:
    missing = tmp_path / "missing.sqlite3"

    report = audit_historical_traces(databases=(missing,))

    assert report["database_count"] == 0
    assert not missing.exists()
