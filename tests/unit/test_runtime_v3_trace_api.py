from __future__ import annotations

import sys
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "packages" / "contracts"),
    str(ROOT / "services" / "control_plane"),
]

from agent.runtime import (  # noqa: E402
    ArtifactStore,
    ModelExchangeTraceStore,
    RuntimeV3SQLiteStore,
)
from netsec_control_plane.route_runtime_v3 import (  # noqa: E402
    create_runtime_v3_router,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    RunEventType,
    TaskSpec,
    ToolInvocationTrace,
    TraceInvocationContext,
)


def _app(tmp_path: Path):
    database = tmp_path / "runtime-v3.sqlite3"
    run_id = "run-trace-api"
    run_id_two = "run-trace-api-two"
    store = RuntimeV3SQLiteStore(database)
    task = TaskSpec(
        task_id="task-trace-api",
        objective="Read trace projections.",
        task_type="general",
        metadata={"project_id": "project-trace-api"},
    )
    store.create_run(run_id, task)
    store.create_run(
        run_id_two,
        task.model_copy(update={"task_id": "task-trace-api-two"}),
    )
    artifact_root = tmp_path / "artifacts" / "_trace" / "task-trace-api"
    writer = ModelExchangeTraceStore(
        database,
        artifacts=ArtifactStore(artifact_root),
    )
    message = {"role": "user", "content": "Inspect the authorized target."}
    first = writer.start_exchange(
        TraceInvocationContext(
            trace_id=f"run:{run_id}",
            run_id=run_id,
            project_id="project-trace-api",
            agent_instance_id="root-agent",
            operation_id="agent.decide:1",
            step=3,
            attempt=1,
            role="main_agent",
        ),
        messages=(message,),
        request_options={"temperature": 0.1},
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    writer.complete_exchange(
        first.exchange_id,
        response={"message": {"content": "first"}},
        usage={"prompt_tokens": 30, "cached_prompt_tokens": 20},
        provider_request_id="provider-first",
    )
    second = writer.start_exchange(
        TraceInvocationContext(
            trace_id=f"run:{run_id}",
            run_id=run_id,
            project_id="project-trace-api",
            agent_instance_id="root-agent",
            operation_id="agent.decide:2",
            step=4,
            attempt=2,
            role="main_agent",
        ),
        messages=(message,),
        request_options={"temperature": 0.1},
        provider_identity="fixture-provider",
        model_identity="fixture-model",
    )
    writer.fail_exchange(
        second.exchange_id,
        error_code="transport",
        error_summary="provider timeout",
        retryable=True,
    )
    other = writer.start_exchange(
        TraceInvocationContext(
            trace_id=f"run:{run_id_two}",
            run_id=run_id_two,
            project_id="project-trace-api",
            agent_instance_id="other-agent",
            operation_id="agent.decide:1",
            step=0,
            attempt=1,
            role="planner",
        ),
        messages=(message,),
        request_options={},
        provider_identity="other-provider",
        model_identity="other-model",
    )
    writer.complete_exchange(
        other.exchange_id,
        response={"message": {"content": "other"}},
    )

    def trace_store_for_run(_run_id: str):
        return ModelExchangeTraceStore(
            database,
            artifacts=ArtifactStore(artifact_root, read_only=True),
            read_only=True,
        )

    app = FastAPI()
    app.include_router(
        create_runtime_v3_router(
            store,
            trace_store_provider=trace_store_for_run,
        )
    )
    return TestClient(app), {
        "run_id": run_id,
        "run_id_two": run_id_two,
        "completed_id": first.exchange_id,
        "failed_id": second.exchange_id,
        "other_id": other.exchange_id,
    }, database, artifact_root


def test_tool_trace_api_filters_and_pages_structured_run_events(
    tmp_path: Path,
) -> None:
    database = tmp_path / "tool-trace.sqlite3"
    run_id = "run-tool-trace"
    legacy_run_id = "run-tool-trace-legacy"
    store = RuntimeV3SQLiteStore(database)
    task = TaskSpec(
        task_id="task-tool-trace",
        objective="Read structured tool traces.",
        task_type="general",
    )
    store.create_run(run_id, task)
    store.create_run(
        legacy_run_id,
        task.model_copy(update={"task_id": "task-tool-trace-legacy"}),
    )
    traces = (
        ToolInvocationTrace(
            trace_id=f"run:{run_id}",
            run_id=run_id,
            agent_instance_id="root-agent",
            step=1,
            action_id="action-1",
            tool_call_id="call-1",
            capability_id="fixture.read",
            outcome="ok",
        ),
        ToolInvocationTrace(
            trace_id=f"run:{run_id}",
            run_id=run_id,
            agent_instance_id="child-agent",
            step=2,
            action_id="action-2",
            tool_call_id="call-2",
            capability_id="fixture.write",
            outcome="crashed",
            error_code=ActionErrorCode.TOOL_CRASHED,
            error_summary="fixture tool crashed",
        ),
    )
    for index, trace in enumerate(traces, start=1):
        store.append_event(
            run_id,
            RunEventType.TOOL_COMPLETED
            if trace.outcome == "ok"
            else RunEventType.TOOL_FAILED,
            {"trace_json": trace.model_dump_json()},
            actor="capability",
            idempotency_key=f"tool-trace-{index}",
        )

    app = FastAPI()
    app.include_router(create_runtime_v3_router(store))
    client = TestClient(app)

    first = client.get(f"/runtime-v3/runs/{run_id}/trace-tools?limit=1")
    assert first.status_code == 200
    payload = first.json()
    assert payload["schema_available"] is True
    assert len(payload["items"]) == 1
    assert payload["items"][0]["trace"]["capability_id"] == "fixture.write"
    assert payload["next_cursor"]

    second = client.get(
        f"/runtime-v3/runs/{run_id}/trace-tools",
        params={"limit": 1, "before_sequence": payload["next_cursor"]},
    )
    assert second.status_code == 200
    assert second.json()["items"][0]["trace"]["capability_id"] == "fixture.read"
    assert second.json()["next_cursor"] == ""

    filtered = client.get(
        f"/runtime-v3/runs/{run_id}/trace-tools",
        params={
            "capability_id": "fixture.write",
            "outcome": "crashed",
            "agent_instance_id": "child-agent",
            "error_code": "tool_crashed",
        },
    )
    assert filtered.status_code == 200
    assert [
        item["trace"]["action_id"] for item in filtered.json()["items"]
    ] == ["action-2"]

    logs = client.get(
        f"/runtime-v3/runs/{run_id}/trace-logs",
        params={
            "severity": "error",
            "category": "tool",
            "error_code": "tool_crashed",
            "agent_instance_id": "child-agent",
        },
    )
    assert logs.status_code == 200
    log_rows = logs.json()["logs"]
    assert len(log_rows) == 1
    assert log_rows[0]["message_template"] == "runtime.event.tool_failed"
    assert log_rows[0]["action_id"] == "action-2"
    assert log_rows[0]["tool_call_id"] == "call-2"
    assert log_rows[0]["step"] == 2
    assert log_rows[0]["summary"] == "fixture tool crashed"

    legacy = client.get(
        f"/runtime-v3/runs/{legacy_run_id}/trace-tools"
    )
    assert legacy.status_code == 200
    assert legacy.json()["schema_available"] is False
    assert legacy.json()["items"] == []
    store.close()


def test_trace_api_lists_filters_pages_and_reconstructs_exchange(
    tmp_path: Path,
) -> None:
    client, ids, _database, _artifact_root = _app(tmp_path)

    first_page = client.get(
        f"/runtime-v3/runs/{ids['run_id']}/trace-exchanges?limit=1"
    )

    assert first_page.status_code == 200
    payload = first_page.json()
    assert payload["schema_available"] is True
    assert len(payload["exchanges"]) == 1
    assert payload["next_cursor"]
    second_page = client.get(
        f"/runtime-v3/runs/{ids['run_id']}/trace-exchanges",
        params={
            "limit": 1,
            "cursor": payload["next_cursor"],
        },
    )
    assert second_page.status_code == 200
    second_payload = second_page.json()
    assert len(second_payload["exchanges"]) == 1
    assert second_payload["exchanges"][0]["exchange_id"] != (
        payload["exchanges"][0]["exchange_id"]
    )
    assert {
        payload["exchanges"][0]["exchange_id"],
        second_payload["exchanges"][0]["exchange_id"],
    } == {ids["completed_id"], ids["failed_id"]}

    filtered = client.get(
        f"/runtime-v3/runs/{ids['run_id']}/trace-exchanges",
        params={"status": "failed", "role": "main_agent"},
    )
    assert filtered.status_code == 200
    assert [
        item["exchange_id"] for item in filtered.json()["exchanges"]
    ] == [ids["failed_id"]]

    detail = client.get(
        f"/runtime-v3/runs/{ids['run_id']}/trace-exchanges/"
        f"{ids['completed_id']}"
    )
    request_view = client.get(
        f"/runtime-v3/runs/{ids['run_id']}/trace-exchanges/"
        f"{ids['completed_id']}/request"
    )
    response_view = client.get(
        f"/runtime-v3/runs/{ids['run_id']}/trace-exchanges/"
        f"{ids['completed_id']}/response"
    )
    request_download = client.get(
        f"/runtime-v3/runs/{ids['run_id']}/trace-exchanges/"
        f"{ids['completed_id']}/download?kind=request"
    )
    response_download = client.get(
        f"/runtime-v3/runs/{ids['run_id']}/trace-exchanges/"
        f"{ids['completed_id']}/download?kind=response"
    )
    facets = client.get(
        f"/runtime-v3/runs/{ids['run_id']}/trace-facets"
    )

    assert detail.status_code == 200
    assert detail.json()["exchange"]["exchange_id"] == ids["completed_id"]
    assert detail.json()["exchange"]["operation_id"] == "agent.decide:1"
    assert request_view.status_code == 200
    assert request_view.json()["request"]["messages"] == [
        {"role": "user", "content": "Inspect the authorized target."}
    ]
    assert request_view.json()["request"]["complete"] is True
    assert response_view.status_code == 200
    assert response_view.json()["response"]["payload"] == {
        "message": {"content": "first"}
    }
    assert request_download.status_code == 200
    assert request_download.headers["content-disposition"].endswith(
        f'trace-{ids["completed_id"]}-request.json"'
    )
    assert request_download.json()["messages"] == [
        {"role": "user", "content": "Inspect the authorized target."}
    ]
    assert response_download.status_code == 200
    assert response_download.headers["cache-control"] == "private, no-store"
    assert response_download.json()["payload"] == {
        "message": {"content": "first"}
    }
    assert facets.status_code == 200
    assert {item["value"] for item in facets.json()["statuses"]} == {
        "completed",
        "failed",
    }
    assert facets.json()["agents"] == [
        {"value": "root-agent", "count": 2}
    ]

    cross_run = client.get(
        f"/runtime-v3/runs/{ids['run_id']}/trace-exchanges/"
        f"{ids['other_id']}"
    )
    invalid_cursor = client.get(
        f"/runtime-v3/runs/{ids['run_id']}/trace-exchanges",
        params={"cursor": "not-base64!"},
    )
    assert cross_run.status_code == 404
    assert invalid_cursor.status_code == 400


def test_trace_api_reports_legacy_schema_unavailable_without_writes(
    tmp_path: Path,
) -> None:
    database = tmp_path / "legacy.sqlite3"
    store = RuntimeV3SQLiteStore(database)
    store.create_run(
        "legacy-run",
        TaskSpec(
            task_id="legacy-task",
            objective="Legacy run without trace tables.",
            task_type="general",
        ),
    )
    artifact_root = tmp_path / "legacy-artifacts" / "_trace" / "legacy-task"
    before = hashlib_content(database.read_bytes())

    def trace_store_for_run(_run_id: str):
        return ModelExchangeTraceStore(
            database,
            artifacts=ArtifactStore(artifact_root, read_only=True),
            read_only=True,
        )

    app = FastAPI()
    app.include_router(
        create_runtime_v3_router(
            store,
            trace_store_provider=trace_store_for_run,
        )
    )
    client = TestClient(app)

    listed = client.get("/runtime-v3/runs/legacy-run/trace-exchanges")
    facets = client.get("/runtime-v3/runs/legacy-run/trace-facets")
    missing_detail = client.get(
        "/runtime-v3/runs/legacy-run/trace-exchanges/missing"
    )

    assert listed.status_code == 200
    assert listed.json() == {
        "run_id": "legacy-run",
        "schema_available": False,
        "exchanges": [],
        "next_cursor": "",
    }
    assert facets.status_code == 200
    assert facets.json()["schema_available"] is False
    assert missing_detail.status_code == 404
    assert hashlib_content(database.read_bytes()) == before
    assert not artifact_root.exists()
    store.close()


def hashlib_content(content: bytes) -> str:
    import hashlib

    return hashlib.sha256(content).hexdigest()
