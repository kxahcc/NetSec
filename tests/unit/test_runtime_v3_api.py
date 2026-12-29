from __future__ import annotations

import sys
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from netsec_control_plane.route_runtime_v3 import create_runtime_v3_router  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ArtifactRef,
    EvidenceRef,
    Observation,
    ReportView,
    RunEventType,
    RunSummary,
    TaskSpec,
)


def _store(path: Path) -> RuntimeV3SQLiteStore:
    store = RuntimeV3SQLiteStore(path)
    task = TaskSpec(
        task_id="task-v3-api",
        objective="Read a verified result.",
        task_type="general",
        metadata={"project_id": "eng-1"},
    )
    store.create_run("run-1", task)
    artifact = ArtifactRef(
        artifact_id="artifact-1",
        uri="artifact://artifact-1",
        media_type="text/plain",
        summary="artifact",
    )
    evidence = EvidenceRef(
        evidence_id="evidence-1",
        observation_id="obs-1",
        artifact=artifact,
        target="fixture://target",
        kind="fixture",
        summary="evidence",
    )
    observation = Observation(
        observation_id="obs-1",
        run_id="run-1",
        step=0,
        kind="tool",
        target="fixture://target",
        summary="result",
        artifact_refs=(artifact,),
        evidence_refs=(evidence,),
    )
    store.append_event(
        "run-1",
        RunEventType.RUN_STARTED,
        {"task_id": task.task_id},
        idempotency_key="start",
    )
    store.append_event(
        "run-1",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": observation.model_dump(mode="json")},
        observation_id=observation.observation_id,
        idempotency_key="obs",
    )
    report = ReportView(
        report_id="report-1",
        status="final",
        markdown="# Final\nEvidence-backed report.",
        provenance_ids=("obs-1", "evidence-1"),
    )
    store.append_event(
        "run-1",
        RunEventType.REPORT_COMPLETED,
        {"report": report.model_dump(mode="json")},
        idempotency_key="report",
    )
    store.append_event(
        "run-1",
        RunEventType.RUN_FINISHED,
        {"status": "succeeded", "reason": "objective_verified"},
        idempotency_key="finish",
    )
    return store


def test_runtime_v3_viewmodel_and_resource_routes(tmp_path: Path) -> None:
    store = _store(tmp_path / "v3.sqlite3")
    app = FastAPI()
    app.include_router(
        create_runtime_v3_router(
            store,
            artifact_reader=lambda _run_id, _artifact_id: (
                b"verified artifact",
                "text/plain",
            ),
        )
    )
    client = TestClient(app)

    view = client.get("/runtime-v3/runs/run-1")
    timeline = client.get("/runtime-v3/runs/run-1/timeline?after=2")
    evidence = client.get("/runtime-v3/runs/run-1/evidence")
    artifacts = client.get("/runtime-v3/runs/run-1/artifacts")
    artifact_content = client.get(
        "/runtime-v3/runs/run-1/artifacts/artifact-1"
    )
    report = client.get("/runtime-v3/runs/run-1/report")
    stream = client.get("/runtime-v3/runs/run-1/stream?after=2")
    runs = client.get("/runtime-v3/runs")
    localized = client.get("/runtime-v3/runs/run-1?language=zh-CN")

    assert view.status_code == 200
    body = view.json()
    assert body["summary"]["status"] == "succeeded"
    assert body["summary"]["project_id"] == "eng-1"
    assert body["evidence"][0]["evidence_id"] == "evidence-1"
    assert "obligation_id" not in view.text
    assert "settlement" not in view.text
    assert timeline.status_code == 200
    assert timeline.json()["cursor"] == body["summary"]["revision"]
    assert evidence.json()["evidence"][0]["artifact_id"] == "artifact-1"
    assert artifacts.json()["artifacts"][0]["artifact_id"] == "artifact-1"
    assert artifacts.json()["artifacts"][0]["download_uri"].endswith(
        "/runtime-v3/runs/run-1/artifacts/artifact-1"
    )
    assert localized.status_code == 200
    assert localized.json()["artifacts"][0]["summary"] == "任务产物 · 可下载查看原始内容"
    assert artifact_content.status_code == 200
    assert artifact_content.content == b"verified artifact"
    assert artifact_content.headers["content-type"].startswith("text/plain")
    assert artifact_content.headers["x-content-type-options"] == "nosniff"
    assert report.json()["report"]["status"] == "final"
    assert stream.status_code == 200
    assert "event: runtime-v3-event" in stream.text
    assert "id: 3" in stream.text
    assert runs.json()[0]["run_id"] == "run-1"
    assert runs.json()[0]["project_id"] == "eng-1"


def test_retired_v2_compatibility_routes_are_not_registered(tmp_path: Path) -> None:
    store = _store(tmp_path / "v3.sqlite3")
    app = FastAPI()
    app.include_router(create_runtime_v3_router(store))
    client = TestClient(app)

    response = client.get("/runtime-v3/compat/runs/run-1")
    engagement = client.get("/runtime-v3/engagements/eng-1/host-runs/run-1")

    assert response.status_code == 404
    assert engagement.status_code == 404


def test_runtime_v3_run_list_honors_project_scope_filter(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path / "v3.sqlite3")
    store.create_run(
        "run-2",
        TaskSpec(
            task_id="task-v3-api-2",
            objective="Second scoped run.",
            task_type="general",
            metadata={"project_id": "eng-2"},
        ),
    )
    owners = {"run-1": "eng-1", "run-2": "eng-2"}
    app = FastAPI()
    app.include_router(
        create_runtime_v3_router(
            store,
            list_filter=lambda _request, run_id, project_id: (
                project_id is None or owners.get(run_id) == project_id
            ),
        )
    )
    client = TestClient(app)

    all_runs = client.get("/runtime-v3/runs")
    scoped = client.get("/runtime-v3/runs?project_id=eng-2")

    assert {item["run_id"] for item in all_runs.json()} == {"run-1", "run-2"}
    by_run_id = {item["run_id"]: item for item in all_runs.json()}
    assert by_run_id["run-1"]["project_id"] == "eng-1"
    assert by_run_id["run-2"]["project_id"] == "eng-2"
    assert [item["run_id"] for item in scoped.json()] == ["run-2"]


def test_runtime_v3_approval_mutation_is_explicit(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path / "v3.sqlite3")
    approvals: list[tuple[str, str, bool]] = []
    app = FastAPI()
    app.include_router(
        create_runtime_v3_router(
            store,
            approval_decider=lambda run_id, approval_id, *, approved: approvals.append(
                (run_id, approval_id, approved)
            ),
        )
    )
    client = TestClient(app)

    decided = client.post(
        "/runtime-v3/runs/v3-new/approvals/approval-1",
        json={"approved": True},
    )

    assert decided.status_code == 200
    assert approvals == [("v3-new", "approval-1", True)]


def test_runtime_v3_lifecycle_control_routes_are_explicit(tmp_path: Path) -> None:
    store = _store(tmp_path / "v3.sqlite3")
    calls: list[tuple[str, str, str]] = []
    resumed_budget_calls: list[tuple[str, int, dict[str, object]]] = []
    summary = RunSummary(
        run_id="run-1",
        task_id="task-v3-api",
        objective="Read a verified result.",
        status="paused",
    )
    app = FastAPI()
    app.include_router(
        create_runtime_v3_router(
            store,
            pause_controller=lambda run_id: (
                calls.append(("pause", run_id, "")) or summary
            ),
            resume_controller=lambda run_id, *, reason, max_steps, **budgets: (
                calls.append(("resume", run_id, reason))
                or resumed_budget_calls.append((run_id, max_steps, budgets))
                or summary
            ),
            cancel_controller=lambda run_id, *, reason: (
                calls.append(("cancel", run_id, reason)) or summary
            ),
        )
    )
    client = TestClient(app)

    paused = client.post("/runtime-v3/runs/run-1:pause", json={"reason": "operator"})
    resumed = client.post(
        "/runtime-v3/runs/run-1:resume",
        json={
            "reason": "operator",
            "max_steps": 120,
            "max_cost_usd": 0.25,
            "max_uncached_tokens": 2_000_000,
            "max_tool_calls": 300,
            "max_total_tokens": 8_000_000,
        },
    )
    cancelled = client.post("/runtime-v3/runs/run-1:cancel", json={"reason": "operator"})

    assert [paused.status_code, resumed.status_code, cancelled.status_code] == [200, 200, 200]
    assert calls == [
        ("pause", "run-1", ""),
        ("resume", "run-1", "operator"),
        ("cancel", "run-1", "operator"),
    ]
    assert resumed_budget_calls == [
        (
            "run-1",
            120,
            {
                "max_cost_usd": 0.25,
                "max_uncached_tokens": 2_000_000,
                "max_tool_calls": 300,
                "max_total_tokens": 8_000_000,
            },
        )
    ]


def test_runtime_v3_cancel_conflict_is_a_409(tmp_path: Path) -> None:
    store = _store(tmp_path / "v3.sqlite3")

    def conflict(run_id: str, *, reason: str) -> None:
        del run_id, reason
        raise ValueError("run is already terminal")

    app = FastAPI()
    app.include_router(
        create_runtime_v3_router(
            store,
            cancel_controller=conflict,
        )
    )
    response = TestClient(app).post(
        "/runtime-v3/runs/run-terminal:cancel",
        json={"reason": "late"},
    )
    assert response.status_code == 409
    assert "already terminal" in response.json()["detail"]


def test_runtime_v3_reads_fail_closed_when_run_tenant_is_denied(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path / "v3.sqlite3")

    def deny(_request, _run_id: str) -> None:
        raise HTTPException(status_code=403, detail="run access denied")

    app = FastAPI()
    app.include_router(
        create_runtime_v3_router(
            store,
            read_authorizer=deny,
            list_authorizer=lambda _request, _run_id: False,
        )
    )
    client = TestClient(app)

    assert client.get("/runtime-v3/runs/run-1").status_code == 403
    assert client.get("/runtime-v3/runs").json() == []
