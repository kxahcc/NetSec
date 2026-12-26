from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.model_config import LocalModelConfigStore, ModelProviderDefaults  # noqa: E402
from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    return TestClient(
        create_app(
            model_config_store=model_store,
            settings=runtime_v3_settings(tmp_path),
        )
    )


def test_project_material_upload_list_archive_and_git_validation_api(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    created = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": "proj-material-api",
            "title": "Material API project",
            "targets": ["target.test"],
            "risk_mode": "manual_review",
        },
    )
    assert created.status_code == 201, created.text

    uploaded = client.post(
        "/runtime-v3/projects/proj-material-api/materials:upload",
        data={"display_name": "challenge binary"},
        files={"file": ("challenge.bin", b"ELF-fixture", "application/octet-stream")},
    )
    assert uploaded.status_code == 201, uploaded.text
    record = uploaded.json()
    assert record["project_id"] == "proj-material-api"
    assert record["kind"] == "file"
    assert record["status"] == "ready"
    assert record["name"] == "challenge binary"

    listed = client.get("/runtime-v3/projects/proj-material-api/materials")
    assert listed.status_code == 200, listed.text
    assert [item["material_id"] for item in listed.json()["materials"]] == [record["material_id"]]

    bad_git = client.post(
        "/runtime-v3/projects/proj-material-api/materials:git",
        json={
            "repository_url": "file:///tmp/repo",
            "ref": "main",
        },
    )
    assert bad_git.status_code == 400
    assert "Git repository URL" in bad_git.json()["detail"]
    failed_materials = [
        item
        for item in client.get("/runtime-v3/projects/proj-material-api/materials").json()["materials"]
        if item["status"] == "failed"
    ]
    assert len(failed_materials) == 1
    failed_material = failed_materials[0]
    assert "Git repository URL" in failed_material["error"]
    assert failed_material["repository_url"] == ""

    session = client.post(
        "/runtime-v3/projects/proj-material-api/work-sessions",
        json={
            "kind": "agent_chat",
            "title": "Analyze project material",
            "objective": "Inspect the uploaded binary material.",
            "metadata": {"target": "target.test"},
        },
    )
    assert session.status_code == 201, session.text
    session_id = session.json()["session"]["work_session_id"]
    launched = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={"material_ids": [record["material_id"]]},
    )
    assert launched.status_code == 202, launched.text
    run_id = launched.json()["run_id"]
    runtime_store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    frozen_task = runtime_store.task(run_id)
    manifest = frozen_task.metadata["project_material_manifest"]
    assert [entry["material_id"] for entry in manifest["materials"]] == [record["material_id"]]
    assert manifest["materials"][0]["workspace_path"].startswith("inputs/")
    runtime_store.close()

    archived = client.delete(
        f"/runtime-v3/projects/proj-material-api/materials/{record['material_id']}",
        params={"actor_id": "operator", "reason": "test archive"},
    )
    assert archived.status_code == 200, archived.text
    assert archived.json()["status"] == "archived"
    assert [
        item["material_id"]
        for item in client.get("/runtime-v3/projects/proj-material-api/materials").json()["materials"]
    ] == [failed_material["material_id"]]
    archived_failed = client.delete(
        f"/runtime-v3/projects/proj-material-api/materials/{failed_material['material_id']}",
        params={"actor_id": "operator", "reason": "test failed-material archive"},
    )
    assert archived_failed.status_code == 200, archived_failed.text
    assert client.get("/runtime-v3/projects/proj-material-api/materials").json()["materials"] == []
    client.close()
