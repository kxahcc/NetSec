from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
)
from agent.runtime import (  # noqa: E402
    RuntimeV3OperationStore,
    RuntimeV3SQLiteStore,
)
from netsec_control_plane.runtime_v3_product_store import (  # noqa: E402
    RuntimeV3ProductStore,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ArtifactRef,
    EvidenceRef,
    Observation,
    RunEventType,
    RunStatus,
    TaskSpec,
    TerminationReason,
)
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


def _client(
    tmp_path: Path,
    monkeypatch,
    *,
    auth_enabled: bool = False,
) -> TestClient:
    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "AdminPass123!")
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    settings = runtime_v3_settings(
        tmp_path,
        auth_enabled=auth_enabled,
    )
    return TestClient(
        create_app(
            model_config_store=model_store,
            settings=settings,
        )
    )


def _create_project(client: TestClient, project_id: str = "eng-r2-api") -> None:
    response = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": project_id,
            "title": "R2 API project",
            "targets": ["example.test"],
            "risk_mode": "manual_review",
        },
    )
    assert response.status_code == 201, response.text


def test_project_list_scans_runtime_runs_once_for_all_projects(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _create_project(client, "eng-list-a")
    _create_project(client, "eng-list-b")
    calls = 0
    original = RuntimeV3SQLiteStore.scan_runs

    def counting_scan_runs(self):
        nonlocal calls
        calls += 1
        return original(self)

    monkeypatch.setattr(RuntimeV3SQLiteStore, "scan_runs", counting_scan_runs)
    response = client.get("/runtime-v3/projects")

    assert response.status_code == 200, response.text
    assert {item["project_id"] for item in response.json()} == {
        "eng-list-a",
        "eng-list-b",
    }
    assert calls == 1


def test_project_default_environment_is_persisted_and_used_by_run(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)

    created = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": "proj-default-env",
            "title": "Project default environment",
            "targets": ["example.test"],
            "default_environment_profile": "container-portable",
        },
    )
    assert created.status_code == 201, created.text
    project = created.json()
    assert (
        project["config_snapshot"]["default_environment_profile"]
        == "container-portable"
    )
    options = client.get(
        "/runtime-v3/projects/proj-default-env/resource-options"
    )
    assert options.status_code == 200, options.text
    assert options.json()["default_environment_profile"] == "container-portable"

    session = client.post(
        "/runtime-v3/projects/proj-default-env/work-sessions",
        json={
            "kind": "agent_chat",
            "title": "Run with project default environment",
        },
    )
    assert session.status_code == 201, session.text
    session_id = session.json()["session"]["work_session_id"]
    launched = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={"objective": "Inspect the authorized test target."},
    )
    assert launched.status_code == 202, launched.text
    assert launched.json()["environment_profile"] == "container-portable"

    updated = client.patch(
        "/runtime-v3/projects/proj-default-env",
        json={
            "default_environment_profile": "competition-sandbox",
            "reason": "change the project default environment",
        },
    )
    assert updated.status_code == 200, updated.text
    assert (
        updated.json()["config_snapshot"]["default_environment_profile"]
        == "competition-sandbox"
    )
    assert updated.json()["config_snapshot"]["version"] == 2

    invalid = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": "proj-invalid-default-env",
            "title": "Invalid default environment",
            "targets": ["example.test"],
            "default_environment_profile": "not-installed",
        },
    )
    assert invalid.status_code == 400
    assert "default_environment_profile" in invalid.json()["detail"]


def test_r2_project_work_session_resource_policy_and_read_model_api(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _create_project(client)

    project = client.get("/runtime-v3/projects/eng-r2-api")
    assert project.status_code == 200, project.text
    project_payload = project.json()
    assert project_payload["project_id"] == "eng-r2-api"
    config_v1 = project_payload["config_snapshot"]
    assert config_v1["version"] == 1
    assert "web-api" in config_v1["resource_policy"]["capability_packs"]["ids"]
    assert config_v1["resource_policy"]["skills"]["mode"] == "none"
    resource_options = client.get(
        "/runtime-v3/projects/eng-r2-api/resource-options"
    )
    assert resource_options.status_code == 200, resource_options.text
    options_payload = resource_options.json()
    assert options_payload["project_id"] == "eng-r2-api"
    assert options_payload["policy"] == config_v1["resource_policy"]
    assert "web-api" in options_payload["options"]["capability_packs"]
    assert options_payload["options"]["environment_profiles"]
    catalog = client.get(
        "/runtime-v3/projects/eng-r2-api/catalog"
    ).json()
    assert {item["preset_id"] for item in catalog["presets"]} >= {
        "main",
        "general",
        "assessment",
        "ctf",
        "benchmark",
    }
    assert catalog["target_contexts"] == ["lab", "live", "competition"]
    assert catalog["continuity_modes"] == ["single_run", "sustained"]
    assert "sustained" not in catalog["delivery_modes"]
    assert {"report", "flag", "evaluator", "trace", "repair"} <= set(
        catalog["delivery_modes"]
    )
    assert catalog["default_preset_id"] == "assessment"
    assert catalog["default_target_context"] == "lab"
    assert catalog["default_continuity_mode"] == "single_run"
    assert catalog["default_delivery_mode"] == "report"

    snapshots = client.get("/runtime-v3/projects/eng-r2-api/config-snapshots")
    assert snapshots.status_code == 200
    assert len(snapshots.json()) == 1

    unbound_chat = client.post(
        "/runtime-v3/work-sessions",
        json={"kind": "agent_chat", "title": "Free chat"},
    )
    assert unbound_chat.status_code == 201, unbound_chat.text
    assert unbound_chat.json()["session"]["project_id"] == ""

    invalid_professional = client.post(
        "/runtime-v3/work-sessions",
        json={
            "project_id": "eng-r2-api",
            "kind": "professional_task",
            "title": "Invalid",
            "delivery_contract": {"verification_mode": "report"},
        },
    )
    assert invalid_professional.status_code == 422

    created = client.post(
        "/runtime-v3/projects/eng-r2-api/work-sessions",
        json={
            "kind": "professional_task",
            "title": "Authorized web task",
            "objective": "Assess the web surface.",
            "delivery_contract": {
                "task_type": "web",
                "verification_mode": "report",
                "preset_id": "assessment",
                "target_context": "lab",
                "continuity_mode": "single_run",
                "capability_packs": ["web-api"],
            },
            "metadata": {
                "agent_role": "web_security_analyst",
                "agent_profile_id": "runtime-v3-web-agent",
                "max_steps": 3,
                "target": "example.test",
                "resource_scope_targets": [],
            },
        },
    )
    assert created.status_code == 201, created.text
    session = created.json()["session"]
    session_id = session["work_session_id"]
    assert session["current_version"] == 1
    assert session["project_id"] == "eng-r2-api"

    patched = client.patch(
        f"/runtime-v3/work-sessions/{session_id}",
        json={"objective": "Assess the authenticated web surface."},
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["session"]["current_version"] == 2
    assert [item["version"] for item in patched.json()["versions"]] == [1, 2]

    policy = config_v1["resource_policy"]
    policy["capability_packs"] = {"mode": "allowlist", "ids": ["web-api"]}
    policy["skills"] = {"mode": "none", "ids": []}
    policy["mcp_connectors"] = {"mode": "none", "ids": []}
    policy["knowledge_collections"] = {"mode": "none", "ids": []}
    policy_update = client.put(
        "/runtime-v3/projects/eng-r2-api/resource-policy",
        json={"policy": policy, "reason": "narrow to web-api"},
    )
    assert policy_update.status_code == 200, policy_update.text
    config_v2 = policy_update.json()["config_snapshot"]
    assert config_v2["version"] == 2
    assert config_v2["resource_policy"]["capability_packs"]["ids"] == ["web-api"]

    denied = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={
            "capability_packs": ["crypto"],
        },
    )
    assert denied.status_code == 400
    assert "not enabled by the project policy" in denied.json()["detail"]

    launched = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={},
    )
    assert launched.status_code == 202, launched.text
    launch_payload = launched.json()
    assert launch_payload["project_id"] == "eng-r2-api"
    assert launch_payload["work_session_id"] == session_id
    assert launch_payload["work_session_version"] == 2
    assert launch_payload["config_snapshot_id"] == config_v2["config_snapshot_id"]
    assert launch_payload["capability_packs"] == ["web-api"]
    run_id = launch_payload["run_id"]
    runtime_store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    frozen_task = runtime_store.task(run_id)
    assert frozen_task.metadata["capability_packs_explicit"] is True
    assert frozen_task.metadata["project_allowed_pack_ids"] == ["web-api"]
    assert frozen_task.metadata["project_allowed_skill_ids"] == []
    assert frozen_task.metadata["project_allowed_mcp_connector_ids"] == []
    assert frozen_task.metadata["project_allowed_knowledge_collection_ids"] == []
    assert frozen_task.metadata["project_resource_policy"]["skills"]["mode"] == "none"
    assert frozen_task.metadata["max_steps"] == 3
    assert frozen_task.agent_profile is not None
    assert frozen_task.agent_profile.role == "web_security_analyst"

    tasks = client.get("/runtime-v3/projects/eng-r2-api/tasks")
    assert tasks.status_code == 200, tasks.text
    task_payload = tasks.json()
    assert task_payload["total"] == 1
    task = task_payload["tasks"][0]
    assert task["run_id"] == run_id
    assert task["work_session_id"] == session_id
    assert task["work_session_version"] == 2
    assert task["config_snapshot_id"] == config_v2["config_snapshot_id"]
    assert task["delivery_mode"] == "report"
    project_after_run = client.get("/runtime-v3/projects/eng-r2-api").json()
    assert project_after_run["last_run_status"]
    assert project_after_run["last_run_at"]
    filtered_tasks = client.get(
        "/runtime-v3/projects/eng-r2-api/tasks"
        "?source_kind=professional_task&delivery_mode=report&task_type=web"
    )
    assert filtered_tasks.status_code == 200
    assert filtered_tasks.json()["total"] == 1
    assert client.get(
        "/runtime-v3/projects/eng-r2-api/tasks?delivery_mode=evaluator"
    ).json()["total"] == 0

    read_model = client.get("/runtime-v3/projects/eng-r2-api/read-model")
    assert read_model.status_code == 200, read_model.text
    read_payload = read_model.json()
    assert read_payload["schema_version"] == "netsec.runtime_v3_project_read_model/1"
    assert read_payload["run_count"] == 1
    assert read_payload["work_session_count"] == 1
    assert "dossier" in read_payload

    for suffix in ("assets", "coverage", "findings", "capability-results"):
        response = client.get(f"/runtime-v3/projects/eng-r2-api/{suffix}?offset=0&limit=10")
        assert response.status_code == 200, (suffix, response.text)
        body = response.json()
        assert "schema_version" in body
        assert body["offset"] == 0
        assert body["limit"] == 10

    reports = client.get("/runtime-v3/projects/eng-r2-api/reports")
    assert reports.status_code == 200
    assert "dossier" in reports.json()
    dossier = client.get("/runtime-v3/projects/eng-r2-api/dossier")
    assert dossier.status_code == 200
    assert dossier.json()["project_id"] == "eng-r2-api"

    expanded = client.post(
        "/runtime-v3/projects/eng-r2-api/scope-roots",
        json={"roots": ["api.example.test"], "reason": "approved expansion"},
    )
    assert expanded.status_code == 200, expanded.text
    config_v3 = expanded.json()["config_snapshot"]
    assert config_v3["version"] == 3
    assert config_v3["scope_snapshot"]["snapshot_id"] != config_v2["scope_snapshot"]["snapshot_id"]
    assert config_v3["previous_config_snapshot_id"] == config_v2["config_snapshot_id"]
    assert "api.example.test" in config_v3["scope_snapshot"]["allowed_roots"]
    history = client.get("/runtime-v3/projects/eng-r2-api/config-snapshots").json()
    assert [item["version"] for item in history] == [3, 2, 1]
    restored_first = next(item for item in history if item["version"] == 1)
    assert restored_first["scope_snapshot"]["allowed_roots"] == ["example.test"]

    after_expansion = client.get("/runtime-v3/projects/eng-r2-api/tasks").json()["tasks"][0]
    assert after_expansion["config_snapshot_id"] == config_v2["config_snapshot_id"]

    tree = client.get(f"/runtime-v3/runs/{run_id}/agent-tree")
    assert tree.status_code == 200, tree.text
    assert tree.json()["run_id"] == run_id
    assert tree.json()["nodes"]

    assert client.get("/runtime-v3/projects/missing-project").status_code == 404


def test_project_and_session_delete_hide_records_and_preserve_runtime_runs(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _create_project(client, "eng-delete-clean")
    _create_project(client, "eng-delete-keep")
    session = client.post(
        "/runtime-v3/projects/eng-delete-clean/work-sessions",
        json={"kind": "agent_chat", "title": "Temporary headless chat"},
    )
    assert session.status_code == 201, session.text
    session_id = session.json()["session"]["work_session_id"]

    deleted_session = client.delete(f"/runtime-v3/work-sessions/{session_id}")
    assert deleted_session.status_code == 200, deleted_session.text
    assert deleted_session.json()["deleted"] is True
    project_sessions = client.get(
        "/runtime-v3/projects/eng-delete-clean/work-sessions"
    )
    assert project_sessions.status_code == 200, project_sessions.text
    assert project_sessions.json()["work_sessions"] == []
    archived_start = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={"objective": "Must not start from a deleted session."},
    )
    assert archived_start.status_code == 400, archived_start.text
    assert "archived work session" in archived_start.json()["detail"]

    deleted_project = client.delete("/runtime-v3/projects/eng-delete-clean")
    assert deleted_project.status_code == 200, deleted_project.text
    assert deleted_project.json() == {
        "schema_version": "netsec.runtime_v3_project_delete/1",
        "project_id": "eng-delete-clean",
        "deleted": True,
    }
    visible = client.get("/runtime-v3/projects")
    assert visible.status_code == 200, visible.text
    assert {item["project_id"] for item in visible.json()} == {"eng-delete-keep"}
    assert client.get("/runtime-v3/projects/eng-delete-clean").status_code == 404


def test_project_and_session_delete_reject_active_runs(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _create_project(client, "eng-delete-active")
    response = client.post(
        "/runtime-v3/projects/eng-delete-active/work-sessions",
        json={"kind": "agent_chat", "title": "Active run owner"},
    )
    assert response.status_code == 201, response.text
    session_id = response.json()["session"]["work_session_id"]
    surface = client.app.state.runtime_v3_product_surface
    manager = surface.manager
    task = TaskSpec(
        task_id="task-delete-active",
        objective="Keep the project and session visible while active.",
        task_type="general",
        metadata={
            "project_id": "eng-delete-active",
            "work_session_id": session_id,
            "source_kind": "agent_chat",
        },
    )
    manager.store.create_run("run-delete-active", task)
    manager.store.append_event(
        "run-delete-active",
        RunEventType.RUN_STARTED,
        {"task_id": task.task_id},
        actor="platform",
    )

    session_delete = client.delete(f"/runtime-v3/work-sessions/{session_id}")
    assert session_delete.status_code == 409, session_delete.text
    assert "active runs" in session_delete.json()["detail"]
    project_delete = client.delete("/runtime-v3/projects/eng-delete-active")
    assert project_delete.status_code == 409, project_delete.text
    assert "active runs" in project_delete.json()["detail"]
    assert client.get("/runtime-v3/projects/eng-delete-active").status_code == 200


def test_r2_project_create_rename_and_scope_validation_preserve_history(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    created = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": "eng-r2-created",
            "title": "Created project",
            "targets": ["Example.Test.", "https://app.example.test:443/"],
            "risk_mode": "manual_review",
            "objectives": "Assess the authorized target.",
        },
    )
    assert created.status_code == 201, created.text
    created_body = created.json()
    assert created_body["project_id"] == "eng-r2-created"
    config_v1 = created_body["config_snapshot"]
    assert config_v1["version"] == 1
    roots_v1 = set(config_v1["scope_snapshot"]["allowed_roots"])
    assert "example.test" in roots_v1
    assert any("app.example.test" in item for item in roots_v1)

    duplicate = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": "eng-r2-created",
            "title": "Duplicate",
            "targets": ["example.test"],
        },
    )
    assert duplicate.status_code == 409
    assert client.post(
        "/runtime-v3/projects",
        json={"title": "   ", "targets": ["example.test"]},
    ).status_code == 422
    for invalid_targets in (
        ["78.1"],
        ["10.0.0.1/24"],
        ["https://example.test:notaport/"],
        ["not a domain"],
    ):
        invalid = client.post(
            "/runtime-v3/projects",
            json={
                "title": "Invalid project",
                "targets": invalid_targets,
            },
        )
        assert invalid.status_code == 400, (invalid_targets, invalid.text)

    renamed = client.patch(
        "/runtime-v3/projects/eng-r2-created",
        json={"title": "Renamed project", "reason": "operator rename"},
    )
    assert renamed.status_code == 200, renamed.text
    config_v2 = renamed.json()["config_snapshot"]
    assert renamed.json()["title"] == "Renamed project"
    assert config_v2["version"] == 2
    assert config_v2["previous_config_snapshot_id"] == config_v1["config_snapshot_id"]
    assert config_v2["scope_snapshot"]["snapshot_id"] != config_v1["scope_snapshot"]["snapshot_id"]
    same_rename = client.patch(
        "/runtime-v3/projects/eng-r2-created",
        json={"title": "Renamed project"},
    )
    assert same_rename.status_code == 200
    assert same_rename.json()["config_snapshot"]["version"] == 2
    assert client.patch(
        "/runtime-v3/projects/eng-r2-created",
        json={"title": "   "},
    ).status_code == 422

    invalid_expand = client.post(
        "/runtime-v3/projects/eng-r2-created/scope-roots",
        json={"roots": ["78.1"], "reason": "invalid expansion"},
    )
    assert invalid_expand.status_code == 400
    assert len(
        client.get("/runtime-v3/projects/eng-r2-created/config-snapshots").json()
    ) == 2

    expanded = client.post(
        "/runtime-v3/projects/eng-r2-created/scope-roots",
        json={"roots": ["API.Example.Test."], "reason": "approved expansion"},
    )
    assert expanded.status_code == 200, expanded.text
    config_v3 = expanded.json()["config_snapshot"]
    assert config_v3["version"] == 3
    assert config_v3["previous_config_snapshot_id"] == config_v2["config_snapshot_id"]
    assert "api.example.test" in config_v3["scope_snapshot"]["allowed_roots"]
    assert config_v3["scope_snapshot"]["title"] == "Renamed project"

    repeated = client.post(
        "/runtime-v3/projects/eng-r2-created/scope-roots",
        json={"roots": ["api.example.test"]},
    )
    assert repeated.status_code == 200
    assert repeated.json()["config_snapshot"]["version"] == 3
    history = client.get(
        "/runtime-v3/projects/eng-r2-created/config-snapshots"
    ).json()
    assert [item["version"] for item in history] == [3, 2, 1]
    assert history[-1]["scope_snapshot"]["title"] == "Created project"
    assert "api.example.test" not in history[-1]["scope_snapshot"]["allowed_roots"]

    listed_ids = {item["project_id"] for item in client.get("/runtime-v3/projects").json()}
    assert "eng-r2-created" in listed_ids


def test_r2_unbound_agent_chat_binds_to_project_with_frozen_config(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    created = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": "eng-r2-session",
            "title": "Session project",
            "targets": ["example.test"],
            "risk_mode": "manual_review",
        },
    )
    assert created.status_code == 201, created.text
    config_id = created.json()["config_snapshot"]["config_snapshot_id"]

    first = client.post(
        "/runtime-v3/work-sessions",
        json={"kind": "agent_chat", "title": "Unbound chat"},
    )
    second = client.post(
        "/runtime-v3/work-sessions",
        json={"kind": "agent_chat", "title": "Private scratch chat"},
    )
    assert first.status_code == second.status_code == 201
    first_id = first.json()["session"]["work_session_id"]
    second_id = second.json()["session"]["work_session_id"]
    assert first.json()["session"]["project_id"] == ""

    global_sessions = client.get("/runtime-v3/work-sessions?kind=agent_chat")
    assert global_sessions.status_code == 200, global_sessions.text
    ids = {item["work_session_id"] for item in global_sessions.json()["work_sessions"]}
    assert {first_id, second_id} <= ids
    project_sessions = client.get(
        "/runtime-v3/work-sessions?project_id=eng-r2-session&kind=agent_chat"
    ).json()["work_sessions"]
    assert project_sessions == []

    launched = client.post(
        f"/runtime-v3/work-sessions/{first_id}/runs",
        json={
            "project_id": "eng-r2-session",
            "objective": "Explore the authorized project.",
            "task_type": "general",
            "max_steps": 1,
        },
    )
    assert launched.status_code == 202, launched.text
    assert launched.json()["work_session_version"] == 2
    assert launched.json()["config_snapshot_id"] == config_id

    bound = client.get(f"/runtime-v3/work-sessions/{first_id}").json()
    assert bound["session"]["project_id"] == "eng-r2-session"
    assert bound["session"]["current_version"] == 2
    assert bound["versions"][0]["config_snapshot_id"] == ""
    assert bound["versions"][1]["config_snapshot_id"] == config_id
    project_sessions = client.get(
        "/runtime-v3/work-sessions?project_id=eng-r2-session&kind=agent_chat"
    ).json()["work_sessions"]
    assert [item["work_session_id"] for item in project_sessions] == [first_id]
    assert project_sessions[0]["last_run_id"] == launched.json()["run_id"]
    assert project_sessions[0]["last_run_status"]
    assert project_sessions[0]["last_run_at"]
    bound_view = client.get(f"/runtime-v3/work-sessions/{first_id}").json()["session"]
    assert bound_view["last_run_id"] == launched.json()["run_id"]
    assert bound_view["last_run_status"] == project_sessions[0]["last_run_status"]


def test_work_session_run_rechecks_current_project_resource_policy(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _create_project(client, "eng-r2-policy-recheck")
    project = client.get("/runtime-v3/projects/eng-r2-policy-recheck").json()
    session = client.post(
        "/runtime-v3/projects/eng-r2-policy-recheck/work-sessions",
        json={
            "kind": "professional_task",
            "title": "Frozen web task",
            "objective": "Assess the web target.",
            "delivery_contract": {
                "task_type": "web",
                "verification_mode": "report",
                "preset_id": "assessment",
                "target_context": "lab",
                "continuity_mode": "single_run",
                "capability_packs": ["web-api"],
            },
        },
    )
    assert session.status_code == 201, session.text
    narrowed = project["config_snapshot"]["resource_policy"]
    narrowed["capability_packs"] = {"mode": "none", "ids": []}
    policy = client.put(
        "/runtime-v3/projects/eng-r2-policy-recheck/resource-policy",
        json={"policy": narrowed, "reason": "remove web-api for future runs"},
    )
    assert policy.status_code == 200, policy.text
    session_id = session.json()["session"]["work_session_id"]
    denied = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={},
    )
    assert denied.status_code == 400
    assert "not enabled by the project policy" in denied.json()["detail"]


def test_project_update_combines_authorization_and_scope_in_one_snapshot(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    created = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": "eng-r2-update",
            "title": "Combined update",
            "targets": ["example.test"],
            "risk_mode": "manual_review",
        },
    )
    assert created.status_code == 201, created.text
    config_v1 = created.json()["config_snapshot"]
    updated = client.patch(
        "/runtime-v3/projects/eng-r2-update",
        json={
            "title": "Updated project",
            "risk_mode": "safe_mode",
            "roe_notes": "Business hours only.",
            "objectives": "Assess the web perimeter.",
            "quotas": {
                "passive_candidates": 9000,
                "dns_verification": 4000,
                "http_probe": 750,
                "port_scan": 60,
                "deep_test_targets": 4,
                "auto_approve_candidates": False,
            },
            "new_roots": ["API.Example.Test."],
            "reason": "one operator edit",
        },
    )
    assert updated.status_code == 200, updated.text
    config_v2 = updated.json()["config_snapshot"]
    scope = config_v2["scope_snapshot"]
    assert config_v2["version"] == 2
    assert config_v2["previous_config_snapshot_id"] == config_v1["config_snapshot_id"]
    assert updated.json()["title"] == "Updated project"
    assert scope["risk_mode"] == "safe_mode"
    assert scope["roe_notes"] == "Business hours only."
    assert scope["objectives"] == "Assess the web perimeter."
    assert scope["quotas"]["auto_approve_candidates"] is False
    assert scope["quotas"]["passive_candidates"] == 9000
    assert set(scope["allowed_roots"]) == {"example.test", "api.example.test"}
    history = client.get(
        "/runtime-v3/projects/eng-r2-update/config-snapshots"
    ).json()
    assert [item["version"] for item in history] == [2, 1]
    repeated = client.patch(
        "/runtime-v3/projects/eng-r2-update",
        json={
            "title": "Updated project",
            "risk_mode": "safe_mode",
            "roe_notes": "Business hours only.",
            "objectives": "Assess the web perimeter.",
            "new_roots": ["api.example.test"],
        },
    )
    assert repeated.status_code == 200
    assert repeated.json()["config_snapshot"]["version"] == 2


def test_work_session_delivery_contract_requires_real_catalog_adapter(
    tmp_path: Path,
    monkeypatch,
) -> None:
    adapter_config = tmp_path / "r3-adapters.yaml"
    adapter_config.write_text(
        json.dumps(
            {
                "schema_version": "netsec.runtime_v3_adapters/1",
                "adapters": [
                    {
                        "adapter_id": "fixture-web-no-evaluator",
                        "task_type": "web",
                        "objective": "Assess the declared web target.",
                        "capability_packs": ["web-api"],
                        "outcome_contract": {
                            "outcome_id": "outcome-fixture-web",
                            "kind": "web",
                            "evaluator_required": False,
                        },
                        "termination": {"mode": "verifier"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("NETSEC_RUNTIME_V3_ADAPTER_CONFIG", str(adapter_config))
    client = _client(tmp_path, monkeypatch)
    _create_project(client, "eng-r2-delivery")
    unknown = client.post(
        "/runtime-v3/projects/eng-r2-delivery/work-sessions",
        json={
            "kind": "professional_task",
            "title": "Unknown adapter",
            "objective": "Run an unknown adapter.",
            "delivery_contract": {
                "task_type": "web",
                "verification_mode": "report",
                "adapter_id": "missing-adapter",
                "preset_id": "assessment",
                "capability_packs": ["web-api"],
            },
        },
    )
    assert unknown.status_code == 400
    assert "adapter is not registered" in unknown.json()["detail"]
    no_evaluator = client.post(
        "/runtime-v3/projects/eng-r2-delivery/work-sessions",
        json={
            "kind": "professional_task",
            "title": "No evaluator",
            "objective": "Require an evaluator from a non-evaluator adapter.",
            "delivery_contract": {
                "task_type": "web",
                "verification_mode": "evaluator",
                "evaluator_required": True,
                "adapter_id": "fixture-web-no-evaluator",
                "preset_id": "assessment",
                "capability_packs": ["web-api"],
            },
        },
    )
    assert no_evaluator.status_code == 400
    assert "registered adapter with an evaluator" in no_evaluator.json()["detail"]


def test_r2_sustained_work_session_run_creates_real_operation(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    created = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": "eng-r2-sustained",
            "title": "Sustained project",
            "targets": ["example.test"],
            "risk_mode": "manual_review",
        },
    )
    assert created.status_code == 201, created.text
    chat = client.post(
        "/runtime-v3/work-sessions",
        json={"kind": "agent_chat", "title": "Sustained chat"},
    )
    assert chat.status_code == 201
    session_id = chat.json()["session"]["work_session_id"]

    rejected = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={
            "project_id": "eng-r2-sustained",
            "objective": "Reject before creating an Operation.",
            "task_type": "general",
            "preset_id": "does-not-exist",
            "continuity_mode": "sustained",
            "max_steps": 1,
        },
    )
    assert rejected.status_code == 400
    operation_store = RuntimeV3OperationStore(
        tmp_path / "runtime-v3.sqlite3"
    )
    assert operation_store.list_operations() == ()

    launched = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={
            "project_id": "eng-r2-sustained",
            "objective": "Maintain a bounded sustained security operation.",
            "task_type": "general",
            "continuity_mode": "sustained",
            "max_steps": 1,
        },
    )
    assert launched.status_code == 202, launched.text
    body = launched.json()
    assert body["operation_id"].startswith("operation-")
    assert body["run_id"] == f"{body['operation_id']}-run-001"
    runtime_store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    frozen = runtime_store.task(body["run_id"])
    assert frozen.metadata["sustained_operation_id"] == body["operation_id"]
    assert frozen.metadata["sustained_run_sequence"] == 1
    task = client.get("/runtime-v3/projects/eng-r2-sustained/tasks").json()["tasks"][0]
    assert task["operation_id"] == body["operation_id"]
    assert task["run_id"] == body["run_id"]


def test_product_sustained_run_freezes_and_executes_bounded_continuation_policy(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    project_id = "eng-r2-sustained-policy"
    created = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": project_id,
            "title": "Sustained policy project",
            "targets": ["example.test"],
            "risk_mode": "manual_review",
        },
    )
    assert created.status_code == 201, created.text
    chat = client.post(
        "/runtime-v3/work-sessions",
        json={"kind": "agent_chat", "title": "Bounded continuation"},
    )
    assert chat.status_code == 201, chat.text
    session_id = chat.json()["session"]["work_session_id"]

    rejected = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={
            "project_id": project_id,
            "objective": "Reject operation policy on a single run.",
            "task_type": "general",
            "continuity_mode": "single_run",
            "max_steps": 1,
            "operation_policy": {"max_runs": 2},
        },
    )
    assert rejected.status_code == 400, rejected.text
    assert "requires continuity_mode=sustained" in rejected.json()["detail"]

    surface = client.app.state.runtime_v3_product_surface
    manager = surface.manager
    original_start = manager.start
    completed_runs: list[str] = []

    def deterministic_start(request, *, run_id: str = "", **kwargs):
        del kwargs
        task = manager._task_for(run_id, request)
        manager.store.create_run(run_id, task)
        lease = manager.store.acquire_lease(
            run_id,
            "product-sustained-policy-test",
            ttl_seconds=60,
        )
        try:
            manager.store.append_event(
                run_id,
                RunEventType.RUN_STARTED,
                {"task_id": task.task_id},
                lease=lease,
                idempotency_key=f"started:{run_id}",
            )
            manager.store.append_event(
                run_id,
                RunEventType.RUN_FINISHED,
                {
                    "status": RunStatus.SUCCEEDED.value,
                    "reason": TerminationReason.OBJECTIVE_VERIFIED.value,
                },
                lease=lease,
                idempotency_key=f"finished:{run_id}",
            )
        finally:
            manager.store.release_lease(lease)
        completed_runs.append(run_id)
        return run_id

    manager.start = deterministic_start
    try:
        launched = client.post(
            f"/runtime-v3/work-sessions/{session_id}/runs",
            json={
                "project_id": project_id,
                "objective": "Continue within a two-run product operation.",
                "task_type": "general",
                "continuity_mode": "sustained",
                "max_steps": 1,
                "operation_policy": {
                    "max_runs": 2,
                    "max_total_steps": 4,
                    "max_duration_seconds": 300,
                    "max_resume_attempts": 1,
                    "retry_backoff_seconds": 0,
                    "continue_after_statuses": ["succeeded"],
                    "continue_after_reasons": ["objective_verified"],
                },
            },
        )
        assert launched.status_code == 202, launched.text
        launch = launched.json()
        operation_id = launch["operation_id"]
        assert launch["run_id"] == f"{operation_id}-run-001"

        initial = client.get(f"/runtime-v3/operations/{operation_id}")
        assert initial.status_code == 200, initial.text
        initial_payload = initial.json()
        assert initial_payload["policy"]["max_runs"] == 2
        assert initial_payload["policy"]["continue_after_statuses"] == ["succeeded"]
        assert initial_payload["policy"]["continue_after_reasons"] == [
            "objective_verified"
        ]

        manager.tick_sustained_operations()
        manager.tick_sustained_operations()
        manager.tick_sustained_operations()
        terminal = client.get(f"/runtime-v3/operations/{operation_id}")
        assert terminal.status_code == 200, terminal.text
        terminal_payload = terminal.json()
        assert terminal_payload["status"] == "succeeded"
        assert terminal_payload["runs_started"] == 2
        assert [run["sequence"] for run in terminal_payload["runs"]] == [1, 2]
        assert terminal_payload["budget"]["remaining_runs"] == 0
        assert completed_runs == [
            f"{operation_id}-run-001",
            f"{operation_id}-run-002",
        ]
        second_task = manager.store.task(f"{operation_id}-run-002")
        assert second_task.metadata["sustained_operation_id"] == operation_id
        assert second_task.metadata["sustained_run_sequence"] == 2
        assert second_task.metadata["previous_run_id"] == f"{operation_id}-run-001"
        assert second_task.metadata["work_session_id"] == session_id
    finally:
        manager.start = original_start
        client.close()


def test_r2_project_access_uses_single_admin_session(tmp_path: Path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch, auth_enabled=True)
    assert client.get("/runtime-v3/projects").status_code == 401
    assert client.post(
        "/auth/register",
        json={"username": "ignored", "password": "IgnoredPass123!"},
    ).status_code in {404, 405}
    login = client.post(
        "/auth/login",
        json={"username": "admin", "password": "AdminPass123!"},
    )
    assert login.status_code == 200, login.text
    assert login.json()["user"]["user_id"] == "admin"
    created = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": "eng-r2-auth",
            "title": "Admin project",
            "targets": ["example.test"],
            "risk_mode": "manual_review",
        },
    )
    assert created.status_code == 201, created.text
    assert client.get("/runtime-v3/projects/eng-r2-auth").status_code == 200
    session = client.post(
        "/runtime-v3/work-sessions",
        json={
            "kind": "agent_chat",
            "title": "Admin chat",
        },
    )
    assert session.status_code == 201, session.text
    session_id = session.json()["session"]["work_session_id"]
    assert client.get(f"/runtime-v3/work-sessions/{session_id}").status_code == 200
    assert client.post("/auth/logout", json={}).status_code == 200
    assert client.get("/runtime-v3/projects/eng-r2-auth").status_code == 401
    login = client.post(
        "/auth/login",
        json={"username": "admin", "password": "AdminPass123!"},
    )
    assert login.status_code == 200, login.text
    assert client.get("/runtime-v3/projects/eng-r2-auth").status_code == 200


def test_app_startup_rebuilds_product_run_link_index(
    tmp_path: Path,
    monkeypatch,
) -> None:
    db_path = tmp_path / "runtime-v3.sqlite3"
    runtime_store = RuntimeV3SQLiteStore(db_path)
    runtime_store.create_run(
        "run-startup-index",
        TaskSpec(
            task_id="task-startup-index",
            objective="Verify startup reconciliation.",
            metadata={
                "project_id": "eng-startup",
                "work_session_id": "ws-startup",
                "work_session_version": 2,
                "source_kind": "professional_task",
                "config_snapshot_id": "projcfg_startup",
            },
        ),
    )
    runtime_store.close()

    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "AdminPass123!")
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    settings = runtime_v3_settings(
        tmp_path,
        runtime_v3_database_path=str(db_path),
        auth_enabled=False,
    )
    create_app(
        model_config_store=model_store,
        settings=settings,
    )
    product_store = RuntimeV3ProductStore(db_path)
    link = product_store.get_run_link("run-startup-index")
    assert link is not None
    assert link.work_session_id == "ws-startup"
    assert link.work_session_version == 2
    assert link.config_snapshot_id == "projcfg_startup"


def test_project_run_context_defaults_and_operations_route_are_readable(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    created = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": "proj-run-context",
            "title": "Run context project",
            "targets": ["example.test"],
            "risk_mode": "manual_review",
            "default_target_context": "live",
            "default_continuity_mode": "sustained",
        },
    )
    assert created.status_code == 201, created.text
    scope = created.json()["config_snapshot"]["scope_snapshot"]
    assert scope["default_target_context"] == "live"
    assert scope["default_continuity_mode"] == "sustained"
    catalog = client.get("/runtime-v3/projects/proj-run-context/catalog")
    assert catalog.status_code == 200, catalog.text
    assert catalog.json()["default_target_context"] == "live"
    assert catalog.json()["default_continuity_mode"] == "sustained"

    updated = client.patch(
        "/runtime-v3/projects/proj-run-context",
        json={
            "default_target_context": "competition",
            "default_continuity_mode": "single_run",
            "reason": "update default run context",
        },
    )
    assert updated.status_code == 200, updated.text
    scope = updated.json()["config_snapshot"]["scope_snapshot"]
    assert scope["default_target_context"] == "competition"
    assert scope["default_continuity_mode"] == "single_run"
    catalog = client.get("/runtime-v3/projects/proj-run-context/catalog")
    assert catalog.status_code == 200, catalog.text
    assert catalog.json()["default_target_context"] == "competition"
    assert catalog.json()["default_continuity_mode"] == "single_run"

    operations = client.get(
        "/runtime-v3/projects/proj-run-context/operations"
    )
    assert operations.status_code == 200, operations.text
    payload = operations.json()
    assert payload["project_id"] == "proj-run-context"
    assert payload["operations"] == []


def test_project_capability_results_filters_before_pagination(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _create_project(client, "proj-g54c-filters")
    runtime_store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")

    for run_id, task_id in (
        ("run-g54c-dns", "task-g54c-dns"),
        ("run-g54c-web", "task-g54c-web"),
    ):
        runtime_store.create_run(
            run_id,
            TaskSpec(
                task_id=task_id,
                objective="Inspect normalized capability results.",
                metadata={
                    "project_id": "proj-g54c-filters",
                    "environment": {
                        "environment_id": "kali-g54c",
                        "kind": "local_vm",
                    },
                },
            ),
        )

    def append_observation(
        run_id: str,
        *,
        observation_id: str,
        kind: str,
        capability_id: str,
        payload: dict,
        target: str,
        observed_at: datetime,
        evidence_id: str = "",
        artifact_id: str = "",
    ) -> None:
        evidence_refs = (
            (
                EvidenceRef(
                    evidence_id=evidence_id,
                    observation_id=observation_id,
                    target=target,
                    kind=kind,
                    summary=kind,
                ),
            )
            if evidence_id
            else ()
        )
        artifact_refs = (
            (
                ArtifactRef(
                    artifact_id=artifact_id,
                    uri=f"artifact://{artifact_id}",
                    sha256="a" * 64,
                ),
            )
            if artifact_id
            else ()
        )
        observation = Observation(
            observation_id=observation_id,
            run_id=run_id,
            step=1,
            kind=kind,
            source_capability=capability_id,
            trust_level="capability",
            summary=f"{kind} fixture",
            target=target,
            evidence_refs=evidence_refs,
            artifact_refs=artifact_refs,
            payload=payload,
            observed_at=observed_at,
        )
        runtime_store.append_event(
            run_id,
            RunEventType.OBSERVATION_RECORDED,
            {"observation": observation.model_dump(mode="json")},
            idempotency_key=f"observe-{observation_id}",
        )
        if evidence_id:
            runtime_store.append_event(
                run_id,
                RunEventType.EVIDENCE_BOUND,
                {
                    "evidence": EvidenceRef(
                        evidence_id=evidence_id,
                        observation_id=observation_id,
                        target=target,
                        kind=kind,
                        summary=kind,
                        artifact=artifact_refs[0] if artifact_refs else None,
                    ).model_dump(mode="json")
                },
                idempotency_key=f"evidence-{evidence_id}",
            )

    append_observation(
        "run-g54c-dns",
        observation_id="obs-g54c-dns-old",
        kind="dns_records",
        capability_id="recon.dns.resolve",
        payload={"host": "app.example.test", "addresses": ["203.0.113.7"]},
        target="app.example.test",
        observed_at=datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc),
        evidence_id="ev-g54c-dns-old",
        artifact_id="art-g54c-dns-old",
    )
    append_observation(
        "run-g54c-dns",
        observation_id="obs-g54c-dns-new",
        kind="dns_records",
        capability_id="recon.dns.resolve",
        payload={"host": "app.example.test", "addresses": ["203.0.113.8"]},
        target="app.example.test",
        observed_at=datetime(2026, 12, 20, 8, 1, tzinfo=timezone.utc),
        evidence_id="ev-g54c-dns-new",
        artifact_id="art-g54c-dns-new",
    )
    append_observation(
        "run-g54c-web",
        observation_id="obs-g54c-http",
        kind="http_response",
        capability_id="web.http.request",
        payload={
            "url": "https://app.example.test/login.php",
            "status": 200,
            "body_truncated": True,
            "truncated": True,
            "capability_provider": "python_runtime",
            "capability_version": "3.0",
        },
        target="https://app.example.test/login.php",
        observed_at=datetime(2026, 12, 20, 8, 2, tzinfo=timezone.utc),
        evidence_id="ev-g54c-http",
        artifact_id="art-g54c-http",
    )
    append_observation(
        "run-g54c-web",
        observation_id="obs-g54c-unknown",
        kind="mystery_observation",
        capability_id="fixture.unknown",
        payload={"explicitly_unclassified": True},
        target="app.example.test",
        observed_at=datetime(2026, 12, 20, 8, 3, tzinfo=timezone.utc),
    )

    endpoint = "/runtime-v3/projects/proj-g54c-filters/capability-results"
    newest_page = client.get(f"{endpoint}?offset=0&limit=2")
    assert newest_page.status_code == 200, newest_page.text
    newest_body = newest_page.json()
    assert newest_body["total"] == 4
    assert newest_body["offset"] == 0
    assert newest_body["limit"] == 2
    assert [item["observation_id"] for item in newest_body["results"]] == [
        "obs-g54c-unknown",
        "obs-g54c-http",
    ]
    assert newest_body["results"][0]["unclassified"] is True
    assert newest_body["results"][1]["truncated"] is True

    filtered_dns = client.get(
        f"{endpoint}?capability_id=recon.dns.resolve&asset_type=domain"
        "&asset_value=APP.EXAMPLE.TEST."
        "&offset=0&limit=1"
    )
    assert filtered_dns.status_code == 200, filtered_dns.text
    dns_body = filtered_dns.json()
    assert dns_body["total"] == 2
    assert len(dns_body["results"]) == 1
    assert dns_body["results"][0]["observation_id"] == "obs-g54c-dns-new"

    older_dns = client.get(
        f"{endpoint}?capability_id=recon.dns.resolve&asset_type=domain"
        "&asset_value=APP.EXAMPLE.TEST."
        "&offset=1&limit=1"
    )
    assert older_dns.status_code == 200, older_dns.text
    assert older_dns.json()["total"] == 2
    assert older_dns.json()["results"][0]["observation_id"] == "obs-g54c-dns-old"

    http_results = client.get(f"{endpoint}?result_kind=http_response")
    assert http_results.status_code == 200, http_results.text
    http_body = http_results.json()
    assert http_body["total"] == 1
    http = http_body["results"][0]
    assert http["run_id"] == "run-g54c-web"
    assert http["capability_id"] == "web.http.request"
    assert http["provider"] == "python_runtime"
    assert http["capability_version"] == "3.0"
    assert http["environment_id"] == "kali-g54c"
    assert http["environment_kind"] == "local_vm"
    assert http["evidence_ids"] == ["ev-g54c-http"]
    assert http["artifact_ids"] == ["art-g54c-http"]
    assert http["truncated"] is True
    assert http["assets"][0]["value"] == "https://app.example.test/login.php"
    assert http["coverage"]

    unknown_results = client.get(f"{endpoint}?result_kind=mystery_observation")
    assert unknown_results.status_code == 200, unknown_results.text
    assert unknown_results.json()["total"] == 1
    assert unknown_results.json()["results"][0]["unclassified"] is True

    missing = client.get(f"{endpoint}?result_kind=does_not_exist")
    assert missing.status_code == 200, missing.text
    assert missing.json()["total"] == 0
    assert missing.json()["results"] == []

    mismatched = client.get(
        f"{endpoint}?run_id=run-g54c-dns&result_kind=http_response"
    )
    assert mismatched.status_code == 200, mismatched.text
    assert mismatched.json()["total"] == 0
    runtime_store.close()
