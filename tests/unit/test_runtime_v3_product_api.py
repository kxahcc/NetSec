from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import InMemoryControlPlaneStore, ServerSettings, create_app  # noqa: E402
from netsec_control_plane.engagements import EngagementCreateRequest  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
)
from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    RuntimeV3OperationStore,
    RuntimeV3SQLiteStore,
)
from netsec_control_plane.runtime_v3_product_store import (  # noqa: E402
    RuntimeV3ProductStore,
)
from netsec_runtime_v3_contracts import TaskSpec  # noqa: E402


def _client(
    tmp_path: Path,
    monkeypatch,
    *,
    auth_enabled: bool = False,
    allow_self_registration: bool = False,
) -> TestClient:
    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "AdminPass123!")
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    settings = ServerSettings(
        agent_worker_mode="disabled",
        auth_enabled=auth_enabled,
        allow_self_registration=allow_self_registration,
        runtime_v3_database_path=str(tmp_path / "runtime-v3.sqlite3"),
        runtime_v3_memory_enabled=False,
        runtime_v3_artifact_directory=str(tmp_path / "artifacts"),
        runtime_v3_workspace_directory=str(tmp_path / "workspaces"),
        runtime_v3_package_directory=str(tmp_path / "packages"),
        runtime_v3_auto_recover=False,
    )
    return TestClient(
        create_app(
            store=InMemoryControlPlaneStore(),
            model_config_store=model_store,
            settings=settings,
        )
    )


def _create_project(client: TestClient, project_id: str = "eng-r2-api") -> None:
    response = client.post(
        "/engagements",
        json={
            "engagement_id": project_id,
            "title": "R2 API project",
            "root_domains": ["example.test"],
            "risk_mode": "manual_review",
        },
    )
    assert response.status_code == 200, response.text


def test_r2_project_work_session_resource_policy_and_read_model_api(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _create_project(client)

    project = client.get("/runtime-v3/projects/eng-r2-api")
    assert project.status_code == 200, project.text
    project_payload = project.json()
    assert project_payload["project_id"] == project_payload["engagement_id"] == "eng-r2-api"
    config_v1 = project_payload["config_snapshot"]
    assert config_v1["version"] == 1
    assert "web-api" in config_v1["resource_policy"]["capability_packs"]["ids"]
    assert config_v1["resource_policy"]["skills"]["mode"] == "none"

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
                "verification_mode": "report",
                "preset_id": "assessment",
                "target_context": "lab",
                "continuity_mode": "single_run",
                "capability_packs": ["web-api"],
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
            "task_type": "web",
            "target": "example.test",
            "agent_role": "web_security_analyst",
            "agent_profile_id": "runtime-v3-web-agent",
            "capability_packs": ["crypto"],
            "max_steps": 1,
        },
    )
    assert denied.status_code == 400
    assert "not enabled by the project policy" in denied.json()["detail"]

    launched = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={
            "task_type": "web",
            "target": "example.test",
            "agent_role": "web_security_analyst",
            "agent_profile_id": "runtime-v3-web-agent",
            "capability_packs": ["web-api"],
            "max_steps": 1,
        },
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

    tasks = client.get("/runtime-v3/projects/eng-r2-api/tasks")
    assert tasks.status_code == 200, tasks.text
    task_payload = tasks.json()
    assert task_payload["total"] == 1
    task = task_payload["tasks"][0]
    assert task["run_id"] == run_id
    assert task["work_session_id"] == session_id
    assert task["work_session_version"] == 2
    assert task["config_snapshot_id"] == config_v2["config_snapshot_id"]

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
    assert created_body["project_id"] == created_body["engagement_id"] == "eng-r2-created"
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


def test_r2_project_and_session_access_is_owner_scoped(tmp_path: Path, monkeypatch) -> None:
    client = _client(
        tmp_path,
        monkeypatch,
        auth_enabled=True,
        allow_self_registration=True,
    )
    alice = client.post(
        "/auth/register",
        json={"username": "alice", "password": "AlicePass123!"},
    )
    bob = client.post(
        "/auth/register",
        json={"username": "bob", "password": "BobPass123!"},
    )
    assert alice.status_code == 200, alice.text
    assert bob.status_code == 200, bob.text
    alice_headers = {
        "Authorization": f"Bearer {alice.json()['tokens']['access_token']}"
    }
    bob_headers = {
        "Authorization": f"Bearer {bob.json()['tokens']['access_token']}"
    }
    created = client.post(
        "/engagements",
        headers=alice_headers,
        json={
            "engagement_id": "eng-r2-auth",
            "title": "Alice project",
            "root_domains": ["example.test"],
            "risk_mode": "manual_review",
        },
    )
    assert created.status_code == 200, created.text

    assert client.get(
        "/runtime-v3/projects/eng-r2-auth", headers=bob_headers
    ).status_code == 404
    assert client.get(
        "/runtime-v3/projects/eng-r2-auth", headers=alice_headers
    ).status_code == 200
    assert client.post(
        "/runtime-v3/projects/eng-r2-auth/work-sessions",
        headers=bob_headers,
        json={"kind": "agent_chat", "title": "Bob intrusion"},
    ).status_code == 404

    session = client.post(
        "/runtime-v3/work-sessions",
        headers=alice_headers,
        json={
            "kind": "agent_chat",
            "title": "Alice private chat",
            "created_by": "bob",
        },
    )
    assert session.status_code == 201, session.text
    session_id = session.json()["session"]["work_session_id"]
    assert session.json()["session"]["created_by"] != "bob"
    assert session.json()["session"]["created_by"].startswith("user_")
    assert client.get(
        f"/runtime-v3/work-sessions/{session_id}", headers=alice_headers
    ).status_code == 200
    assert client.get(
        f"/runtime-v3/work-sessions/{session_id}", headers=bob_headers
    ).status_code == 404
    bob_sessions = client.get(
        "/runtime-v3/work-sessions",
        headers=bob_headers,
    ).json()["work_sessions"]
    assert session_id not in {item["work_session_id"] for item in bob_sessions}


def test_legacy_engagement_runs_reuse_an_agent_chat_work_session(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _create_project(client, "eng-r2-legacy")
    launched = []
    for _ in range(2):
        response = client.post(
            "/runtime-v3/engagements/eng-r2-legacy/runs",
            json={
                "objective": "Assess the legacy entrypoint.",
                "task_type": "web",
                "title": "Legacy compatible run",
                "capability_packs": ["web-api"],
                "max_steps": 1,
            },
        )
        assert response.status_code == 202, response.text
        launched.append(response.json())
    assert launched[0]["work_session_id"] == launched[1]["work_session_id"]
    sessions = client.get(
        "/runtime-v3/projects/eng-r2-legacy/work-sessions?kind=agent_chat"
    ).json()["work_sessions"]
    assert len(sessions) == 1
    assert sessions[0]["work_session_id"] == launched[0]["work_session_id"]
    session_view = client.get(
        f"/runtime-v3/work-sessions/{launched[0]['work_session_id']}"
    ).json()
    assert session_view["versions"][0]["config_snapshot_id"]
    tasks = client.get("/runtime-v3/projects/eng-r2-legacy/tasks").json()
    assert tasks["total"] == 2
    assert {item["work_session_id"] for item in tasks["tasks"]} == {
        launched[0]["work_session_id"]
    }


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
                "engagement_id": "eng-startup",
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
    settings = ServerSettings(
        agent_worker_mode="disabled",
        auth_enabled=False,
        runtime_v3_database_path=str(db_path),
        runtime_v3_memory_enabled=False,
        runtime_v3_artifact_directory=str(tmp_path / "artifacts"),
        runtime_v3_workspace_directory=str(tmp_path / "workspaces"),
        runtime_v3_package_directory=str(tmp_path / "packages"),
        runtime_v3_auto_recover=False,
    )
    control_store = InMemoryControlPlaneStore()
    control_store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-startup",
            title="Startup project",
            root_domains=("example.test",),
            risk_mode="manual_review",
        )
    )
    create_app(
        store=control_store,
        model_config_store=model_store,
        settings=settings,
    )
    product_store = RuntimeV3ProductStore(db_path)
    link = product_store.get_run_link("run-startup-index")
    assert link is not None
    assert link.work_session_id == "ws-startup"
    assert link.work_session_version == 2
    assert link.config_snapshot_id == "projcfg_startup"
