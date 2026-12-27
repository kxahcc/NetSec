from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

# Project memory product closure tests.


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
)
from agent.runtime import default_runtime_v3_harness_registry  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    AgentProfileSpec,
    ArtifactRef,
    EvidenceRef,
    MemoryProfilePolicy,
    Observation,
    TaskSpec,
)
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


def _app(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    return create_app(
        model_config_store=model_store,
        settings=runtime_v3_settings(
            tmp_path,
            auth_enabled=False,
            runtime_v3_memory_enabled=True,
        ),
    )


def _create_project(client: TestClient, project_id: str, **extra) -> None:
    response = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": project_id,
            "title": f"Project {project_id}",
            "targets": ["example.test"],
            **extra,
        },
    )
    assert response.status_code == 201, response.text


def _observation(obs_id: str, summary: str) -> Observation:
    artifact = ArtifactRef(
        artifact_id=f"artifact-{obs_id}",
        uri=f"fixture://artifacts/{obs_id}",
        sha256="a" * 64,
        media_type="text/plain",
        size=16,
    )
    evidence = EvidenceRef(
        evidence_id=f"evidence-{obs_id}",
        observation_id=obs_id,
        artifact=artifact,
    )
    return Observation(
        observation_id=obs_id,
        run_id="run-memory-product",
        step=0,
        kind="tool",
        status="ok",
        source_capability="fixture.tool",
        trust_level="capability",
        summary=summary,
        evidence_refs=(evidence,),
    )


def _task(project_id: str, run_id: str) -> TaskSpec:
    return TaskSpec(
        task_id=f"task-{run_id}",
        objective="Retain a scoped memory observation.",
        target="example.test",
        agent_profile=AgentProfileSpec(
            profile_id="memory-product-profile",
            role="main_agent",
            memory_policy=MemoryProfilePolicy(
                mode="read_write",
                max_records=8,
            ),
        ),
        metadata={"project_id": project_id},
    )


def test_memory_policy_narrowing_takes_the_intersection() -> None:
    role = MemoryProfilePolicy(mode="read_write", max_records=8)
    project = MemoryProfilePolicy(
        mode="read",
        max_records=20,
        working_ttl_seconds=3_600,
    )
    effective = role.narrowed(project)
    assert effective.mode == "read"
    assert effective.max_records == 8
    assert effective.working_ttl_seconds == 3_600

    disabled = MemoryProfilePolicy(mode="disabled", max_records=8).narrowed(role)
    assert disabled.mode == "disabled"
    assert disabled.max_records == 0


def test_harness_applies_run_memory_limit_without_elevating_role() -> None:
    registry = default_runtime_v3_harness_registry()
    task = TaskSpec(
        task_id="task-memory-harness",
        objective="Resolve memory policy.",
        target="example.test",
    )
    resolved = registry.apply_task(
        task,
        preset_id="main",
        memory_limit=MemoryProfilePolicy(mode="read", max_records=3),
    )
    assert resolved.agent_profile is not None
    policy = resolved.agent_profile.memory_policy
    assert policy.mode == "read"
    assert policy.max_records == 3


def test_project_session_and_run_memory_bounds_fail_closed(
    tmp_path: Path,
    monkeypatch,
) -> None:
    app = _app(tmp_path, monkeypatch)
    with TestClient(app) as client:
        _create_project(
            client,
            "proj-memory-policy",
            memory_policy={
                "mode": "read",
                "max_records": 4,
                "working_ttl_seconds": 3_600,
            },
        )
        project = client.get("/runtime-v3/projects/proj-memory-policy").json()
        policy = project["config_snapshot"]["memory_policy"]
        assert policy["mode"] == "read"
        assert policy["max_records"] == 4

        invalid_mode = client.post(
            "/runtime-v3/projects/proj-memory-policy/work-sessions",
            json={
                "kind": "agent_chat",
                "title": "Too broad memory",
                "execution_defaults": {
                    "memory_policy": {"mode": "read_write"}
                },
            },
        )
        assert invalid_mode.status_code == 400
        assert "memory mode" in invalid_mode.json()["detail"]

        invalid_ttl = client.post(
            "/runtime-v3/projects/proj-memory-policy/work-sessions",
            json={
                "kind": "agent_chat",
                "title": "Too long memory",
                "execution_defaults": {
                    "memory_policy": {"working_ttl_seconds": 7_200}
                },
            },
        )
        assert invalid_ttl.status_code == 400
        assert "TTL" in invalid_ttl.json()["detail"]

        valid = client.post(
            "/runtime-v3/projects/proj-memory-policy/work-sessions",
            json={
                "kind": "agent_chat",
                "title": "Narrow memory",
                "execution_defaults": {
                    "memory_policy": {
                        "mode": "read",
                        "max_records": 2,
                        "working_ttl_seconds": 900,
                    }
                },
            },
        )
        assert valid.status_code == 201, valid.text
        session_id = valid.json()["session"]["work_session_id"]
        invalid_run = client.post(
            f"/runtime-v3/work-sessions/{session_id}/runs",
            json={
                "objective": "Inspect the authorized target.",
                "memory_policy": {"mode": "read_write"},
            },
        )
        assert invalid_run.status_code == 400
        assert "run memory mode" in invalid_run.json()["detail"]

        updated = client.patch(
            "/runtime-v3/projects/proj-memory-policy",
            json={
                "memory_policy": {"mode": "disabled", "max_records": 0},
                "reason": "disable project memory",
            },
        )
        assert updated.status_code == 200, updated.text
        snapshot = updated.json()["config_snapshot"]
        assert snapshot["version"] == 2
        assert snapshot["memory_policy"]["mode"] == "disabled"


def test_project_memory_api_is_isolated_deletable_and_audited(
    tmp_path: Path,
    monkeypatch,
) -> None:
    app = _app(tmp_path, monkeypatch)
    with TestClient(app) as client:
        _create_project(client, "proj-memory-a")
        _create_project(client, "proj-memory-b")
        memory = app.state.runtime_v3_product_surface.manager.memory
        assert memory is not None
        task_a = _task("proj-memory-a", "run-memory-a")
        task_b = _task("proj-memory-b", "run-memory-b")
        memory.remember(
            task=task_a,
            run_id="run-memory-a",
            observation=_observation("obs-memory-a", "Project A observation."),
        )
        memory.remember(
            task=task_b,
            run_id="run-memory-b",
            observation=_observation("obs-memory-b", "Project B observation."),
        )

        response = client.get(
            "/runtime-v3/projects/proj-memory-a/memory",
            params={"include_deleted": "true"},
        )
        assert response.status_code == 200, response.text
        view = response.json()
        assert view["backend_enabled"] is True
        assert view["active_count"] == 1
        assert len(view["records"]) == 1
        record = view["records"][0]
        assert record["project_id"] == "proj-memory-a"
        assert record["summary"] == "Project A observation."
        assert record["layer"] == "agent_instance"
        assert view["audit"][0]["action"] == "written"

        deleted = client.delete(
            "/runtime-v3/projects/proj-memory-a/memory/"
            + record["memory_id"]
        )
        assert deleted.status_code == 200
        assert deleted.json()["deleted"] is True
        deleted_view = client.get(
            "/runtime-v3/projects/proj-memory-a/memory",
            params={"include_deleted": "true"},
        ).json()
        assert deleted_view["active_count"] == 0
        assert deleted_view["tombstone_count"] == 1
        assert deleted_view["records"][0]["summary"] == ""
        assert deleted_view["audit"][0]["action"] == "deleted"
        assert "Project A observation" not in str(deleted_view["audit"])

        project_b = client.get(
            "/runtime-v3/projects/proj-memory-b/memory"
        ).json()
        assert project_b["active_count"] == 1
        other_id = project_b["records"][0]["memory_id"]
        wrong_project = client.delete(
            f"/runtime-v3/projects/proj-memory-a/memory/{other_id}"
        )
        assert wrong_project.status_code == 200
        assert wrong_project.json()["deleted"] is False
        assert client.get(
            "/runtime-v3/projects/proj-memory-b/memory"
        ).json()["active_count"] == 1

        global_layer = client.get(
            "/runtime-v3/projects/proj-memory-a/memory",
            params={"layer": "global_knowledge"},
        )
        assert global_layer.status_code == 400
