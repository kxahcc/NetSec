from __future__ import annotations

import json
import sys
import zipfile
from io import BytesIO
from pathlib import Path

import yaml
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "execution"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.model_config import LocalModelConfigStore, ModelProviderDefaults  # noqa: E402
from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from netsec_execution_service import TargetMaterialization  # noqa: E402
from netsec_runtime_v3_contracts import TargetLifecycleMode  # noqa: E402
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


def _client(
    tmp_path: Path,
    monkeypatch,
    *,
    auth_enabled: bool = False,
    allow_self_registration: bool = False,
    ephemeral_target_manager=None,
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
        allow_self_registration=allow_self_registration,
    )
    client = TestClient(
        create_app(
            model_config_store=model_store,
            settings=settings,
            ephemeral_target_manager=ephemeral_target_manager,
        )
    )
    if not auth_enabled:
        created = client.post(
            "/runtime-v3/projects",
            json={
                "project_id": "eng-v3-scope",
                "title": "V3 scope fixture",
                "targets": ["example.test"],
                "risk_mode": "manual_review",
            },
        )
        assert created.status_code == 201, created.text
    return client


def _start_run(
    client: TestClient,
    payload: dict[str, object],
    *,
    project_id: str = "eng-v3-scope",
):
    session = client.post(
        "/runtime-v3/work-sessions",
        json={"kind": "agent_chat", "title": "Runtime V3 scope run"},
    )
    assert session.status_code == 201, session.text
    session_id = session.json()["session"]["work_session_id"]
    return client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={"project_id": project_id, **payload},
    )


def test_project_v3_run_uses_control_plane_scope_and_links_task(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)

    launched = _start_run(
        client,
        {
            "objective": "Assess the authorized domain.",
            "task_type": "web",
            "title": "Authorized V3 web run",
        },
    )
    assert launched.status_code == 202, launched.text
    payload = launched.json()
    assert payload["run_id"].startswith("v3-")
    assert payload["task_id"]
    run_view = client.get(f"/runtime-v3/runs/{payload['run_id']}")
    assert run_view.status_code == 200, run_view.text
    assert run_view.json()["summary"]["run_id"] == payload["run_id"]
    assert client.get("/engagements/eng-v3-scope/agent-runtime?lightweight=true").status_code == 404
    assert run_view.json()["summary"]["task_type"] == "web"
    assert run_view.json()["summary"]["project_id"] == "eng-v3-scope"
    catalog = client.get("/runtime-v3/projects/eng-v3-scope/catalog")
    assert catalog.status_code == 200, catalog.text
    catalog_payload = catalog.json()
    assert "cloud" in catalog_payload["task_types"]
    assert len(catalog_payload["roles"]) == 19
    assert any(
        item["pack_id"] == "cloud"
        for item in catalog_payload["capability_packs"]
    )
    assert any(
        item["profile_id"] == "competition-sandbox"
        for item in catalog_payload["environments"]
    )


def test_project_v3_run_binds_explicit_domain_role_and_capability_packs(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)

    launched = _start_run(
        client,
        {
            "objective": "Assess the authorized web target with the selected domain Agent.",
            "task_type": "web",
            "title": "Explicit professional web run",
            "agent_role": "web_security_analyst",
            "agent_profile_id": "runtime-v3-web-agent",
            "preset_id": "assessment",
            "target_context": "live",
            "continuity_mode": "sustained",
            "capability_packs": ["web-api"],
            "max_steps": 1,
        },
    )

    assert launched.status_code == 202, launched.text
    run_id = launched.json()["run_id"]
    summary = client.get(f"/runtime-v3/runs/{run_id}").json()["summary"]
    assert summary["agent_role"] == "web_security_analyst"
    assert summary["agent_profile_id"] == "runtime-v3-web-agent"
    assert summary["preset_id"] == "assessment"
    assert summary["target_context"] == "live"
    assert summary["continuity_mode"] == "sustained"
    assert summary["agent_instance_id"].endswith("-root")
    # Project-bound Runs freeze the requested domain pack plus the
    # platform-owned project-planning pack when the project policy and
    # environment allow it.  The planning pack is internal/resident, not a
    # domain workflow, and its capability still cannot target the network.
    assert summary["capability_packs"] == ["web-api", "assessment-planning"]


def test_project_v3_run_rejects_unknown_or_incompatible_domain_role(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    before = len(client.get("/runtime-v3/runs").json())

    unknown = _start_run(
        client,
        {
            "objective": "Reject an unknown Agent role.",
            "task_type": "web",
            "agent_role": "not_a_registered_role",
        },
    )
    incompatible = _start_run(
        client,
        {
            "objective": "Reject an incompatible Agent role.",
            "task_type": "web",
            "agent_role": "cryptography_analyst",
            "agent_profile_id": "runtime-v3-crypto-agent",
        },
    )
    mismatched = _start_run(
        client,
        {
            "objective": "Reject a mismatched Agent role and profile.",
            "task_type": "web",
            "agent_role": "web_security_analyst",
            "agent_profile_id": "runtime-v3-crypto-agent",
        },
    )

    assert unknown.status_code == 400
    assert "unknown Runtime V3 agent role" in unknown.json()["detail"]
    assert incompatible.status_code == 400
    assert "does not support task type" in incompatible.json()["detail"]
    assert mismatched.status_code == 400
    assert "does not match" in mismatched.json()["detail"]
    assert len(client.get("/runtime-v3/runs").json()) == before


def test_project_v3_run_rejects_caller_supplied_scope_fields(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)

    response = _start_run(
        client,
        {
            "objective": "Attempt scope expansion.",
            "task_type": "web",
            "target": "https://outside.test",
            "scope_targets": ["https://outside.test"],
        },
    )

    assert response.status_code == 422
    outside = _start_run(
        client,
        {
            "objective": "Attempt to target an endpoint outside the project scope.",
            "task_type": "web",
            "target": "https://outside.test",
        },
    )
    assert outside.status_code == 400


def test_runtime_v3_openapi_exposes_catalog_and_server_owned_profile(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)

    schema = client.get("/openapi.json").json()
    assert "/runtime-v3/projects/{project_id}/catalog" in schema["paths"]
    assert "/runtime-v3/projects/{project_id}/packages:upload" in schema["paths"]
    assert "/runtime-v3/projects/{project_id}/adapters:preflight" in schema["paths"]
    assert "/runtime-v3/engagements/{engagement_id}/runs" not in schema["paths"]
    request_schema = schema["components"]["schemas"][
        "WorkSessionRunCreateRequest"
    ]
    assert "project_id" in request_schema["properties"]
    assert "capability_packs" in request_schema["properties"]
    assert "agent_profile_id" in request_schema["properties"]
    assert "agent_role" in request_schema["properties"]
    assert "preset_id" in request_schema["properties"]
    assert "target_context" in request_schema["properties"]
    assert "continuity_mode" in request_schema["properties"]
    assert "scope_targets" not in request_schema["properties"]
    assert "environment" not in request_schema["properties"]
    from netsec_control_plane.runtime_v3_api_models import RuntimeV3RunRequest

    assert {
        "agent_profile_id",
        "agent_role",
        "preset_id",
        "target_context",
        "continuity_mode",
    } <= set(RuntimeV3RunRequest.model_fields)
    catalog_schema = schema["components"]["schemas"]["RuntimeV3CatalogResponse"]
    assert {"task_types", "roles", "capability_packs", "environments"} <= set(
        catalog_schema["properties"]
    )
    installed_schema = schema["components"]["schemas"][
        "RuntimeV3PackageInstallResponse"
    ]
    assert {
        "package_name",
        "filename",
        "sha256",
        "archive_bytes",
        "file_count",
        "extracted_bytes",
        "task_manifest_id",
        "adapter_id",
    } <= set(installed_schema["properties"])


def _zip_bytes(name: str, content: bytes) -> bytes:
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, content)
    return buffer.getvalue()


def test_runtime_v3_task_package_upload_installs_once_under_controlled_root(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    payload = _zip_bytes("task/objective.txt", b"assess only the declared scope")

    uploaded = client.post(
        "/runtime-v3/projects/eng-v3-scope/packages:upload",
        data={"package_name": "fixture-task"},
        files={"file": ("fixture-task.zip", payload, "application/zip")},
    )
    assert uploaded.status_code == 201, uploaded.text
    result = uploaded.json()
    assert result["schema_version"] == "netsec.runtime_v3_package_install/1"
    assert result["package_name"] == "fixture-task"
    assert result["archive_bytes"] == len(payload)
    assert result["file_count"] == 1
    assert (tmp_path / "packages" / "fixture-task" / "task" / "objective.txt").read_bytes() == b"assess only the declared scope"

    duplicate = client.post(
        "/runtime-v3/projects/eng-v3-scope/packages:upload",
        data={"package_name": "fixture-task"},
        files={"file": ("fixture-task.zip", payload, "application/zip")},
    )
    assert duplicate.status_code == 409


def test_installed_task_manifest_is_catalogued_preflighted_and_launchable(
    tmp_path: Path,
    monkeypatch,
) -> None:
    class LifecycleDouble:
        def __init__(self) -> None:
            self.disposed: list[str] = []

        def materialize(self, *, run_id: str, task, environment):
            target = "http://172.30.0.9:8080"
            metadata = {
                **task.metadata,
                "target_lifecycle_handle": {
                    "schema_version": "netsec.runtime_v3_target_handle/1",
                    "lifecycle": "ephemeral",
                    "owner": "platform",
                    "run_id": run_id,
                    "target": target,
                    "container_name": "fixture-task-target",
                    "network_name": "fixture-task-network",
                },
            }
            updated = task.model_copy(update={"target": target, "metadata": metadata})
            return TargetMaterialization(
                task=updated,
                environment=environment,
                handle=metadata["target_lifecycle_handle"],
                provisioned=True,
            )

        def dispose(self, *, run_id: str, task):
            del task
            self.disposed.append(run_id)
            return {
                "cleanup_verified": True,
                "container_absent": True,
                "network_absent": True,
                "errors": [],
            }

    adapter_config = tmp_path / "task-family-adapters.yaml"
    adapter_config.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_adapters/1",
                "adapters": [
                    {
                        "adapter_id": "fixture-task-family",
                        "binding_mode": "task_manifest",
                        "task_type": "benchmark",
                        "target_lifecycle": "ephemeral",
                        "environment_id": "runtime-v3-isolated-container",
                        "capability_packs": ["ctf", "exec-whitebox"],
                        "outcome_contract": {
                            "outcome_id": "fixture-task-family-outcome",
                            "kind": "benchmark",
                            "evaluator_required": True,
                        },
                        "evaluator": {
                            "evaluator_id": "fixture-task-family-oracle",
                            "submission": {
                                "url": "https://oracle.test/submit",
                                "body_template": {
                                    "task_instance_id": "{{task_instance_id}}",
                                    "flag": "{{solution}}",
                                },
                            },
                            "response": {},
                            "scope_targets": ["https://oracle.test"],
                        },
                        "termination": {"mode": "evaluator", "partial_allowed": True},
                    }
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("NETSEC_RUNTIME_V3_ADAPTER_CONFIG", str(adapter_config))
    lifecycle = LifecycleDouble()
    client = _client(
        tmp_path,
        monkeypatch,
        ephemeral_target_manager=lifecycle,
    )
    manifest = {
        "schema_version": "netsec.runtime_v3_task_manifest/1",
        "manifest_id": "fixture-case",
        "title": "Fixture benchmark case",
        "adapter_id": "fixture-task-family",
        "objective": "Recover the official fixture proof.",
        "managed_target": {
            "image": "netsec/challenge:fixture",
            "container_port": 8080,
        },
    }
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("readme.txt", "fixture material")
        archive.writestr("netsec-task-manifest.json", json.dumps(manifest))

    uploaded = client.post(
        "/runtime-v3/projects/eng-v3-scope/packages:upload",
        data={"package_name": "fixture-case-package"},
        files={"file": ("fixture-case.zip", buffer.getvalue(), "application/zip")},
    )
    assert uploaded.status_code == 201, uploaded.text
    effective_adapter_id = uploaded.json()["adapter_id"]
    assert effective_adapter_id == "task-package:fixture-case-package"

    catalog = client.get("/runtime-v3/projects/eng-v3-scope/catalog").json()
    adapter = next(
        item for item in catalog["adapters"] if item["adapter_id"] == effective_adapter_id
    )
    assert adapter["source"] == "task_package"
    assert adapter["available"] is True
    assert adapter["manifest_id"] == "fixture-case"
    assert adapter["objective"] == "Recover the official fixture proof."

    preflight = client.post(
        "/runtime-v3/projects/eng-v3-scope/adapters:preflight",
        json={"adapter_id": effective_adapter_id},
    )
    assert preflight.status_code == 200, preflight.text
    assert preflight.json()["passed"] is True
    assert len(lifecycle.disposed) == 1

    session = client.post(
        "/runtime-v3/projects/eng-v3-scope/work-sessions",
        json={
            "kind": "professional_task",
            "title": "Imported benchmark task",
            "objective": "Recover the official fixture proof.",
            "delivery_contract": {
                "task_type": "benchmark",
                "verification_mode": "evaluator",
                "evaluator_required": True,
                "adapter_id": effective_adapter_id,
                "preset_id": "benchmark",
                "target_context": "competition",
                "continuity_mode": "single_run",
                "capability_packs": ["ctf", "exec-whitebox"],
                "task_package": "fixture-case-package",
            },
        },
    )
    assert session.status_code == 201, session.text
    session_id = session.json()["session"]["work_session_id"]
    launched = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={
            "project_id": "eng-v3-scope",
            "objective": "Recover the official fixture proof.",
            "task_type": "benchmark",
            "adapter_id": effective_adapter_id,
            "target_context": "competition",
            "max_steps": 2,
        },
    )
    assert launched.status_code == 202, launched.text
    store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    frozen = store.task(launched.json()["run_id"])
    store.close()
    assert frozen.adapter_id == effective_adapter_id
    assert frozen.metadata["task_instance_id"] == "fixture-case"
    assert frozen.metadata["task_package"] == "fixture-case-package"
    assert frozen.metadata["adapter_profile_id"] == "fixture-task-family"
    assert frozen.metadata["adapter_snapshot"]["binding_mode"] == "self_contained"

    project = client.get("/runtime-v3/projects/eng-v3-scope").json()
    policy = project["config_snapshot"]["resource_policy"]
    policy["capability_packs"] = {"mode": "allowlist", "ids": ["web-api"]}
    updated = client.put(
        "/runtime-v3/projects/eng-v3-scope/resource-policy",
        json={"policy": policy, "reason": "preflight policy denial fixture"},
    )
    assert updated.status_code == 200, updated.text
    disposed = len(lifecycle.disposed)
    blocked = client.post(
        "/runtime-v3/projects/eng-v3-scope/adapters:preflight",
        json={"adapter_id": effective_adapter_id},
    )
    assert blocked.status_code == 200, blocked.text
    blocked_checks = {
        item["name"]: item for item in blocked.json()["checks"]
    }
    assert blocked.json()["passed"] is False
    assert blocked_checks["capability_packs"]["status"] == "failed"
    assert blocked_checks["managed_target"]["status"] == "failed"
    assert blocked_checks["cleanup"]["status"] == "skipped"
    assert len(lifecycle.disposed) == disposed


def test_runtime_v3_task_package_upload_rejects_escape_and_non_owner(
    tmp_path: Path,
    monkeypatch,
) -> None:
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
    project = client.post(
        "/runtime-v3/projects",
        headers=alice_headers,
        json={
            "project_id": "eng-v3-package-auth",
            "title": "Package authorization fixture",
            "targets": ["example.test"],
            "risk_mode": "manual_review",
        },
    )
    assert project.status_code == 201, project.text
    archive = _zip_bytes("../escape.txt", b"must not be written")

    denied = client.post(
        "/runtime-v3/projects/eng-v3-package-auth/packages:upload",
        headers=bob_headers,
        data={"package_name": "escape-task"},
        files={"file": ("escape.zip", archive, "application/zip")},
    )
    assert denied.status_code == 404

    rejected = client.post(
        "/runtime-v3/projects/eng-v3-package-auth/packages:upload",
        headers=alice_headers,
        data={"package_name": "escape-task"},
        files={"file": ("escape.zip", archive, "application/zip")},
    )
    assert rejected.status_code == 400
    assert not (tmp_path / "escape.txt").exists()
    assert not (tmp_path / "packages" / "escape-task").exists()


def test_project_v3_run_rejects_retired_asset_selection_and_evaluatorless_modes(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)

    host = _start_run(
        client,
        {
            "objective": "Use an unknown asset.",
            "task_type": "host",
            "asset_ids": ["asset-does-not-exist"],
        },
    )
    benchmark = _start_run(
        client,
        {
            "objective": "Submit a benchmark proof.",
            "task_type": "benchmark",
        },
    )

    assert host.status_code == 422
    assert benchmark.status_code == 400


def test_benchmark_adapter_id_passes_the_product_start_guard(
    tmp_path: Path,
    monkeypatch,
) -> None:
    adapter_config = tmp_path / "live-adapters.yaml"
    adapter_config.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_adapters/1",
                "adapters": [
                    {
                        "adapter_id": "fixture-benchmark",
                        "task_type": "benchmark",
                        "objective": "Submit proof to the configured benchmark.",
                        "target": "example.test",
                        "capability_packs": ["web-api"],
                        "outcome_contract": {
                            "outcome_id": "outcome-fixture-benchmark",
                            "kind": "benchmark",
                            "evaluator_required": True,
                        },
                        "evaluator": {
                            "evaluator_id": "fixture-oracle",
                            "submission": {
                                "url": "https://example.test/proof",
                                "body_mode": "solution_json",
                            },
                            "oracle": {
                                "url": "https://example.test/done",
                                "poll_interval_seconds": 0,
                                "max_wait_seconds": 1,
                                "response": {
                                    "accepted_values": ["True"],
                                    "rejected_values": ["False"],
                                },
                            },
                            "scope_targets": [
                                "https://example.test/challenge",
                                "https://example.test/proof",
                                "https://example.test/done",
                            ],
                        },
                        "termination": {"mode": "evaluator"},
                    }
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv(
        "NETSEC_RUNTIME_V3_ADAPTER_CONFIG",
        str(adapter_config),
    )
    client = _client(tmp_path, monkeypatch)

    launched = _start_run(
        client,
        {
            "objective": "Run the registered benchmark adapter.",
            "task_type": "benchmark",
            "adapter_id": "fixture-benchmark",
            "max_steps": 2,
        },
    )

    assert launched.status_code == 202, launched.text
    assert launched.json()["run_id"].startswith("v3-")


def test_workspace_only_adapter_never_inherits_a_project_network_target(
    tmp_path: Path,
    monkeypatch,
) -> None:
    adapter_config = tmp_path / "workspace-adapters.yaml"
    adapter_config.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_adapters/1",
                "adapters": [
                    {
                        "adapter_id": "fixture-workspace-only",
                        "task_type": "general",
                        "objective": "Analyze local challenge materials.",
                        "target_mode": "none",
                        "outcome_contract": {
                            "outcome_id": "outcome-fixture-workspace-only",
                            "kind": "open_ended",
                            "evaluator_required": False,
                        },
                    },
                    {
                        "adapter_id": "fixture-dynamic-target",
                        "task_type": "general",
                        "objective": "Analyze an explicitly supplied target.",
                        "target_mode": "dynamic",
                        "outcome_contract": {
                            "outcome_id": "outcome-fixture-dynamic",
                            "kind": "open_ended",
                            "evaluator_required": False,
                        },
                    },
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("NETSEC_RUNTIME_V3_ADAPTER_CONFIG", str(adapter_config))
    client = _client(tmp_path, monkeypatch)

    launched = _start_run(
        client,
        {
            "objective": "Analyze the uploaded challenge files.",
            "task_type": "general",
            "adapter_id": "fixture-workspace-only",
            "max_steps": 1,
        },
    )
    assert launched.status_code == 202, launched.text
    run_id = launched.json()["run_id"]
    frozen = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3").task(run_id)
    assert frozen.target == ""
    assert frozen.metadata["target_mode"] == "none"
    assert frozen.metadata["scope_targets"] == []

    catalog = client.get("/runtime-v3/projects/eng-v3-scope/catalog").json()
    adapter_rows = {item["adapter_id"]: item for item in catalog["adapters"]}
    assert adapter_rows["fixture-workspace-only"]["target"] == ""
    assert adapter_rows["fixture-workspace-only"]["target_mode"] == "none"
    assert adapter_rows["fixture-dynamic-target"]["target_mode"] == "dynamic"

    rejected = _start_run(
        client,
        {
            "objective": "Do not inject a target into a workspace-only task.",
            "task_type": "general",
            "adapter_id": "fixture-workspace-only",
            "target": "example.test",
            "max_steps": 1,
        },
    )
    assert rejected.status_code == 400, rejected.text
    assert "workspace-only adapter" in rejected.json()["detail"]

    dynamic_missing = _start_run(
        client,
        {
            "objective": "A dynamic adapter may use the project default target.",
            "task_type": "general",
            "adapter_id": "fixture-dynamic-target",
            "max_steps": 1,
        },
    )
    assert dynamic_missing.status_code == 202, dynamic_missing.text
    dynamic_task = RuntimeV3SQLiteStore(
        tmp_path / "runtime-v3.sqlite3"
    ).task(dynamic_missing.json()["run_id"])
    assert dynamic_task.target == "example.test"


def test_product_api_ephemeral_adapter_uses_isolated_profile_and_platform_target(
    tmp_path: Path,
    monkeypatch,
) -> None:
    class LifecycleDouble:
        def __init__(self) -> None:
            self.disposed: list[str] = []

        def materialize(self, *, run_id: str, task, environment):
            target = "http://172.30.0.9:8080"
            metadata = {
                **task.metadata,
                "scope_targets": [target],
                "target_lifecycle_handle": {
                    "schema_version": "netsec.runtime_v3_target_handle/1",
                    "lifecycle": "ephemeral",
                    "owner": "platform",
                    "run_id": run_id,
                    "target": target,
                    "container_name": "netsec-v3-target-api",
                    "network_name": "netsec-v3-net-api",
                },
            }
            updated = task.model_copy(
                update={
                    "target": target,
                    "target_lifecycle": TargetLifecycleMode.EPHEMERAL,
                    "metadata": metadata,
                }
            )
            return TargetMaterialization(
                task=updated,
                environment=environment,
                handle=metadata["target_lifecycle_handle"],
                provisioned=True,
            )

        def dispose(self, *, run_id: str, task):
            del task
            self.disposed.append(run_id)
            return {
                "schema_version": "netsec.runtime_v3_target_lifecycle_proof/1",
                "lifecycle": "ephemeral",
                "owner": "platform",
                "run_id": run_id,
                "cleanup_verified": True,
                "container_absent": True,
                "network_absent": True,
                "errors": [],
            }

    adapter_config = tmp_path / "ephemeral-adapters.yaml"
    adapter_config.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.runtime_v3_adapters/1",
                "adapters": [
                    {
                        "adapter_id": "fixture-ephemeral",
                        "task_type": "ctf",
                        "objective": "Solve the isolated challenge.",
                        "target_lifecycle": "ephemeral",
                        "managed_target": {
                            "image": "netsec/challenge:test",
                            "container_port": 8080,
                        },
                        "environment_id": "runtime-v3-isolated-container",
                        "outcome_contract": {
                            "outcome_id": "outcome-fixture-ephemeral",
                            "kind": "ctf",
                            "evaluator_required": True,
                        },
                        "evaluator": {
                            "evaluator_id": "fixture-ephemeral-oracle",
                            "submission": {
                                "url": "https://oracle.test/submit",
                                "body_template": {"flag": "{{solution}}"},
                            },
                            "response": {},
                            "scope_targets": ["https://oracle.test"],
                        },
                        "termination": {"mode": "evaluator", "partial_allowed": True},
                    }
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("NETSEC_RUNTIME_V3_ADAPTER_CONFIG", str(adapter_config))
    lifecycle = LifecycleDouble()
    client = _client(
        tmp_path,
        monkeypatch,
        ephemeral_target_manager=lifecycle,
    )

    catalog = client.get("/runtime-v3/projects/eng-v3-scope/catalog").json()
    adapter = next(
        item for item in catalog["adapters"] if item["adapter_id"] == "fixture-ephemeral"
    )
    assert adapter["target_lifecycle"] == "ephemeral"
    assert adapter["environment_id"] == "runtime-v3-isolated-container"

    launched = _start_run(
        client,
        {
            "objective": "Solve the isolated challenge.",
            "task_type": "ctf",
            "adapter_id": "fixture-ephemeral",
            "max_steps": 1,
        },
    )
    assert launched.status_code == 202, launched.text
    run_id = launched.json()["run_id"]
    store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    frozen = store.task(run_id)
    store.close()
    assert frozen.target == "http://172.30.0.9:8080"
    assert frozen.target_lifecycle is TargetLifecycleMode.EPHEMERAL
    assert frozen.metadata["scope_targets"] == ["http://172.30.0.9:8080"]

    rejected = _start_run(
        client,
        {
            "objective": "Do not supply an external ephemeral target.",
            "task_type": "ctf",
            "adapter_id": "fixture-ephemeral",
            "target": "https://attacker.invalid",
            "max_steps": 1,
        },
    )
    assert rejected.status_code == 400, rejected.text
    assert "provisioned by the platform" in rejected.json()["detail"]
    rejected_environment = _start_run(
        client,
        {
            "objective": "Do not run an ephemeral target on the host profile.",
            "task_type": "ctf",
            "adapter_id": "fixture-ephemeral",
            "environment_profile": "kali-full",
            "max_steps": 1,
        },
    )
    assert rejected_environment.status_code == 400, rejected_environment.text
    assert "requires environment profile" in rejected_environment.json()["detail"]
