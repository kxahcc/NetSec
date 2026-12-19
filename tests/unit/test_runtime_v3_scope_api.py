from __future__ import annotations

import sys
import zipfile
from io import BytesIO
from pathlib import Path

import yaml
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import InMemoryControlPlaneStore, ServerSettings, create_app  # noqa: E402
from netsec_control_plane.model_config import LocalModelConfigStore, ModelProviderDefaults  # noqa: E402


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
    client = TestClient(
        create_app(
            store=InMemoryControlPlaneStore(),
            model_config_store=model_store,
            settings=settings,
        )
    )
    if not auth_enabled:
        created = client.post(
            "/engagements",
            json={
                "engagement_id": "eng-v3-scope",
                "title": "V3 scope fixture",
                "root_domains": ["example.test"],
                "risk_mode": "manual_review",
            },
        )
        assert created.status_code == 200, created.text
    return client


def test_engagement_v3_run_uses_control_plane_scope_and_links_task(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)

    launched = client.post(
        "/runtime-v3/engagements/eng-v3-scope/runs",
        json={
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
    assert client.get(
        "/engagements/eng-v3-scope/agent-runtime?lightweight=true"
    ).status_code == 404
    assert run_view.json()["summary"]["task_type"] == "web"
    catalog = client.get("/runtime-v3/engagements/eng-v3-scope/catalog")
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


def test_engagement_v3_run_binds_explicit_domain_role_and_capability_packs(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)

    launched = client.post(
        "/runtime-v3/engagements/eng-v3-scope/runs",
        json={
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
    assert summary["capability_packs"] == ["web-api"]


def test_engagement_v3_run_rejects_unknown_or_incompatible_domain_role(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    before = len(client.get("/runtime-v3/runs").json())

    unknown = client.post(
        "/runtime-v3/engagements/eng-v3-scope/runs",
        json={
            "objective": "Reject an unknown Agent role.",
            "task_type": "web",
            "agent_role": "not_a_registered_role",
        },
    )
    incompatible = client.post(
        "/runtime-v3/engagements/eng-v3-scope/runs",
        json={
            "objective": "Reject an incompatible Agent role.",
            "task_type": "web",
            "agent_role": "cryptography_analyst",
            "agent_profile_id": "runtime-v3-crypto-agent",
        },
    )
    mismatched = client.post(
        "/runtime-v3/engagements/eng-v3-scope/runs",
        json={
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


def test_engagement_v3_run_rejects_caller_supplied_scope_fields(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)

    response = client.post(
        "/runtime-v3/engagements/eng-v3-scope/runs",
        json={
            "objective": "Attempt scope expansion.",
            "task_type": "web",
            "target": "https://outside.test",
            "scope_targets": ["https://outside.test"],
        },
    )

    assert response.status_code == 422


def test_runtime_v3_openapi_exposes_catalog_and_server_owned_profile(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)

    schema = client.get("/openapi.json").json()
    assert "/runtime-v3/engagements/{engagement_id}/catalog" in schema["paths"]
    assert "/runtime-v3/engagements/{engagement_id}/packages:upload" in schema["paths"]
    request_schema = schema["components"]["schemas"][
        "RuntimeV3EngagementRunCreateRequest"
    ]
    assert "environment_profile" in request_schema["properties"]
    assert "resource_scope_targets" in request_schema["properties"]
    assert "capability_packs" in request_schema["properties"]
    assert "agent_profile_id" in request_schema["properties"]
    assert "agent_role" in request_schema["properties"]
    assert "preset_id" in request_schema["properties"]
    assert "target_context" in request_schema["properties"]
    assert "continuity_mode" in request_schema["properties"]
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
        "/runtime-v3/engagements/eng-v3-scope/packages:upload",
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
        "/runtime-v3/engagements/eng-v3-scope/packages:upload",
        data={"package_name": "fixture-task"},
        files={"file": ("fixture-task.zip", payload, "application/zip")},
    )
    assert duplicate.status_code == 409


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
    engagement = client.post(
        "/engagements",
        headers=alice_headers,
        json={
            "engagement_id": "eng-v3-package-auth",
            "title": "Package authorization fixture",
            "root_domains": ["example.test"],
            "risk_mode": "manual_review",
        },
    )
    assert engagement.status_code == 200, engagement.text
    archive = _zip_bytes("../escape.txt", b"must not be written")

    denied = client.post(
        "/runtime-v3/engagements/eng-v3-package-auth/packages:upload",
        headers=bob_headers,
        data={"package_name": "escape-task"},
        files={"file": ("escape.zip", archive, "application/zip")},
    )
    assert denied.status_code == 404

    rejected = client.post(
        "/runtime-v3/engagements/eng-v3-package-auth/packages:upload",
        headers=alice_headers,
        data={"package_name": "escape-task"},
        files={"file": ("escape.zip", archive, "application/zip")},
    )
    assert rejected.status_code == 400
    assert not (tmp_path / "escape.txt").exists()
    assert not (tmp_path / "packages" / "escape-task").exists()


def test_engagement_v3_run_rejects_unapproved_assets_and_evaluatorless_modes(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)

    host = client.post(
        "/runtime-v3/engagements/eng-v3-scope/runs",
        json={
            "objective": "Use an unknown asset.",
            "task_type": "host",
            "asset_ids": ["asset-does-not-exist"],
        },
    )
    benchmark = client.post(
        "/runtime-v3/engagements/eng-v3-scope/runs",
        json={
            "objective": "Submit a benchmark proof.",
            "task_type": "benchmark",
        },
    )

    assert host.status_code == 400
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

    launched = client.post(
        "/runtime-v3/engagements/eng-v3-scope/runs",
        json={
            "objective": "Run the registered benchmark adapter.",
            "task_type": "benchmark",
            "adapter_id": "fixture-benchmark",
            "max_steps": 2,
        },
    )

    assert launched.status_code == 202, launched.text
    assert launched.json()["run_id"].startswith("v3-")
