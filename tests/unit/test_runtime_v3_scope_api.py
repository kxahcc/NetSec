from __future__ import annotations

import sys
from pathlib import Path

import yaml
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import InMemoryControlPlaneStore, ServerSettings, create_app  # noqa: E402
from netsec_control_plane.model_config import LocalModelConfigStore, ModelProviderDefaults  # noqa: E402


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    settings = ServerSettings(
        agent_worker_mode="disabled",
    )
    client = TestClient(
        create_app(
            store=InMemoryControlPlaneStore(),
            model_config_store=model_store,
            settings=settings,
        )
    )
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
    assert len(catalog_payload["roles"]) == 16
    assert any(
        item["pack_id"] == "cloud"
        for item in catalog_payload["capability_packs"]
    )
    assert any(
        item["profile_id"] == "competition-sandbox"
        for item in catalog_payload["environments"]
    )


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
    request_schema = schema["components"]["schemas"][
        "RuntimeV3EngagementRunCreateRequest"
    ]
    assert "environment_profile" in request_schema["properties"]
    assert "resource_scope_targets" in request_schema["properties"]
    assert "capability_packs" in request_schema["properties"]
    catalog_schema = schema["components"]["schemas"]["RuntimeV3CatalogResponse"]
    assert {"task_types", "roles", "capability_packs", "environments"} <= set(
        catalog_schema["properties"]
    )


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
