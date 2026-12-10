from __future__ import annotations

import sys
from pathlib import Path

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
        allow_legacy_execution=False,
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
    runtime = client.get("/engagements/eng-v3-scope/agent-runtime?lightweight=true")
    assert runtime.status_code == 200
    task = next(
        item for item in runtime.json()["tasks"] if item["task_id"] == payload["task_id"]
    )
    assert task["metadata"]["runtime_v3_run_id"] == payload["run_id"]
    assert task["metadata"]["execution_owner"] == "runtime_v3"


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
