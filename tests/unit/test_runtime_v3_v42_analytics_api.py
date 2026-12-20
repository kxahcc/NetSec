from __future__ import annotations

import sys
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
from netsec_runtime_v3_contracts import RunEventType, TaskSpec  # noqa: E402
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


PROJECT_ID = "proj-v42-analytics-api"


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "AdminPass123!")
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    settings = runtime_v3_settings(tmp_path, auth_enabled=False)
    return TestClient(create_app(model_config_store=model_store, settings=settings))


def test_project_analytics_api_returns_typed_real_aggregate(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    created = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": PROJECT_ID,
            "title": "V4.2 analytics API",
            "targets": ["example.test"],
            "risk_mode": "manual_review",
            "assessment_focus": ["attack_surface"],
        },
    )
    assert created.status_code == 201, created.text
    runtime_store = (
        client.app.state.runtime_v3_product_surface
        .product_service
        .runtime_store
    )
    runtime_store.create_run(
        "run-v42-analytics-api",
        TaskSpec(
            task_id="task-v42-analytics-api",
            objective="Fixture analytics run.",
            task_type="recon",
            target="example.test",
            metadata={"project_id": PROJECT_ID, "title": "Analytics fixture"},
        ),
    )
    runtime_store.append_event("run-v42-analytics-api", RunEventType.RUN_STARTED, {})
    runtime_store.append_event(
        "run-v42-analytics-api",
        RunEventType.MODEL_DECISION,
        {
            "step": 0,
            "action_id": "action-1",
            "action": {"kind": "finish", "finish_reason": "done"},
            "model_invocation": True,
            "usage": {
                "provider": "fixture",
                "model": "fixture-model",
                "prompt_tokens": 1000,
                "cached_prompt_tokens": 100,
                "uncached_prompt_tokens": 900,
                "completion_tokens": 5,
                "estimated_cost_usd": 0.001,
                "cache_telemetry_reported": True,
            },
        },
    )
    runtime_store.append_event(
        "run-v42-analytics-api",
        RunEventType.RUN_FINISHED,
        {"status": "succeeded", "reason": "objective_verified"},
    )

    response = client.get(f"/runtime-v3/projects/{PROJECT_ID}/analytics")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["schema_version"] == "netsec.runtime_v3_project_analytics/1"
    assert body["scope"]["run_count"] == 1
    assert body["scope"]["completed_run_count"] == 1
    assert body["model_usage"]["measured_runs"] == 1
    assert body["model_usage"]["missing_telemetry_runs"] == 0
    assert body["model_usage"]["prompt_tokens"] == 1000
    assert body["model_usage"]["completion_tokens"] == 5
    assert body["harness"]["cache_measured_samples"] == 1
    assert body["harness"]["overall_cache_hit_rate"] == 0.1
    assert body["runs"][0]["run_id"] == "run-v42-analytics-api"
    assert body["runs"][0]["cache_hit_rate"] == 0.1
