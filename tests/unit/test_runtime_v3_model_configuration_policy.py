from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
    ModelProviderUpdate,
)
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


def _store(tmp_path: Path) -> LocalModelConfigStore:
    return LocalModelConfigStore(
        ModelProviderDefaults(
            provider="deepseek_official",
            backend="litellm",
            model="seed-model",
            base_url="http://127.0.0.1:9/v1",
            api_path="/chat/completions",
            auth_env="DEEPSEEK_API_KEY",
        ),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={
            "DEEPSEEK_API_KEY": "test-value",
            "OPENAI_API_KEY": "test-value",
        },
    )


def _route_store(tmp_path: Path) -> tuple[LocalModelConfigStore, dict, dict]:
    store = _store(tmp_path)
    first = store.update(
        ModelProviderUpdate(
            provider="deepseek_official",
            backend="litellm",
            model="model-a",
            base_url="http://127.0.0.1:9/v1",
            api_path="/chat/completions",
            auth_env="DEEPSEEK_API_KEY",
            actor_id="test",
        )
    )
    second = store.update(
        ModelProviderUpdate(
            provider="openai",
            backend="litellm",
            model="model-b",
            base_url="http://127.0.0.1:10/v1",
            api_path="/chat/completions",
            auth_env="OPENAI_API_KEY",
            actor_id="test",
        )
    )
    routes = {item.model: item for item in store.list_configured_routes()}
    assert first.model == "model-a"
    assert second.model == "model-b"
    return store, routes["model-a"].model_dump(mode="json"), routes["model-b"].model_dump(mode="json")


def test_model_provider_catalog_retains_previous_routes_and_role_defaults(tmp_path: Path) -> None:
    store, route_a, route_b = _route_store(tmp_path)
    routes = store.list_configured_routes()
    assert {"model-a", "model-b"} <= {item.model for item in routes}

    route_a_model = next(
        item for item in store.list_configured_routes() if item.model == "model-a"
    )
    status = store.get_route_status(route_a_model, "evidence_judge")
    assert status.configured is True
    assert status.role == "evidence_judge"
    assert status.model == "model-a"
    assert route_b["model"] == "model-b"


def test_project_session_run_model_boundaries_and_freeze(tmp_path: Path) -> None:
    store, route_a, route_b = _route_store(tmp_path)
    client = TestClient(
        create_app(
            model_config_store=store,
            settings=runtime_v3_settings(tmp_path),
        )
    )
    choices = client.get("/model-provider/choices")
    assert choices.status_code == 200, choices.text
    assert {"model-a", "model-b"} <= {
        item["route"]["model"] for item in choices.json()["choices"]
    }
    created = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": "model-policy-project",
            "title": "Model policy project",
            "targets": ["example.test"],
            "model_policy": {
                "allowed_model_routes": [route_a, route_b],
                "default_model_route": route_a,
                "default_reasoning_effort": "low",
                "max_cost_usd": 2.5,
            },
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["config_snapshot"]["model_policy"]["default_model_route"]["model"] == "model-a"

    session = client.post(
        "/runtime-v3/projects/model-policy-project/work-sessions",
        json={
            "kind": "agent_chat",
            "title": "Session model defaults",
            "execution_defaults": {
                "model_route": route_b,
                "reasoning_effort": "high",
                "max_steps": 11,
                "max_cost_usd": 1.2,
                "max_uncached_tokens": 50000,
                "max_tool_calls": 40,
                "allowed_model_routes": [route_a, route_b],
            },
        },
    )
    assert session.status_code == 201, session.text
    session_id = session.json()["session"]["work_session_id"]
    launched = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={"objective": "Use the session model default."},
    )
    assert launched.status_code == 202, launched.text
    runtime_store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    task = runtime_store.task(launched.json()["run_id"])
    assert task.metadata["model_selection_source"] == "session_default"
    assert task.metadata["reasoning_selection_source"] == "session_default"
    assert task.metadata["model_bindings"]["planner"]["model"] == "model-b"
    assert task.metadata["model_bindings"]["planner"]["reasoning_effort"] == "high"
    assert task.metadata["model_bindings"]["judge"]["model"] == "model-b"
    assert task.metadata["model_bindings"]["objective_verifier"]["model"] == "model-b"
    assert task.metadata["max_steps"] == 11
    assert task.metadata["run_budget_policy"]["max_cost_usd"] == 1.2
    assert task.metadata["run_budget_policy"]["sources"]["max_cost_usd"] == "session_default"
    assert task.metadata["execution_budget"]["run_limits"]["max_cost_usd"] == 1.2
    assert task.metadata["execution_budget"]["run_limits"]["max_uncached_tokens"] == 50000
    assert task.metadata["execution_budget"]["run_limits"]["max_tool_calls"] == 40

    override = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={
            "objective": "Override model within the project boundary.",
            "model_route": route_a,
            "reasoning_effort": "medium",
            "max_steps": 13,
            "max_cost_usd": 0.9,
            "max_uncached_tokens": 30000,
            "max_tool_calls": 25,
        },
    )
    assert override.status_code == 202, override.text
    override_task = runtime_store.task(override.json()["run_id"])
    assert override_task.metadata["model_selection_source"] == "run_override"
    assert override_task.metadata["model_bindings"]["planner"]["model"] == "model-a"
    assert override_task.metadata["model_bindings"]["planner"]["reasoning_effort"] == "medium"
    assert override_task.metadata["max_steps"] == 13
    assert override_task.metadata["run_budget_policy"]["sources"]["max_cost_usd"] == "run_override"
    assert override_task.metadata["execution_budget"]["run_limits"]["max_cost_usd"] == 0.9

    over_budget = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={
            "objective": "Try to exceed the session budget.",
            "max_cost_usd": 2.0,
        },
    )
    assert over_budget.status_code == 400
    assert "budget ceiling" in over_budget.json()["detail"]

    outside = client.post(
        f"/runtime-v3/work-sessions/{session_id}/runs",
        json={
            "objective": "Use a model outside the project allowlist.",
            "model_route": {
                **route_a,
                "model": "unapproved-model",
            },
        },
    )
    assert outside.status_code == 400
    assert "boundary" in outside.json()["detail"]

    narrowed = client.post(
        "/runtime-v3/projects/model-policy-project/work-sessions",
        json={
            "kind": "agent_chat",
            "title": "Narrower session",
            "execution_defaults": {
                "model_route": route_a,
                "allowed_model_routes": [route_a],
            },
        },
    )
    assert narrowed.status_code == 201, narrowed.text
    narrowed_id = narrowed.json()["session"]["work_session_id"]
    rejected = client.post(
        f"/runtime-v3/work-sessions/{narrowed_id}/runs",
        json={
            "objective": "Try to escape the session model allowlist.",
            "model_route": route_b,
        },
    )
    assert rejected.status_code == 400
    assert "boundary" in rejected.json()["detail"]


def test_project_model_policy_rejects_unconfigured_route(tmp_path: Path) -> None:
    store, route_a, _route_b = _route_store(tmp_path)
    client = TestClient(
        create_app(
            model_config_store=store,
            settings=runtime_v3_settings(tmp_path),
        )
    )
    response = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": "bad-model-policy",
            "title": "Bad model policy",
            "targets": ["example.test"],
            "model_policy": {
                "allowed_model_routes": [{**route_a, "model": "not-configured"}],
                "default_model_route": {**route_a, "model": "not-configured"},
            },
        },
    )
    assert response.status_code == 400
    assert "not configured or available" in response.json()["detail"]
