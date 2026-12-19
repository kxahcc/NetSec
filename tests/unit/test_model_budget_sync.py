"""Model budget changes must reach the already-running worker daemon."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.agent_worker_daemon import AgentWorkerDaemonConfig  # noqa: E402
from netsec_control_plane.route_model_provider import (  # noqa: E402
    apply_model_budgets_to_daemon,
    register_model_provider_routes,
)
from netsec_control_plane.model_config import ModelProviderStatus  # noqa: E402


def test_saved_budgets_replace_the_live_daemon_caps() -> None:
    daemon = SimpleNamespace(
        config=AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000")
    )

    apply_model_budgets_to_daemon(
        daemon,
        SimpleNamespace(
            global_uncached_token_budget=180_000,
            global_cost_budget_usd=0.2,
            global_tool_call_budget=70,
        ),
    )

    assert daemon.config.max_uncached_tokens_per_engagement == 180_000
    assert daemon.config.max_cost_per_engagement_usd == 0.2
    assert daemon.config.max_tool_calls_per_engagement == 70


def test_model_provider_update_invokes_the_budget_sync_callback() -> None:
    app = FastAPI()
    updated: list[object] = []

    class Store:
        @staticmethod
        def update(_update, *, owner=None):
            return ModelProviderStatus(
                provider="test",
                model="test-model",
                base_url=None,
                api_path=None,
                auth_env=None,
                configured=True,
                source="test",
                global_uncached_token_budget=250_000,
                global_cost_budget_usd=0.25,
                global_tool_call_budget=80,
            )

        @staticmethod
        def list_role_statuses(*, owner=None):
            return []

    register_model_provider_routes(
        app,
        _resolve_model_owner=lambda request, owner_user_id=None: owner_user_id,
        _snapshot_config_before_change=lambda: None,
        active_model_config_store=Store(),
        _on_model_provider_changed=updated.append,
    )

    response = TestClient(app).put(
        "/model-provider",
        json={
            "global_uncached_token_budget": 250_000,
            "global_cost_budget_usd": 0.25,
            "global_tool_call_budget": 80,
        },
    )

    assert response.status_code == 200, response.text
    assert len(updated) == 1
