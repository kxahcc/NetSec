from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import InMemoryControlPlaneStore, ServerSettings, create_app  # noqa: E402
from netsec_control_plane.cli import build_parser  # noqa: E402


def test_product_default_freezes_legacy_execution(monkeypatch) -> None:
    monkeypatch.delenv("NETSEC_ALLOW_LEGACY_EXECUTION", raising=False)
    settings = ServerSettings()
    assert settings.agent_worker_mode == "disabled"
    assert not hasattr(settings, "allow_legacy_execution")
    cli = build_parser().parse_args([])
    assert not hasattr(cli, "allow_legacy_execution")
    assert not hasattr(cli, "agent_worker_mode")


@pytest.mark.parametrize(
    "argv",
    (
        ["--agent-worker-run", "eng-1"],
        ["--worker-pool-run", "eng-1"],
        ["--worker-pool-preflight", "eng-1"],
        ["--allow-legacy-execution"],
    ),
)
def test_retired_worker_cli_entrypoints_are_rejected(argv) -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args(argv)


def test_legacy_graph_host_and_worker_routes_are_deleted() -> None:
    settings = ServerSettings(
        agent_worker_mode="disabled",
    )
    app = create_app(store=InMemoryControlPlaneStore(), settings=settings)
    paths = {getattr(route, "path", "") for route in app.routes}

    assert not any(path.startswith("/engagements/") and "agent-framework" in path for path in paths)
    assert not any(path.startswith("/engagements/") and "host-runs" in path for path in paths)
    assert not any(path.startswith("/engagements/") and "agent-runtime" in path for path in paths)
    assert not any(path.startswith("/engagements/") and "attack-chains" in path for path in paths)
    assert not any(path.startswith("/engagements/") and "/actions" in path for path in paths)
    assert "/action-requests/{action_request_id}:decide" not in paths


@pytest.mark.parametrize("worker_mode", ("embedded", "external"))
def test_legacy_worker_mode_cannot_be_reenabled(worker_mode) -> None:
    with pytest.raises(ValidationError):
        ServerSettings(agent_worker_mode=worker_mode)


def test_legacy_execution_switch_is_not_a_server_setting() -> None:
    with pytest.raises(ValidationError):
        ServerSettings(allow_legacy_execution=True)


def test_system_status_names_runtime_v3_as_the_only_execution_owner() -> None:
    app = create_app(store=InMemoryControlPlaneStore())
    client = TestClient(app)
    payload = client.get("/system/status?refresh=true").json()
    execution = payload["runtime"]["agent_execution"]
    assert execution["primary_runtime"] == "runtime_v3_agent_kernel"
    assert execution["normal_task_owner"] == "runtime_v3_run_manager"
    assert execution["worker_pool_role"] == "retired"
    assert payload["runtime"]["runtime_v3"]["status"] == "active"
    assert payload["runtime"]["legacy_compatibility"]["agent_worker"]["status"] == "retired"
