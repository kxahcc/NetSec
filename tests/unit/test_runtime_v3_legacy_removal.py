from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import ServerSettings, create_app  # noqa: E402
from netsec_control_plane.cli import build_parser  # noqa: E402
from netsec_control_plane import runtime_v3_api_models  # noqa: E402
from tests.unit.runtime_v3_control_plane_support import (  # noqa: E402
    runtime_v3_settings,
)


def test_product_defaults_expose_only_v3_execution_settings() -> None:
    settings = ServerSettings()
    assert not hasattr(settings, "agent_worker_mode")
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
def test_removed_worker_cli_entrypoints_are_rejected(argv) -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args(argv)


def test_legacy_control_plane_routes_and_request_models_are_absent(
    tmp_path: Path,
) -> None:
    settings = runtime_v3_settings(tmp_path)
    app = create_app(settings=settings)
    paths = set(app.openapi()["paths"])

    assert not any(path.startswith("/engagements") for path in paths)
    assert not any(path.startswith("/missions") for path in paths)
    assert "/runtime-v3/engagements/{engagement_id}/runs" not in paths
    assert "/runtime-v3/projects/{project_id}" in paths
    assert not hasattr(
        runtime_v3_api_models,
        "RuntimeV3EngagementRunCreateRequest",
    )
    client = TestClient(app)
    assert client.get("/engagements/eng-1/agent-runtime?lightweight=true").status_code == 404


@pytest.mark.parametrize("worker_mode", ("embedded", "external"))
def test_legacy_worker_modes_are_not_valid_settings(worker_mode) -> None:
    with pytest.raises(ValidationError):
        ServerSettings(agent_worker_mode=worker_mode)


def test_legacy_execution_switch_is_not_a_server_setting() -> None:
    with pytest.raises(ValidationError):
        ServerSettings(allow_legacy_execution=True)


def test_launch_script_has_no_legacy_worker_switch() -> None:
    script = (
        ROOT / "deploy" / "scripts" / "kali" / "start-control-plane.sh"
    ).read_text(encoding="utf-8")
    assert "NETSEC_V2_AGENT_WORKER_EXECUTION_MODE" not in script


def test_system_status_names_runtime_v3_as_the_only_execution_owner(
    tmp_path: Path,
) -> None:
    client = TestClient(create_app(settings=runtime_v3_settings(tmp_path)))
    payload = client.get("/system/status?refresh=true").json()
    execution = payload["runtime"]["agent_execution"]
    assert execution["primary_runtime"] == "runtime_v3_agent_kernel"
    assert execution["normal_task_owner"] == "runtime_v3_run_manager"
    assert execution["worker_pool_role"] == "retired"
    assert payload["runtime"]["runtime_v3"]["status"] == "active"
    assert "legacy_compatibility" not in payload["runtime"]

    health = client.get("/health").json()
    assert {"runtime_v3", "projects", "work_sessions", "agent_runs"} <= set(
        health["capabilities"]
    )
    assert "agent_runtime" not in health["capabilities"]
    assert "langgraph_checkpoint_resume_fork" not in health["capabilities"]
    assert "agent_worker_mode" not in health
