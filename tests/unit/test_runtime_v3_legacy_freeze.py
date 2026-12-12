from __future__ import annotations

import sys
from pathlib import Path

import pytest
from pydantic import ValidationError


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import InMemoryControlPlaneStore, ServerSettings, create_app  # noqa: E402
from netsec_control_plane.cli import build_parser  # noqa: E402


def test_product_default_freezes_legacy_execution(monkeypatch) -> None:
    monkeypatch.delenv("NETSEC_ALLOW_LEGACY_EXECUTION", raising=False)
    settings = ServerSettings()
    assert settings.allow_legacy_execution is False
    assert settings.agent_worker_mode == "disabled"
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
        allow_legacy_execution=False,
        agent_worker_mode="disabled",
    )
    app = create_app(store=InMemoryControlPlaneStore(), settings=settings)
    paths = {getattr(route, "path", "") for route in app.routes}

    assert not any(path.startswith("/engagements/") and "agent-framework" in path for path in paths)
    assert not any(path.startswith("/engagements/") and "host-runs" in path for path in paths)
    assert not any(path.startswith("/engagements/") and "agent-runtime" in path for path in paths)
    assert "/action-requests/{action_request_id}:decide" not in paths


def test_explicit_migration_mode_is_the_only_legacy_opt_in() -> None:
    settings = ServerSettings(
        allow_legacy_execution=True,
        agent_worker_mode="embedded",
    )
    assert settings.allow_legacy_execution is True
    assert settings.agent_worker_mode == "embedded"


def test_legacy_worker_cannot_be_enabled_without_migration_mode() -> None:
    with pytest.raises(ValidationError, match="allow_legacy_execution"):
        ServerSettings(agent_worker_mode="embedded", allow_legacy_execution=False)
