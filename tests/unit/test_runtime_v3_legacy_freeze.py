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
    assert settings.allow_legacy_execution is False
    assert settings.agent_worker_mode == "disabled"
    cli = build_parser().parse_args([])
    assert cli.allow_legacy_execution is False
    assert cli.agent_worker_mode == "disabled"


def test_legacy_graph_host_and_worker_writes_fail_closed_by_default() -> None:
    settings = ServerSettings(
        allow_legacy_execution=False,
        agent_worker_mode="disabled",
    )
    client = TestClient(create_app(store=InMemoryControlPlaneStore(), settings=settings))

    graph = client.post(
        "/engagements/eng-frozen/agent-framework/graph:run",
        json={"explicit_goal": "legacy graph request"},
    )
    host = client.post(
        "/engagements/eng-frozen/host-runs:prepare",
        json={"asset_ids": ["asset-1"]},
    )
    worker = client.post(
        "/engagements/eng-frozen/agent-runtime/tasks",
        json={
            "agent_role": "supervisor",
            "title": "legacy task",
            "objective": "legacy task must not start",
        },
    )
    claim = client.post(
        "/engagements/eng-frozen/agent-runtime/tasks:claim-next",
        json={},
    )
    scheduler = client.post(
        "/engagements/eng-frozen/agent-runtime:scheduler-tick",
        json={},
    )
    dispatch = client.post(
        "/engagements/eng-frozen/agent-runtime:dispatch",
        json={"worker_kinds": []},
    )
    dispatch_loop = client.post(
        "/engagements/eng-frozen/agent-runtime:dispatch-loop",
        json={"dispatch": {"worker_kinds": []}},
    )
    pool_tick = client.post(
        "/engagements/eng-frozen/agent-runtime/worker-pool:tick",
        json={},
    )

    for response in (
        graph,
        host,
        worker,
        claim,
        scheduler,
        dispatch,
        dispatch_loop,
        pool_tick,
    ):
        assert response.status_code == 409
        assert "frozen" in response.json()["detail"]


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
