from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.runtime_v3_environment import (  # noqa: E402
    load_execution_environment,
)
from netsec_runtime_v3_contracts import ExecutionEnvironmentKind  # noqa: E402


def test_default_environment_is_loaded_from_the_runtime_config() -> None:
    environment = load_execution_environment(ROOT / "configs" / "runtime-v3.defaults.yaml")

    assert environment.kind == ExecutionEnvironmentKind.LOCAL_VM
    assert environment.environment_id == "runtime-v3-local-vm"
    assert environment.supports_shell is True
    assert environment.supports_binary_execution is True
    assert environment.supports_browser is True
    assert environment.limits["detect_capabilities"] is True
    assert environment.limits["allow_provider_fallback"] is True
    assert "web-api" in environment.limits["allowed_packs"]
    assert all(
        not str(item).startswith("reviewed-")
        for item in environment.limits["allowed_packs"]
    )
    assert environment.limits["available_providers"] == [
        "internal_service",
        "native_process",
        "python_runtime",
    ]


def test_explicit_environment_configuration_changes_environment_not_core_code(
    tmp_path: Path,
) -> None:
    config = tmp_path / "container.yaml"
    config.write_text(
        "runtime:\n"
        "  environment:\n"
        "    kind: container\n"
        "    environment_id: competition-container\n"
        "    workspace: /workspace\n"
        "    supports_shell: true\n"
        "    supports_browser: true\n"
        "    limits:\n"
        "      available_providers: [container_process, python_runtime]\n",
        encoding="utf-8",
    )

    environment = load_execution_environment(config)

    assert environment.kind == ExecutionEnvironmentKind.CONTAINER
    assert environment.environment_id == "competition-container"
    assert environment.workspace == "/workspace"
    assert environment.supports_browser is True
    assert environment.limits["available_providers"] == [
        "container_process",
        "python_runtime",
    ]


def test_unknown_environment_kind_fails_closed(tmp_path: Path) -> None:
    config = tmp_path / "invalid.yaml"
    config.write_text(
        "runtime:\n  environment:\n    kind: imaginary\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="unsupported runtime environment"):
        load_execution_environment(config)


def test_named_environment_profile_controls_providers_and_packs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "NETSEC_RUNTIME_V3_ENVIRONMENT_PROFILES",
        str(ROOT / "configs" / "runtime-v3-environment-profiles.yaml"),
    )
    config = tmp_path / "mcp.yaml"
    config.write_text(
        "runtime:\n  environment:\n    profile: mcp-only\n",
        encoding="utf-8",
    )

    environment = load_execution_environment(config)

    assert environment.kind == ExecutionEnvironmentKind.REMOTE_MCP
    assert environment.supports_shell is False
    assert environment.supports_browser is False
    assert environment.limits["allowed_packs"] == ["mcp"]
    assert environment.limits["available_providers"] == [
        "internal_service",
        "remote_mcp",
    ]
