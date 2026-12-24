from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "execution"))

from netsec_control_plane.runtime_v3_defaults import load_runtime_v3_defaults  # noqa: E402
from netsec_execution_service import (  # noqa: E402
    environment_profile_name_for_id,
    load_execution_environment,
    load_runtime_v3_environment_profile,
)
from netsec_control_plane.server import ServerSettings  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ExecutionEnvironmentKind,
    execution_environment_isolation_reason,
)


def test_default_environment_is_loaded_from_the_runtime_config() -> None:
    environment = load_execution_environment(ROOT / "configs" / "runtime-v3" / "defaults.yaml")

    assert environment.kind == ExecutionEnvironmentKind.LOCAL_VM
    assert environment.environment_id == "runtime-v3-local-vm"
    assert environment.supports_shell is True
    assert environment.supports_binary_execution is True
    assert environment.supports_browser is True
    assert environment.limits["detect_capabilities"] is True
    assert environment.limits["allow_provider_fallback"] is True
    assert "web-api" in environment.limits["allowed_packs"]
    assert {
        "api-graphql",
        "whitebox-sourcegraph",
        "binary-formats",
        "forensics-sqlite",
        "crypto-rsa",
        "cloud-iac",
        "repair-projectgraph",
        "host-ad-ldif",
        "supply-chain",
        "container-config",
        "mobile-apk",
        "forensics-disk",
        "api-contract",
        "forensics-browser",
        "host-baseline",
        "pwn-core",
        "recon-results",
        "vuln-reports",
        "forensics-artifacts",
        "repair-evidence",
        "recon-intel",
        "recon-active",
        "osint-registry",
        "api-transports",
        "crypto-analysis",
        "crypto-solvers",
        "host-ad-protocols",
    } <= set(environment.limits["allowed_packs"])
    assert all(
        not str(item).startswith("reviewed-")
        for item in environment.limits["allowed_packs"]
    )
    assert environment.limits["available_providers"] == [
        "internal_service",
        "native_process",
        "python_runtime",
        "quickjs_runtime",
    ]


def test_runtime_defaults_have_one_source_for_paths_context_and_memory() -> None:
    config = ROOT / "configs" / "runtime-v3" / "defaults.yaml"
    defaults = load_runtime_v3_defaults(config)
    settings = ServerSettings()

    assert defaults.database_path == settings.runtime_v3_database_path
    assert defaults.workspace_directory == settings.runtime_v3_workspace_directory
    assert defaults.artifact_directory == settings.runtime_v3_artifact_directory
    assert defaults.memory_enabled == settings.runtime_v3_memory_enabled
    assert defaults.memory_path == settings.runtime_v3_memory_path
    assert defaults.context.recent_observation_limit == 12
    assert defaults.context.evidence_pointer_limit == 24
    assert defaults.context.summary_chars == 800
    assert defaults.context.output_excerpt_chars == 600
    assert defaults.context.memory_record_limit == 8
    assert defaults.admission.max_active_runs_global == 0
    assert defaults.admission.max_active_runs_per_project == 0
    assert defaults.admission.max_active_runs_per_session == 1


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
        str(ROOT / "configs" / "runtime-v3" / "environment-profiles.yaml"),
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
    assert environment.limits["allowed_packs"] == ["mcp", "assessment-planning"]
    assert environment.limits["available_providers"] == [
        "internal_service",
        "remote_mcp",
    ]


def test_competition_profile_can_expose_a_quickjs_runtime(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "NETSEC_RUNTIME_V3_ENVIRONMENT_PROFILES",
        str(ROOT / "configs" / "runtime-v3" / "environment-profiles.yaml"),
    )
    config = tmp_path / "competition.yaml"
    config.write_text(
        "runtime:\n  environment:\n    profile: competition-sandbox\n",
        encoding="utf-8",
    )

    environment = load_execution_environment(config)

    assert environment.kind == ExecutionEnvironmentKind.PLATFORM_SANDBOX
    assert "platform_api" in environment.limits["available_providers"]
    assert "quickjs_runtime" in environment.limits["available_providers"]


def test_portable_container_profile_uses_the_current_container_boundary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "NETSEC_RUNTIME_V3_ENVIRONMENT_PROFILES",
        str(ROOT / "configs" / "runtime-v3" / "environment-profiles.yaml"),
    )
    config = tmp_path / "portable.yaml"
    config.write_text(
        "runtime:\n  environment:\n    profile: container-portable\n",
        encoding="utf-8",
    )

    environment = load_execution_environment(config)

    assert environment.kind == ExecutionEnvironmentKind.CONTAINER
    assert environment.limits["container"]["mode"] == "current"
    assert environment.limits["approval_policy"] == "auto"
    assert "forensics-sqlite" in environment.limits["allowed_packs"]
    assert "forensics-disk" in environment.limits["allowed_packs"]
    assert "recon-intel" in environment.limits["allowed_packs"]
    assert "api-transports" in environment.limits["allowed_packs"]


def test_competition_isolated_profile_resolves_operator_image_and_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "NETSEC_RUNTIME_V3_ENVIRONMENT_PROFILES",
        str(ROOT / "configs" / "runtime-v3" / "environment-profiles.yaml"),
    )
    monkeypatch.setenv(
        "NETSEC_RUNTIME_V3_SANDBOX_IMAGE",
        "registry.internal/netsec/sandbox:verified",
    )

    environment = load_runtime_v3_environment_profile("competition-isolated")

    assert environment.environment_id == "runtime-v3-isolated-container"
    assert environment.kind == ExecutionEnvironmentKind.CONTAINER
    assert environment.network_policy == "isolated_container"
    assert environment.filesystem_policy == "container_workspace"
    assert environment.supports_browser is False
    assert environment.limits["container"]["image"] == "registry.internal/netsec/sandbox:verified"
    assert execution_environment_isolation_reason(environment) == ""
    assert (
        environment_profile_name_for_id("runtime-v3-isolated-container")
        == "competition-isolated"
    )
