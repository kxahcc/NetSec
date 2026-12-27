from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "skills"))
sys.path.insert(0, str(ROOT / "services" / "knowledge"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.cli import build_parser, main, settings_from_args  # noqa: E402
from netsec_control_plane.server import require_safe_bind  # noqa: E402


def test_control_plane_cli_defaults_to_loopback(tmp_path: Path) -> None:
    settings = settings_from_args(
        build_parser().parse_args(
            [
                "--system-config",
                str(tmp_path / "system.json"),
                "--model-config",
                str(tmp_path / "model-provider.json"),
                "--model-secret",
                str(tmp_path / "model-provider.env"),
                "--runtime-db",
                str(tmp_path / "runtime-v3.sqlite3"),
            ]
        )
    )

    assert settings.host == "127.0.0.1"
    assert settings.port == 8000
    assert settings.control_plane_defaults_path == "configs/runtime-v3/control-plane.yaml"
    assert settings.runtime_v3_database_path == str(tmp_path / "runtime-v3.sqlite3")
    assert settings.runtime_v3_auto_recover is True
    assert settings.auth_enabled is True
    require_safe_bind(settings)


def test_control_plane_cli_blocks_external_bind_without_auth() -> None:
    settings = settings_from_args(
        build_parser().parse_args(["--host", "0.0.0.0", "--no-auth"])
    )

    with pytest.raises(ValueError):
        require_safe_bind(settings)
    assert main(["--host", "0.0.0.0", "--no-auth"]) == 2


def test_control_plane_cli_allows_external_bind_with_auth() -> None:
    settings = settings_from_args(
        build_parser().parse_args(["--host", "0.0.0.0", "--auth"])
    )

    assert settings.auth_enabled is True
    require_safe_bind(settings)


def test_control_plane_cli_accepts_v3_paths_and_database_override(tmp_path: Path) -> None:
    parser = build_parser()
    settings = settings_from_args(
        parser.parse_args(
            [
                "--database-url",
                "sqlite+pysqlite:///artifacts/dev-control-plane.sqlite3",
                "--control-plane-defaults",
                str(tmp_path / "control-plane.yaml"),
                "--runtime-artifacts",
                str(tmp_path / "artifacts"),
                "--runtime-workspaces",
                str(tmp_path / "workspaces"),
                "--runtime-packages",
                str(tmp_path / "packages"),
                "--no-auto-recover",
            ]
        )
    )

    assert settings.database_url == "sqlite+pysqlite:///artifacts/dev-control-plane.sqlite3"
    assert settings.control_plane_defaults_path == str(tmp_path / "control-plane.yaml")
    assert settings.runtime_v3_artifact_directory == str(tmp_path / "artifacts")
    assert settings.runtime_v3_workspace_directory == str(tmp_path / "workspaces")
    assert settings.runtime_v3_package_directory == str(tmp_path / "packages")
    assert settings.runtime_v3_auto_recover is False
