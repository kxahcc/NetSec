from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "host-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.cli import build_parser, main, settings_from_args  # noqa: E402
from netsec_control_plane.server import require_safe_bind  # noqa: E402


def test_control_plane_cli_defaults_to_loopback() -> None:
    parser = build_parser()
    settings = settings_from_args(parser.parse_args([]))

    assert settings.host == "127.0.0.1"
    assert settings.port == 8765
    require_safe_bind(settings)


def test_control_plane_cli_blocks_external_bind_without_auth() -> None:
    parser = build_parser()
    settings = settings_from_args(parser.parse_args(["--host", "0.0.0.0"]))

    with pytest.raises(ValueError):
        require_safe_bind(settings)

    assert main(["--host", "0.0.0.0"]) == 2


def test_control_plane_cli_allows_external_bind_when_auth_declared() -> None:
    parser = build_parser()
    settings = settings_from_args(parser.parse_args(["--host", "0.0.0.0", "--auth-enabled"]))

    require_safe_bind(settings)
