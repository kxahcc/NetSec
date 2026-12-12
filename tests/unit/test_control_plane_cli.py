from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.cli import build_parser, main, settings_from_args  # noqa: E402
from netsec_control_plane.server import require_safe_bind  # noqa: E402


def test_control_plane_cli_defaults_to_loopback(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("NETSEC_V2_DATABASE_URL", raising=False)
    parser = build_parser()
    settings = settings_from_args(
        parser.parse_args(
            [
                "--system-config-path",
                str(tmp_path / "system.json"),
                "--system-secret-path",
                str(tmp_path / "system.env"),
            ]
        )
    )

    assert settings.host == "127.0.0.1"
    assert settings.port == 8000
    require_safe_bind(settings)
    assert settings.database_url is not None
    assert settings.database_url.startswith("sqlite:///")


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


def test_control_plane_cli_accepts_database_url() -> None:
    parser = build_parser()
    settings = settings_from_args(
        parser.parse_args(["--database-url", "sqlite+pysqlite:///artifacts/dev-control-plane.sqlite3"])
    )

    assert settings.database_url == "sqlite+pysqlite:///artifacts/dev-control-plane.sqlite3"


def test_control_plane_cli_accepts_runtime_config_path() -> None:
    parser = build_parser()
    settings = settings_from_args(parser.parse_args(["--runtime-config", "configs/runtime.local.yaml"]))

    assert settings.runtime_config_path == "configs/runtime.local.yaml"


def test_control_plane_cli_accepts_default_model_provider_overrides() -> None:
    parser = build_parser()
    settings = settings_from_args(
        parser.parse_args(
            [
                "--model-provider",
                "openai_compatible",
                "--model-backend",
                "litellm",
                "--model-name",
                "compatible-model",
                "--model-base-url",
                "https://models.example.test",
                "--model-api-path",
                "/v1/chat/completions",
                "--model-auth-env",
                "MODEL_API_KEY",
            ]
        )
    )

    assert settings.model_defaults.provider == "openai_compatible"
    assert settings.model_defaults.backend == "litellm"
    assert settings.model_defaults.model == "compatible-model"
    assert settings.model_defaults.base_url == "https://models.example.test"
    assert settings.model_defaults.api_path == "/v1/chat/completions"
    assert settings.model_defaults.auth_env == "MODEL_API_KEY"


def test_control_plane_cli_accepts_knowledge_embedding_overrides() -> None:
    parser = build_parser()
    settings = settings_from_args(
        parser.parse_args(
            [
                "--knowledge-embedding-provider",
                "ollama",
                "--knowledge-embedding-model",
                "bge-m3",
                "--knowledge-embedding-base-url",
                "http://127.0.0.1:11434",
                "--knowledge-embedding-dimension",
                "1024",
                "--knowledge-embedding-batch-size",
                "8",
            ]
        )
    )

    assert settings.knowledge_embedding.provider == "ollama"
    assert settings.knowledge_embedding.model == "bge-m3"
    assert settings.knowledge_embedding.base_url == "http://127.0.0.1:11434"
    assert settings.knowledge_embedding.dimension == 1024
    assert settings.knowledge_embedding.batch_size == 8
