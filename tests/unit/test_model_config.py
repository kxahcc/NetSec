from __future__ import annotations

import shutil
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))

from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
    ModelProviderUpdate,
    model_defaults_from_env,
    resolve_model_provider_status,
)


@contextmanager
def workspace_temp_dir(prefix: str) -> Iterator[Path]:
    root = Path(__file__).resolve().parents[2] / "artifacts" / "test-temp" / f"{prefix}-{uuid4().hex}"
    root.mkdir(parents=True, exist_ok=False)
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_model_defaults_can_be_loaded_from_environment_without_exposing_secret() -> None:
    defaults = model_defaults_from_env(
        {
            "NETSEC_V2_LLM_PROVIDER": "ollama",
            "NETSEC_V2_LLM_MODEL": "llama3.1",
            "NETSEC_V2_LLM_BASE_URL": "http://127.0.0.1:11434",
            "NETSEC_V2_LLM_AUTH_ENV": "OLLAMA_API_KEY",
        }
    )
    status = resolve_model_provider_status(defaults, environ={})

    assert defaults.provider == "ollama"
    assert status.configured is True
    assert "API_KEY_VALUE" not in status.model_dump_json()


def test_local_model_config_store_writes_non_secret_config_and_secret_env() -> None:
    with workspace_temp_dir("model-config-write") as temp_dir:
        store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=temp_dir / "secrets" / "model-provider.env",
            environ={},
        )

        status = store.update(
            ModelProviderUpdate(
                provider="openai_compatible",
                model="gpt-compatible",
                base_url="https://models.example.test",
                api_path="/v1/chat/completions",
                auth_env="MODEL_API_KEY",
                api_key="super-secret-value",
                actor_id="operator",
            )
        )

        config_text = store.config_path.read_text(encoding="utf-8")
        secret_text = store.secret_path.read_text(encoding="utf-8")
        assert status.provider == "openai_compatible"
        assert status.configured is True
        assert status.secret_configured_by == "runtime_secret_file"
        assert "super-secret-value" not in config_text
        assert "MODEL_API_KEY" in config_text
        assert "super-secret-value" in secret_text
        assert store.effective_environment()["MODEL_API_KEY"] == "super-secret-value"
        assert "super-secret-value" not in status.model_dump_json()


def test_local_model_config_store_can_clear_saved_key() -> None:
    with workspace_temp_dir("model-config-clear") as temp_dir:
        store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=temp_dir / "secrets" / "model-provider.env",
            environ={},
        )
        store.update(ModelProviderUpdate(auth_env="DEEPSEEK_API_KEY", api_key="secret", actor_id="operator"))

        status = store.update(ModelProviderUpdate(clear_api_key=True, actor_id="operator"))

        assert status.configured is False
        assert not store.secret_path.exists()
