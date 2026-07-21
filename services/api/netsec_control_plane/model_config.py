from __future__ import annotations

import json
import os
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

MODEL_CONFIG_SCHEMA_VERSION = "netsec-v2-model-provider/1"


class ModelProviderDefaults(BaseModel):
    """Operator-visible defaults for V2 model routing.

    The control plane only stores provider connection metadata and the name of
    the environment variable that contains a secret. It never exposes the
    secret value through API responses or Web UI rendering.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str = Field(default="deepseek_official", min_length=1)
    model: str = Field(default="deepseek-v4-pro", min_length=1)
    base_url: str | None = Field(default="https://api.deepseek.com")
    api_path: str | None = Field(default="/chat/completions")
    auth_env: str | None = Field(default="DEEPSEEK_API_KEY")


class ModelProviderOverrides(BaseModel):
    """Per-preview/prepare model routing overrides supplied by the operator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str | None = Field(default=None, min_length=1)
    model: str | None = Field(default=None, min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None


class ModelProviderStatus(BaseModel):
    """Safe status returned to clients.

    `configured` means either the provider does not require a local secret, or
    the configured environment variable is present in the control-plane process.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str
    model: str
    base_url: str | None
    api_path: str | None
    auth_env: str | None
    configured: bool
    source: str
    config_path: str | None = None
    secret_path: str | None = None
    secret_configured_by: str | None = None


class ModelProviderUpdate(BaseModel):
    """User-supplied local model configuration.

    `api_key` is write-only. It is accepted by the API so the local operator can
    configure Kali from the Web console, but it is not persisted in JSON and is
    never returned in a response.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str | None = Field(default=None, min_length=1)
    model: str | None = Field(default=None, min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None
    api_key: str | None = Field(default=None, repr=False)
    clear_api_key: bool = False
    actor_id: str = Field(default="operator", min_length=1)


class ModelProviderConfigDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = MODEL_CONFIG_SCHEMA_VERSION
    provider: str = Field(min_length=1)
    model: str = Field(min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_by: str = Field(default="operator", min_length=1)

    def to_defaults(self) -> ModelProviderDefaults:
        return ModelProviderDefaults(
            provider=self.provider,
            model=self.model,
            base_url=self.base_url,
            api_path=self.api_path,
            auth_env=self.auth_env,
        )


class LocalModelConfigStore:
    """Local editable provider settings backed by ignored runtime files.

    The JSON config stores non-secret routing metadata. API keys are stored in a
    dotenv-style file under `runtime/secrets/`, which is ignored by git and only
    read by the local process that launches Host Agent runs.
    """

    def __init__(
        self,
        defaults: ModelProviderDefaults,
        *,
        config_path: Path | None = None,
        secret_path: Path | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        self.initial_defaults = defaults
        self.config_path = config_path or repo_root / "runtime" / "config" / "model-provider.json"
        self.secret_path = secret_path or repo_root / "runtime" / "secrets" / "model-provider.env"
        self.environ = environ

    def get_defaults(self) -> ModelProviderDefaults:
        if not self.config_path.exists():
            return self.initial_defaults
        with self.config_path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        document = ModelProviderConfigDocument.model_validate(payload)
        if document.schema_version != MODEL_CONFIG_SCHEMA_VERSION:
            raise ValueError(
                f"unsupported model provider config schema {document.schema_version!r}; "
                f"expected {MODEL_CONFIG_SCHEMA_VERSION!r}"
            )
        return document.to_defaults()

    def get_status(self, overrides: ModelProviderOverrides | None = None) -> ModelProviderStatus:
        env = self.effective_environment()
        status = resolve_model_provider_status(self.get_defaults(), overrides, environ=env)
        secret_env = self.secret_environment()
        process_env = self.environ if self.environ is not None else os.environ
        if status.auth_env and status.auth_env in secret_env:
            secret_configured_by = "runtime_secret_file"
        elif status.auth_env and process_env.get(status.auth_env):
            secret_configured_by = "process_environment"
        else:
            secret_configured_by = None
        return status.model_copy(
            update={
                "config_path": str(self.config_path),
                "secret_path": str(self.secret_path),
                "secret_configured_by": secret_configured_by,
            }
        )

    def update(self, update: ModelProviderUpdate) -> ModelProviderStatus:
        current = self.get_defaults()
        auth_env = _coerce_optional(update.auth_env, current.auth_env)
        document = ModelProviderConfigDocument(
            provider=update.provider or current.provider,
            model=update.model or current.model,
            base_url=_coerce_optional(update.base_url, current.base_url),
            api_path=_coerce_optional(update.api_path, current.api_path),
            auth_env=auth_env,
            updated_by=update.actor_id,
        )
        self._write_json(document.model_dump(mode="json"))
        if update.clear_api_key:
            self._clear_secret()
        elif update.api_key:
            if not auth_env:
                raise ValueError("auth_env is required when api_key is provided")
            self._write_secret(auth_env, update.api_key)
        return self.get_status()

    def effective_environment(self) -> dict[str, str]:
        env = dict(self.environ if self.environ is not None else os.environ)
        env.update(self.secret_environment())
        return env

    def secret_environment(self) -> dict[str, str]:
        if not self.secret_path.exists():
            return {}
        return _parse_dotenv(self.secret_path.read_text(encoding="utf-8"))

    def _write_json(self, payload: dict) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.config_path.with_suffix(self.config_path.suffix + ".tmp")
        temp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        temp_path.replace(self.config_path)

    def _write_secret(self, auth_env: str, api_key: str) -> None:
        self.secret_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.secret_path.with_suffix(self.secret_path.suffix + ".tmp")
        temp_path.write_text(f"{auth_env}={_quote_dotenv(api_key)}\n", encoding="utf-8")
        temp_path.replace(self.secret_path)

    def _clear_secret(self) -> None:
        if self.secret_path.exists():
            self.secret_path.unlink()


def model_defaults_from_env(environ: Mapping[str, str] | None = None) -> ModelProviderDefaults:
    env = environ if environ is not None else os.environ
    return ModelProviderDefaults(
        provider=env.get("NETSEC_V2_LLM_PROVIDER", "deepseek_official"),
        model=env.get("NETSEC_V2_LLM_MODEL", "deepseek-v4-pro"),
        base_url=env.get("NETSEC_V2_LLM_BASE_URL", "https://api.deepseek.com"),
        api_path=env.get("NETSEC_V2_LLM_API_PATH", "/chat/completions"),
        auth_env=env.get("NETSEC_V2_LLM_AUTH_ENV", "DEEPSEEK_API_KEY"),
    )


def resolve_model_provider_status(
    defaults: ModelProviderDefaults,
    overrides: ModelProviderOverrides | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> ModelProviderStatus:
    env = environ if environ is not None else os.environ
    override = overrides or ModelProviderOverrides()
    auth_env = _coerce_optional(override.auth_env, defaults.auth_env)
    provider = override.provider or defaults.provider
    return ModelProviderStatus(
        provider=provider,
        model=override.model or defaults.model,
        base_url=_coerce_optional(override.base_url, defaults.base_url),
        api_path=_coerce_optional(override.api_path, defaults.api_path),
        auth_env=auth_env,
        configured=_is_configured(provider, auth_env, env),
        source="request_override" if _has_override(override) else "control_plane_default",
    )


def _coerce_optional(value: str | None, fallback: str | None) -> str | None:
    if value is None:
        return fallback
    stripped = value.strip()
    return stripped or None


def _has_override(overrides: ModelProviderOverrides) -> bool:
    return any(
        value is not None
        for value in (
            overrides.provider,
            overrides.model,
            overrides.base_url,
            overrides.api_path,
            overrides.auth_env,
        )
    )


def _is_configured(provider: str, auth_env: str | None, environ: Mapping[str, str]) -> bool:
    if not auth_env:
        return True
    if provider.lower() in {"ollama", "local", "local_ollama"} and not environ.get(auth_env):
        return True
    return bool(environ.get(auth_env))


def _quote_dotenv(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')
    return f'"{escaped}"'


def _parse_dotenv(content: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        parsed[key] = _unquote_dotenv(value.strip())
    return parsed


def _unquote_dotenv(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] == '"':
        body = value[1:-1]
        return body.replace("\\n", "\n").replace('\\"', '"').replace("\\\\", "\\")
    return value
