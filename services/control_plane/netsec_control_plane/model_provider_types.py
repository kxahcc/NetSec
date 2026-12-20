from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .model_provider_routing import resolve_provider_backend


MODEL_CONFIG_SCHEMA_VERSION = "netsec.runtime_v3_model_provider/1"
ModelAgentRole = str
class ModelProviderDefaults(BaseModel):
    """Operator-visible defaults for Runtime V3 model routing.

    The control plane only stores provider connection metadata and the name of
    the environment variable that contains a secret. It never exposes the
    secret value through API responses or Web UI rendering.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str = Field(default="deepseek_official", min_length=1)
    backend: str = Field(default="auto", min_length=1)
    model: str = Field(default="deepseek-flash", min_length=1)
    base_url: str | None = Field(default="https://api.deepseek.com")
    api_path: str | None = Field(default="/chat/completions")
    auth_env: str | None = Field(default="DEEPSEEK_API_KEY")


class ModelProviderOverrides(BaseModel):
    """Per-preview/prepare model routing overrides supplied by the operator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str | None = Field(default=None, min_length=1)
    backend: str | None = Field(default=None, min_length=1)
    model: str | None = Field(default=None, min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None


class ModelProviderRoute(BaseModel):
    """Non-secret provider route used by role profiles and fallback chains."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str = Field(min_length=1)
    backend: str = Field(default="auto", min_length=1)
    model: str = Field(min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None
    label: str = ""
    reason: str = ""

    def to_defaults(self) -> ModelProviderDefaults:
        return ModelProviderDefaults(
            provider=self.provider,
            backend=self.backend,
            model=self.model,
            base_url=self.base_url,
            api_path=self.api_path,
            auth_env=self.auth_env,
        )


class ModelProviderStatus(BaseModel):
    """Safe status returned to clients.

    `configured` means either the provider does not require a local secret, or
    the configured environment variable is present in the control-plane process.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str
    backend: str = "auto"
    resolved_backend: str = "auto"
    model: str
    base_url: str | None
    api_path: str | None
    auth_env: str | None
    configured: bool
    source: str
    config_path: str | None = None
    secret_path: str | None = None
    secret_configured_by: str | None = None
    # Tenant-scoped model routing: True when this status is inherited from the
    # global/admin default instead of a user-owned override file.
    inherit_default: bool = True
    owner_user_id: str | None = None
    # Execution budget defaults editable from the Web role model settings.
    global_uncached_token_budget: int = Field(default=1_000_000, ge=0)
    global_cost_budget_usd: float = Field(default=0.0, ge=0)
    # Secondary net for a pathological tool loop.  Anchored on recorded runs: a
    # healthy single-target run issues ~200-300 tool calls and a long
    # multi-target run ~600-800, so 2000 is ~3x a long run and ~10x a
    # single-target run -- it never truncates legitimate work, while a runaway
    # (one recorded run issued 595 calls, 340 of them identical curl retries) is
    # stopped.  0 disables it.
    global_tool_call_budget: int = Field(default=2000, ge=0)

class ModelProviderCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    role: str | None = Field(default=None, max_length=120)
    model_overrides: ModelProviderOverrides = Field(default_factory=ModelProviderOverrides)
    live_probe: bool = False
    include_tools: bool = True
    actor_id: str = Field(default="operator", min_length=1)

class ModelProviderUpdate(BaseModel):
    """User-supplied local model configuration.

    `api_key` is write-only. It is accepted by the API so the local operator can
    configure Kali from the Web console, but it is not persisted in JSON and is
    never returned in a response.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str | None = Field(default=None, min_length=1)
    backend: str | None = Field(default=None, min_length=1)
    model: str | None = Field(default=None, min_length=1)
    base_url: str | None = None
    api_path: str | None = None
    auth_env: str | None = None
    # True resets the tenant override back to the global/admin default.
    inherit_default: bool | None = Field(default=None)
    global_uncached_token_budget: int | None = Field(default=None, ge=0)
    global_cost_budget_usd: float | None = Field(default=None, ge=0)
    global_tool_call_budget: int | None = Field(default=None, ge=0)
    api_key: str | None = Field(default=None, repr=False)
    clear_api_key: bool = False
    actor_id: str = Field(default="operator", min_length=1)

def model_defaults_from_env(environ: Mapping[str, str] | None = None) -> ModelProviderDefaults:
    env = environ if environ is not None else os.environ
    return ModelProviderDefaults(
        provider=env.get("NETSEC_LLM_PROVIDER", "deepseek_official"),
        backend=env.get("NETSEC_LLM_BACKEND", "auto"),
        model=env.get("NETSEC_LLM_MODEL", "deepseek-flash"),
        base_url=env.get("NETSEC_LLM_BASE_URL", "https://api.deepseek.com"),
        api_path=env.get("NETSEC_LLM_API_PATH", "/chat/completions"),
        auth_env=env.get("NETSEC_LLM_AUTH_ENV", "DEEPSEEK_API_KEY"),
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
    backend = override.backend or defaults.backend
    resolved_backend = resolve_provider_backend(provider=provider, backend=backend)
    base_url = _coerce_optional(override.base_url, defaults.base_url)
    api_path = _coerce_optional(override.api_path, defaults.api_path)
    return ModelProviderStatus(
        provider=provider,
        backend=backend,
        resolved_backend=resolved_backend,
        model=override.model or defaults.model,
        base_url=base_url,
        api_path=api_path,
        auth_env=auth_env,
        configured=_is_configured(
            provider=provider,
            resolved_backend=resolved_backend,
            base_url=base_url,
            api_path=api_path,
            auth_env=auth_env,
            environ=env,
        ),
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
            overrides.backend,
            overrides.model,
            overrides.base_url,
            overrides.api_path,
            overrides.auth_env,
        )
    )


def _is_configured(
    *,
    provider: str,
    resolved_backend: str,
    base_url: str | None,
    api_path: str | None,
    auth_env: str | None,
    environ: Mapping[str, str],
) -> bool:
    if resolved_backend == "recorded_replay":
        fixture_path = str(base_url or api_path or "").strip()
        return bool(fixture_path and Path(fixture_path).expanduser().is_file())
    if not auth_env:
        return True
    if provider.lower() in {"ollama", "local", "local_ollama", "vllm", "lmstudio"} and not environ.get(auth_env):
        return True
    return bool(environ.get(auth_env))

def _empty_to_none(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None

__all__ = [
    "MODEL_CONFIG_SCHEMA_VERSION",
    "ModelAgentRole",
    "ModelProviderDefaults",
    "ModelProviderOverrides",
    "ModelProviderRoute",
    "ModelProviderStatus",
    "ModelProviderCheckRequest",
    "ModelProviderUpdate",
    "model_defaults_from_env",
    "resolve_model_provider_status",
    "_coerce_optional",
    "_has_override",
    "_is_configured",
    "_empty_to_none",
]
