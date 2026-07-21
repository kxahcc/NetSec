from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from .model_config import ModelProviderDefaults

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class ServerSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1, le=65535)
    auth_enabled: bool = False
    database_url: str | None = None
    model_defaults: ModelProviderDefaults = Field(default_factory=ModelProviderDefaults)


def require_safe_bind(settings: ServerSettings) -> None:
    if settings.host not in LOOPBACK_HOSTS and not settings.auth_enabled:
        raise ValueError("non-loopback control-plane access requires authentication")
