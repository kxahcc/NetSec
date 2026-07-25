from __future__ import annotations

import sys
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

_KNOWLEDGE_SERVICE_ROOT = Path(__file__).resolve().parents[2] / "knowledge-service"
if str(_KNOWLEDGE_SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(_KNOWLEDGE_SERVICE_ROOT))

from netsec_knowledge_service import KnowledgeEmbeddingConfig

from .model_config import ModelProviderDefaults

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class ServerSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1, le=65535)
    auth_enabled: bool = False
    database_url: str | None = None
    langgraph_checkpoint_uri: str | None = None
    runtime_config_path: str = "configs/runtime.example.yaml"
    tools_path: str = "configs/tools.example.yaml"
    model_defaults: ModelProviderDefaults = Field(default_factory=ModelProviderDefaults)
    knowledge_embedding: KnowledgeEmbeddingConfig = Field(default_factory=KnowledgeEmbeddingConfig)


def require_safe_bind(settings: ServerSettings) -> None:
    if settings.host not in LOOPBACK_HOSTS and not settings.auth_enabled:
        raise ValueError("non-loopback control-plane access requires authentication")
