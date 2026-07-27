from __future__ import annotations

import sys
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

_KNOWLEDGE_SERVICE_ROOT = Path(__file__).resolve().parents[2] / "knowledge-service"
if str(_KNOWLEDGE_SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(_KNOWLEDGE_SERVICE_ROOT))

from netsec_knowledge_service import KnowledgeEmbeddingConfig, KnowledgeRerankerConfig

from .model_config import ModelProviderDefaults
from .system_config import (
    KnowledgeGraphConfigDocument,
    KnowledgeObjectStorageConfigDocument,
    SearchIndexConfigDocument,
    VectorIndexConfigDocument,
)

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class ServerSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    auth_enabled: bool = False
    database_url: str | None = None
    langgraph_checkpoint_uri: str | None = None
    runtime_config_path: str = "configs/runtime.defaults.yaml"
    tools_path: str = "configs/tool-registry.yaml"
    model_defaults: ModelProviderDefaults = Field(default_factory=ModelProviderDefaults)
    model_config_path: str = "runtime/config/model-provider.json"
    model_secret_path: str = "runtime/secrets/model-provider.env"
    knowledge_embedding: KnowledgeEmbeddingConfig = Field(default_factory=KnowledgeEmbeddingConfig)
    knowledge_vector_index: VectorIndexConfigDocument = Field(default_factory=VectorIndexConfigDocument)
    knowledge_reranker: KnowledgeRerankerConfig = Field(default_factory=KnowledgeRerankerConfig)
    knowledge_search_index: SearchIndexConfigDocument = Field(default_factory=SearchIndexConfigDocument)
    knowledge_graph: KnowledgeGraphConfigDocument = Field(default_factory=KnowledgeGraphConfigDocument)
    knowledge_object_storage: KnowledgeObjectStorageConfigDocument = Field(default_factory=KnowledgeObjectStorageConfigDocument)
    knowledge_maintenance_enabled: bool = True
    knowledge_maintenance_interval_seconds: float = Field(default=60.0, ge=5.0, le=3600.0)
    knowledge_inbox_path: str = "knowledge/inbox"
    knowledge_inbox_manifest_path: str = "runtime/state/knowledge-inbox-manifest.json"
    agent_worker_mode: Literal["embedded", "external", "disabled"] = "embedded"
    agent_worker_poll_interval_seconds: float = Field(default=2.0, ge=0.25, le=60.0)
    agent_worker_max_tasks_per_engagement: int = Field(default=4, ge=1, le=64)
    agent_worker_max_turns_per_task: int = Field(default=8, ge=1, le=64)
    agent_worker_execute_tools: bool = True
    system_config_path: str = "runtime/config/system.json"
    system_secret_path: str = "runtime/secrets/system.env"


def require_safe_bind(settings: ServerSettings) -> None:
    if settings.host not in LOOPBACK_HOSTS and not settings.auth_enabled:
        raise ValueError("non-loopback control-plane access requires authentication")
