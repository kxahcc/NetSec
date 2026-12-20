from __future__ import annotations

import os
import sys
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

_KNOWLEDGE_SERVICE_ROOT = Path(__file__).resolve().parents[2] / "knowledge"
if str(_KNOWLEDGE_SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(_KNOWLEDGE_SERVICE_ROOT))

from netsec_knowledge_service import KnowledgeEmbeddingConfig, KnowledgeRerankerConfig  # noqa: E402

from .model_config import ModelProviderDefaults  # noqa: E402
from .runtime_v3_defaults import load_runtime_v3_defaults  # noqa: E402
from .system_config import (  # noqa: E402
    KnowledgeGraphConfigDocument,
    KnowledgeObjectStorageConfigDocument,
    KnowledgeRetrievalConfigDocument,
    SearchIndexConfigDocument,
    VectorIndexConfigDocument,
)

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
PROJECT_ROOT = Path(__file__).resolve().parents[3]


class ServerSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    auth_enabled: bool = False
    allow_self_registration: bool = False
    dev_default_admin_password: bool = False
    auth_secret_path: str = "runtime/secrets/auth-secret.key"
    auth_access_ttl_seconds: int = Field(default=3600, ge=300, le=86400)
    auth_refresh_ttl_days: int = Field(default=7, ge=1, le=30)
    auth_login_rate_limit: int = Field(default=10, ge=1, le=1000)
    auth_audit_path: str = "runtime/state/auth-audit.jsonl"
    auth_login_rate_window_seconds: int = Field(default=900, ge=60, le=86400)
    admin_username: str = "admin"
    admin_password_env: str = "NETSEC_ADMIN_PASSWORD"
    database_url: str | None = None
    control_plane_defaults_path: str = "configs/runtime-v3/control-plane.yaml"
    model_defaults: ModelProviderDefaults = Field(default_factory=ModelProviderDefaults)
    model_config_path: str = "runtime/config/model-provider.json"
    model_secret_path: str = "runtime/secrets/model-provider.env"
    knowledge_embedding: KnowledgeEmbeddingConfig = Field(default_factory=KnowledgeEmbeddingConfig)
    knowledge_vector_index: VectorIndexConfigDocument = Field(default_factory=VectorIndexConfigDocument)
    knowledge_reranker: KnowledgeRerankerConfig = Field(default_factory=KnowledgeRerankerConfig)
    knowledge_search_index: SearchIndexConfigDocument = Field(default_factory=SearchIndexConfigDocument)
    knowledge_retrieval: KnowledgeRetrievalConfigDocument = Field(
        default_factory=KnowledgeRetrievalConfigDocument
    )
    knowledge_graph: KnowledgeGraphConfigDocument = Field(default_factory=KnowledgeGraphConfigDocument)
    knowledge_object_storage: KnowledgeObjectStorageConfigDocument = Field(default_factory=KnowledgeObjectStorageConfigDocument)
    knowledge_maintenance_enabled: bool = True
    knowledge_maintenance_interval_seconds: float = Field(default=60.0, ge=5.0, le=3600.0)
    knowledge_inbox_path: str = "knowledge/inbox"
    knowledge_inbox_manifest_path: str = "runtime/state/knowledge-inbox-manifest.json"
    system_config_path: str = "runtime/config/system.json"
    system_secret_path: str = "runtime/secrets/system.env"
    runtime_v3_database_path: str = Field(
        default_factory=lambda: load_runtime_v3_defaults().database_path
    )
    runtime_v3_memory_enabled: bool = Field(
        default_factory=lambda: load_runtime_v3_defaults().memory_enabled
    )
    runtime_v3_memory_path: str = Field(
        default_factory=lambda: load_runtime_v3_defaults().memory_path
    )
    runtime_v3_artifact_directory: str = Field(
        default_factory=lambda: load_runtime_v3_defaults().artifact_directory
    )
    runtime_v3_workspace_directory: str = Field(
        default_factory=lambda: load_runtime_v3_defaults().workspace_directory
    )
    runtime_v3_package_directory: str = Field(
        default_factory=lambda: load_runtime_v3_defaults().package_directory
    )
    runtime_v3_project_materials_directory: str = Field(
        default_factory=lambda: load_runtime_v3_defaults().project_materials_directory
    )
    runtime_v3_auto_recover: bool = Field(
        default_factory=lambda: os.environ.get("NETSEC_RUNTIME_V3_AUTO_RECOVER", "1") != "0"
    )

def resolve_project_path(path_value: str) -> str:
    """Resolve product-owned paths independently from the launch directory."""

    path = Path(path_value).expanduser()
    if path.is_absolute():
        return str(path)
    return str((PROJECT_ROOT / path).resolve())


def resolve_server_settings_paths(settings: ServerSettings) -> ServerSettings:
    """Anchor repository runtime files before background workers start.

    Kali services, local shells and test runners commonly launch the control
    plane from different working directories. Product defaults and persisted
    runtime stores must therefore never depend on ``cwd``.
    """

    return settings.model_copy(
        update={
            "control_plane_defaults_path": resolve_project_path(
                settings.control_plane_defaults_path
            ),
            "model_config_path": resolve_project_path(settings.model_config_path),
            "model_secret_path": resolve_project_path(settings.model_secret_path),
            "system_config_path": resolve_project_path(settings.system_config_path),
            "system_secret_path": resolve_project_path(settings.system_secret_path),
            "runtime_v3_database_path": resolve_project_path(
                settings.runtime_v3_database_path
            ),
            "runtime_v3_memory_path": resolve_project_path(
                settings.runtime_v3_memory_path
            ),
            "runtime_v3_artifact_directory": resolve_project_path(
                settings.runtime_v3_artifact_directory
            ),
            "runtime_v3_workspace_directory": resolve_project_path(
                settings.runtime_v3_workspace_directory
            ),
            "runtime_v3_package_directory": resolve_project_path(
                settings.runtime_v3_package_directory
            ),
            "runtime_v3_project_materials_directory": resolve_project_path(
                settings.runtime_v3_project_materials_directory
            ),
            "knowledge_inbox_path": resolve_project_path(settings.knowledge_inbox_path),
            "knowledge_inbox_manifest_path": resolve_project_path(settings.knowledge_inbox_manifest_path),
        }
    )


def require_safe_bind(settings: ServerSettings) -> None:
    if settings.host not in LOOPBACK_HOSTS and not settings.auth_enabled:
        raise ValueError("non-loopback control-plane access requires authentication")
