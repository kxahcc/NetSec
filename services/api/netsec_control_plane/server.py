from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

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
    langgraph_checkpoint_uri: str | None = None
    # Temporary migration lever for replaying the historical V2 engine. Product
    # defaults must remain false; tests opt in explicitly through their harness.
    allow_legacy_execution: bool = Field(
        default_factory=lambda: os.environ.get("NETSEC_ALLOW_LEGACY_EXECUTION") == "1"
    )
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
    agent_worker_mode: Literal["embedded", "external", "disabled"] = Field(
        default_factory=lambda: (
            "embedded"
            if os.environ.get("NETSEC_ALLOW_LEGACY_EXECUTION") == "1"
            else "disabled"
        )
    )
    agent_worker_execution_mode: Literal["execution", "projection"] = "execution"
    agent_worker_poll_interval_seconds: float = Field(default=3.0, ge=1.0, le=60.0)
    agent_worker_max_tasks_per_engagement: int = Field(default=4, ge=1, le=64)
    # Strix-class multi-agent systems do not hard-code a worker count; they
    # bound concurrency by budget/resources instead.  V2 uses a bounded thread
    # pool, so 4 parallel workers per engagement is a safe out-of-the-box
    # default that still lets several subagents run concurrently.
    agent_worker_max_parallel_tasks_per_engagement: int = Field(default=4, ge=1, le=16)
    agent_worker_max_turns_per_task: int = Field(default=24, ge=1, le=64)
    agent_worker_max_total_turns_per_task: int = Field(default=360, ge=1, le=500)
    agent_worker_execute_tools: bool = True
    # Engagement-wide hard budgets. 0 disables the corresponding cap. The
    # uncached-token cap gates prompt_cache_miss + completion (the expensive
    # part cache hits cannot reduce); the USD cap gates the same work from a
    # money angle so an operator can express "stop at $X" without reasoning
    # about tokens. Both force the daemon to stop submitting new workers.
    agent_worker_max_uncached_tokens_per_engagement: int = Field(default=1_000_000, ge=0)
    agent_worker_max_cost_per_engagement_usd: float = Field(default=0.0, ge=0)
    agent_runtime_config_path: str = "runtime/config/agent-runtime.json"
    subagent_profile_config_path: str = "runtime/config/subagent-profiles.json"
    test_identities_path: str = "runtime/state/test-identities.json"
    channel_journal_path: str = "runtime/state/channel-journal.json"
    canaries_path: str = "runtime/state/canaries.json"
    web_traffic_path: str = "runtime/state/web-traffic.json"
    poc_contracts_path: str = "runtime/state/poc-contracts.json"
    browser_sessions_path: str = "runtime/state/browser-sessions.json"
    action_governance_path: str = "runtime/state/action-governance.json"
    cve_intel_path: str = "runtime/state/cve-intel.json"
    stage_gates_path: str = "runtime/state/stage-gates.json"
    roe_path: str = "runtime/state/roe.json"
    capability_telemetry_path: str = "runtime/state/capability-telemetry.json"
    learning_loop_path: str = "runtime/state/learning-loop.json"
    subagent_consistency_path: str = "runtime/state/subagent-consistency.json"
    spa_snapshots_path: str = "runtime/state/spa-snapshots.json"
    api_contracts_path: str = "runtime/state/api-contracts.json"
    proxy_sessions_path: str = "runtime/state/proxy-sessions.json"
    report_export_dir: str = "runtime/reports"
    interaction_callback_enabled: bool = True
    interaction_callback_host: str = "127.0.0.1"
    interaction_callback_port: int = Field(default=19090, ge=1, le=65535)
    interaction_callback_public_url: str = ""
    interaction_callback_ldap_port: int = Field(default=1389, ge=1, le=65535)
    interaction_callback_dns_domain: str = ""
    interaction_callback_dns_port: int = Field(default=53, ge=1, le=65535)
    system_config_path: str = "runtime/config/system.json"
    system_secret_path: str = "runtime/secrets/system.env"
    project_memory_path: str = "runtime/config/project-memory.json"
    runtime_v3_database_path: str = "runtime/state/netsec-runtime-v3.sqlite3"
    runtime_v3_artifact_directory: str = "artifacts/runtime-v3"
    runtime_v3_workspace_directory: str = "runtime/runtime-v3-workspaces"
    runtime_v3_auto_recover: bool = Field(
        default_factory=lambda: os.environ.get("NETSEC_RUNTIME_V3_AUTO_RECOVER", "1") != "0"
    )

    @model_validator(mode="after")
    def validate_legacy_worker_mode(self) -> ServerSettings:
        if self.agent_worker_mode != "disabled" and not self.allow_legacy_execution:
            raise ValueError(
                "agent_worker_mode requires allow_legacy_execution=True; "
                "Runtime V3 does not use the legacy worker"
            )
        return self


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
            "runtime_config_path": resolve_project_path(settings.runtime_config_path),
            "tools_path": resolve_project_path(settings.tools_path),
            "model_config_path": resolve_project_path(settings.model_config_path),
            "model_secret_path": resolve_project_path(settings.model_secret_path),
            "system_config_path": resolve_project_path(settings.system_config_path),
            "system_secret_path": resolve_project_path(settings.system_secret_path),
            "project_memory_path": resolve_project_path(settings.project_memory_path),
            "runtime_v3_database_path": resolve_project_path(
                settings.runtime_v3_database_path
            ),
            "runtime_v3_artifact_directory": resolve_project_path(
                settings.runtime_v3_artifact_directory
            ),
            "runtime_v3_workspace_directory": resolve_project_path(
                settings.runtime_v3_workspace_directory
            ),
            "agent_runtime_config_path": resolve_project_path(settings.agent_runtime_config_path),
            "subagent_profile_config_path": resolve_project_path(settings.subagent_profile_config_path),
            "test_identities_path": resolve_project_path(settings.test_identities_path),
            "channel_journal_path": resolve_project_path(settings.channel_journal_path),
            "canaries_path": resolve_project_path(settings.canaries_path),
            "web_traffic_path": resolve_project_path(settings.web_traffic_path),
            "poc_contracts_path": resolve_project_path(settings.poc_contracts_path),
            "browser_sessions_path": resolve_project_path(settings.browser_sessions_path),
            "action_governance_path": resolve_project_path(settings.action_governance_path),
            "cve_intel_path": resolve_project_path(settings.cve_intel_path),
            "stage_gates_path": resolve_project_path(settings.stage_gates_path),
            "roe_path": resolve_project_path(settings.roe_path),
            "capability_telemetry_path": resolve_project_path(settings.capability_telemetry_path),
            "learning_loop_path": resolve_project_path(settings.learning_loop_path),
            "subagent_consistency_path": resolve_project_path(settings.subagent_consistency_path),
            "spa_snapshots_path": resolve_project_path(settings.spa_snapshots_path),
            "api_contracts_path": resolve_project_path(settings.api_contracts_path),
            "proxy_sessions_path": resolve_project_path(settings.proxy_sessions_path),
            "report_export_dir": resolve_project_path(settings.report_export_dir),
            "knowledge_inbox_path": resolve_project_path(settings.knowledge_inbox_path),
            "knowledge_inbox_manifest_path": resolve_project_path(settings.knowledge_inbox_manifest_path),
        }
    )


def require_safe_bind(settings: ServerSettings) -> None:
    if settings.host not in LOOPBACK_HOSTS and not settings.auth_enabled:
        raise ValueError("non-loopback control-plane access requires authentication")
