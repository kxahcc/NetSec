"""Control-plane core and knowledge service graph construction."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any
from types import SimpleNamespace
from agent.core.config import apply_network_context_environment, load_app_config
from netsec_skill_service import SkillRegistry
from netsec_skill_service import (
    SkillDraftStore,
    SkillLifecycleStore,
    SkillLearningStore,
)
from netsec_knowledge_service import (
    KnowledgeCatalogStore,
    KnowledgeDocumentIngestionService,
    KnowledgeDocumentSqlStore,
    KnowledgeOnlineSearchGateway,
    KnowledgeMaintenanceDaemon,
    KnowledgeRefreshService,
    KnowledgeRegistry,
    KnowledgeSqlCatalogStore,
    LocalContentAddressedObjectStore,
    Neo4jKnowledgeGraph,
    OpenSearchKnowledgeIndex,
    S3KnowledgeObjectStore,
    embedding_provider_from_config,
    build_langchain_graph_extractor,
    build_langchain_query_rewriter,
    reranker_from_config,
)
from .secret_store import SecretStore
from .project_memory import (
    LocalProjectMemoryStore,
)
from .model_config import (
    LocalModelConfigStore,
)
from .mcp_config import (
    LocalMCPConnectorConfigStore,
)
from .mcp_probe import (
    DefaultMCPConnectorProber,
    MCPConnectorProber,
)
from .mcp_tool_call import (
    DefaultMCPResourceCaller,
    DefaultMCPExternalToolCaller,
    MCPExternalToolCaller,
    MCPResourceCaller,
)
from .server import ServerSettings, require_safe_bind, resolve_server_settings_paths
from .system_config import (
    LocalSystemConfigStore,
)
from .agent_runtime_config import (
    LocalAgentRuntimeConfigStore,
)
from .subagent_profile_config import (
    LocalSubagentProfileConfigStore,
)
from .test_identities import (
    TestIdentityStore,
)
from .channel_journal import (
    ChannelJournalStore,
)
from .canary_validation import (
    CanaryStore,
)
from .web_traffic import (
    WebTrafficStore,
)
from .poc_contracts import (
    PoCStore,
)
from .browser_sessions import (
    BrowserSessionStore,
)
from .gate_policy import (
    GatePolicy,
)
from .cve_intel import (
    CveIntelStore,
)
from .api_contracts import (
    ApiContractStore,
)
from .proxy_bridge import (
    ProxySessionStore,
)
from .stage_gates import (
    StageGateStore,
)
from .roe import (
    RoEStore,
)
from .capability_telemetry import CapabilityTelemetryStore
from .learning_loop import (
    LearningLoopStore,
)
from .subagent_consistency import (
    AgentConsistencyStore,
)
from .spa_snapshot import (
    SpaSnapshotStore,
)
from .sql_store import create_control_plane_store
from .store import ControlPlaneStore
from .app_helpers import (
    _ENGAGEMENTS_LIST_CACHE_MAX_AGE_SECONDS,
    _build_knowledge_langchain_chat_model,
    _runtime_secret_fingerprint,
)
from .app_models import (
    _AppScopedViewCache,
)


def _build_knowledge_services(
    *,
    active_settings: ServerSettings,
    active_system_config_store: LocalSystemConfigStore,
    active_model_config_store: LocalModelConfigStore,
    knowledge_registry: KnowledgeRegistry | None,
    knowledge_embedding_provider: Any | None,
    knowledge_online_search_gateway: KnowledgeOnlineSearchGateway | None,
    knowledge_catalog_store: KnowledgeCatalogStore | None,
    enable_background_services: bool,
) -> SimpleNamespace:
    """Build the knowledge/RAG service graph used by this app instance.

    Kept as one factory so the ~150 lines of conditional wiring (vector index,
    search index, graph replica, object storage, document/refresh services) do
    not inflate ``create_app``.
    """
    active_knowledge_online_search_gateway = (
        knowledge_online_search_gateway or KnowledgeOnlineSearchGateway()
    )
    active_knowledge_registry = knowledge_registry or KnowledgeRegistry()
    active_system_environment = active_system_config_store.effective_environment()
    active_knowledge_sql_store = (
        KnowledgeSqlCatalogStore(
            active_settings.database_url,
            ann_algorithm=active_settings.knowledge_vector_index.algorithm,
            hnsw_ef_search=active_settings.knowledge_vector_index.hnsw_ef_search,
            ivfflat_probes=active_settings.knowledge_vector_index.ivfflat_probes,
        )
        if active_settings.database_url
        else None
    )
    active_knowledge_embedding_provider = (
        knowledge_embedding_provider
        or embedding_provider_from_config(
            active_settings.knowledge_embedding,
            environ={
                **active_system_config_store.effective_environment(),
                **active_model_config_store.effective_environment(),
            },
        )
    )
    active_knowledge_reranker = reranker_from_config(
        active_settings.knowledge_reranker,
        environ=active_system_environment,
    )
    active_knowledge_query_rewriter = None
    active_knowledge_graph_extractor = None
    active_knowledge_llm_model_name = ""
    try:
        knowledge_model_status = active_model_config_store.get_role_status("knowledge")
        if (
            knowledge_model_status.configured
            and knowledge_model_status.resolved_backend
            not in {
                "recorded_replay",
                "legacy_openai_compatible",
            }
        ):
            knowledge_chat_model = _build_knowledge_langchain_chat_model(
                knowledge_model_status,
                environ=active_model_config_store.effective_environment(),
            )
            active_knowledge_query_rewriter = build_langchain_query_rewriter(
                knowledge_chat_model
            )
            graph_chat_model = _build_knowledge_langchain_chat_model(
                knowledge_model_status,
                environ=active_model_config_store.effective_environment(),
                max_output_tokens=16000,
                request_timeout=240.0,
            )
            active_knowledge_graph_extractor = build_langchain_graph_extractor(
                graph_chat_model,
                batch_mode=False,
            )
            active_knowledge_llm_model_name = knowledge_model_status.model
    except Exception:  # noqa: BLE001 - optional model-backed RAG planners must not prevent control-plane startup.
        # RAG remains available through deterministic retrieval and reviewed
        # graph assertions; readiness exposes the missing model dependency.
        pass
    active_knowledge_search_index = None
    if active_settings.knowledge_search_index.provider != "disabled":
        search_config = active_settings.knowledge_search_index
        active_knowledge_search_index = OpenSearchKnowledgeIndex(
            provider=search_config.provider,
            base_url=search_config.base_url,
            index_name=search_config.index_name,
            username=search_config.username,
            password=active_system_environment.get(search_config.password_env),
            verify_tls=search_config.verify_tls,
            timeout_seconds=search_config.timeout_seconds,
        )
    active_knowledge_graph_replica = None
    if active_settings.knowledge_graph.provider == "neo4j":
        graph_config = active_settings.knowledge_graph
        active_knowledge_graph_replica = Neo4jKnowledgeGraph(
            uri=graph_config.uri,
            database=graph_config.database,
            username=graph_config.username,
            password=active_system_environment.get(graph_config.password_env),
            encrypted=graph_config.encrypted,
            timeout_seconds=graph_config.timeout_seconds,
        )
    active_embedding_secret_fingerprint = _runtime_secret_fingerprint(
        active_system_environment.get(
            active_settings.knowledge_embedding.auth_env or ""
        )
    )
    active_reranker_secret_fingerprint = _runtime_secret_fingerprint(
        active_system_environment.get(active_settings.knowledge_reranker.auth_env or "")
    )
    active_search_index_secret_fingerprint = _runtime_secret_fingerprint(
        active_system_environment.get(
            active_settings.knowledge_search_index.password_env
        )
    )
    active_knowledge_graph_secret_fingerprint = _runtime_secret_fingerprint(
        active_system_environment.get(active_settings.knowledge_graph.password_env)
    )
    active_object_storage_access_key_fingerprint = _runtime_secret_fingerprint(
        active_system_environment.get(
            active_settings.knowledge_object_storage.access_key_env
        )
    )
    active_object_storage_secret_key_fingerprint = _runtime_secret_fingerprint(
        active_system_environment.get(
            active_settings.knowledge_object_storage.secret_key_env
        )
    )
    active_knowledge_catalog_store = knowledge_catalog_store or KnowledgeCatalogStore(
        registry=active_knowledge_registry,
        sql_store=active_knowledge_sql_store,
        embedding_provider=active_knowledge_embedding_provider,
        embedding_batch_size=active_settings.knowledge_embedding.batch_size,
        search_index=active_knowledge_search_index,
        graph_replica=active_knowledge_graph_replica,
        reranker=active_knowledge_reranker,
        query_rewriter=active_knowledge_query_rewriter,
        query_rewrite_model=active_knowledge_llm_model_name,
    )
    document_sql_catalog = active_knowledge_sql_store or getattr(
        active_knowledge_catalog_store, "sql_store", None
    )
    active_knowledge_document_service = None
    active_knowledge_refresh_service = None
    knowledge_maintenance_daemon = None
    if document_sql_catalog is not None:
        object_config = active_settings.knowledge_object_storage
        if object_config.provider == "s3":
            active_knowledge_object_store = S3KnowledgeObjectStore(
                bucket=object_config.bucket,
                prefix=object_config.prefix,
                endpoint_url=object_config.endpoint_url,
                region_name=object_config.region_name,
                access_key_id=active_system_environment.get(
                    object_config.access_key_env
                ),
                secret_access_key=active_system_environment.get(
                    object_config.secret_key_env
                ),
                secure=object_config.secure,
            )
        else:
            object_root = Path(object_config.local_path).expanduser()
            if not object_root.is_absolute():
                object_root = Path(__file__).resolve().parents[3] / object_root
            active_knowledge_object_store = LocalContentAddressedObjectStore(
                object_root
            )
        active_knowledge_document_service = KnowledgeDocumentIngestionService(
            object_store=active_knowledge_object_store,
            document_store=KnowledgeDocumentSqlStore(document_sql_catalog.engine),
            catalog_store=active_knowledge_catalog_store,
            graph_extraction_runnable=active_knowledge_graph_extractor,
            graph_extraction_model=active_knowledge_llm_model_name,
        )
        repo_root = Path(__file__).resolve().parents[3]
        inbox_root = Path(active_settings.knowledge_inbox_path).expanduser()
        manifest_path = Path(active_settings.knowledge_inbox_manifest_path).expanduser()
        if not inbox_root.is_absolute():
            inbox_root = repo_root / inbox_root
        if not manifest_path.is_absolute():
            manifest_path = repo_root / manifest_path
        active_knowledge_refresh_service = KnowledgeRefreshService(
            active_knowledge_document_service,
            local_root=inbox_root,
            manifest_path=manifest_path,
        )
        if enable_background_services and active_settings.knowledge_maintenance_enabled:
            knowledge_maintenance_daemon = KnowledgeMaintenanceDaemon(
                active_knowledge_refresh_service,
                interval_seconds=active_settings.knowledge_maintenance_interval_seconds,
            )

    return SimpleNamespace(
        active_knowledge_online_search_gateway=active_knowledge_online_search_gateway,
        active_knowledge_registry=active_knowledge_registry,
        active_system_environment=active_system_environment,
        active_knowledge_sql_store=active_knowledge_sql_store,
        active_knowledge_embedding_provider=active_knowledge_embedding_provider,
        active_knowledge_reranker=active_knowledge_reranker,
        active_knowledge_query_rewriter=active_knowledge_query_rewriter,
        active_knowledge_graph_extractor=active_knowledge_graph_extractor,
        active_knowledge_llm_model_name=active_knowledge_llm_model_name,
        active_knowledge_search_index=active_knowledge_search_index,
        active_knowledge_graph_replica=active_knowledge_graph_replica,
        active_embedding_secret_fingerprint=active_embedding_secret_fingerprint,
        active_reranker_secret_fingerprint=active_reranker_secret_fingerprint,
        active_search_index_secret_fingerprint=active_search_index_secret_fingerprint,
        active_knowledge_graph_secret_fingerprint=active_knowledge_graph_secret_fingerprint,
        active_object_storage_access_key_fingerprint=active_object_storage_access_key_fingerprint,
        active_object_storage_secret_key_fingerprint=active_object_storage_secret_key_fingerprint,
        active_knowledge_catalog_store=active_knowledge_catalog_store,
        document_sql_catalog=document_sql_catalog,
        active_knowledge_document_service=active_knowledge_document_service,
        active_knowledge_refresh_service=active_knowledge_refresh_service,
        knowledge_maintenance_daemon=knowledge_maintenance_daemon,
    )


def _build_core_services(
    *,
    settings: ServerSettings | None,
    store: ControlPlaneStore | None,
    skill_learning_store: SkillLearningStore | None,
    skill_registry: SkillRegistry | None,
    skill_draft_store: SkillDraftStore | None,
    skill_lifecycle_store: SkillLifecycleStore | None,
    system_config_store: LocalSystemConfigStore | None,
    project_memory_store: LocalProjectMemoryStore | None,
    model_config_store: LocalModelConfigStore | None,
    mcp_connector_store: LocalMCPConnectorConfigStore | None,
    mcp_connector_prober: MCPConnectorProber | None,
    mcp_external_tool_caller: MCPExternalToolCaller | None,
    mcp_resource_caller: MCPResourceCaller | None,
) -> SimpleNamespace:
    """Build the core stores, caches, gate policies and MCP callers.

    Extracted from ``create_app`` so the ~90 lines of store wiring do not
    inflate the app factory; it returns a namespace consumed by the factory.
    """
    active_settings = resolve_server_settings_paths(settings or ServerSettings())
    require_safe_bind(active_settings)
    active_store = store or create_control_plane_store(active_settings.database_url)
    # Per-app-instance view caches: module-level caches leak responses between
    # independently constructed apps (unit tests, embedded daemons, workers).
    conversations_view_cache = _AppScopedViewCache(max_age_seconds=10.0)
    missions_view_cache = _AppScopedViewCache(max_age_seconds=60.0)
    knowledge_catalog_view_cache = _AppScopedViewCache(max_age_seconds=30.0)
    engagements_view_cache = _AppScopedViewCache(
        max_age_seconds=_ENGAGEMENTS_LIST_CACHE_MAX_AGE_SECONDS
    )
    # The daemon polls more frequently than the console and only needs scheduler
    # facts.  A short stale-while-revalidate window keeps it responsive without
    # reusing the operator list's longer staleness semantics.
    # The daemon polls about every 30 seconds. A 15-second TTL made the cached
    # engagement board rebuild in the background on nearly every poll even when
    # no engagement had changed, which kept a large historical dataset hot on
    # CPU and memory. Keep stale-while-refresh semantics, but space rebuilds at
    # roughly every other daemon poll.
    daemon_engagements_view_cache = _AppScopedViewCache(max_age_seconds=45.0)
    channel_graph_view_cache = _AppScopedViewCache(max_age_seconds=10.0)
    # Report Writer single-flight: the Host terminal path launches generation
    # directly in a background thread (no daemon poll round-trip), and the
    # daemon dispatch is only an idempotent fallback.  The per-engagement lock
    # guarantees two triggers can never both pass the completed-event check and
    # append duplicate reports.
    report_writer_single_flight: dict[str, threading.Lock] = {}
    report_writer_single_flight_guard = threading.Lock()
    analytics_view_cache = _AppScopedViewCache(max_age_seconds=10.0)
    spans_view_cache = _AppScopedViewCache(max_age_seconds=10.0)
    active_skill_learning_store = skill_learning_store or SkillLearningStore()
    active_skill_registry = skill_registry or SkillRegistry()
    active_skill_draft_store = skill_draft_store or SkillDraftStore()
    active_skill_lifecycle_store = skill_lifecycle_store or SkillLifecycleStore(
        registry=active_skill_registry,
        learning_store=active_skill_learning_store,
    )
    active_system_config_store = system_config_store or LocalSystemConfigStore(
        config_path=Path(active_settings.system_config_path),
        secret_path=Path(active_settings.system_secret_path),
        defaults_path=Path(active_settings.runtime_config_path),
    )
    active_agent_runtime_config_store = LocalAgentRuntimeConfigStore(
        active_settings.agent_runtime_config_path
    )
    active_subagent_profile_config_store = LocalSubagentProfileConfigStore(
        active_settings.subagent_profile_config_path
    )
    active_test_identity_store = TestIdentityStore(active_settings.test_identities_path)
    active_channel_journal_store = ChannelJournalStore(
        active_settings.channel_journal_path
    )
    # The channel journal is rewritten in full on every tool-loop mutation, so
    # rows for deleted engagements are pure overhead for every later run.
    # Prune them once per process start; deletion also prunes incrementally.
    try:
        active_channel_journal_store.prune(
            {record.engagement_id for record in active_store.list_engagements()}
        )
    except Exception:  # noqa: BLE001 - maintenance must never block startup
        pass
    active_canary_store = CanaryStore(active_settings.canaries_path)
    active_web_traffic_store = WebTrafficStore(active_settings.web_traffic_path)
    active_poc_store = PoCStore(active_settings.poc_contracts_path)
    active_browser_session_store = BrowserSessionStore(
        active_settings.browser_sessions_path
    )
    active_cve_intel_store = CveIntelStore(active_settings.cve_intel_path)
    active_stage_gate_store = StageGateStore(active_settings.stage_gates_path)
    active_roe_store = RoEStore(active_settings.roe_path)
    active_capability_telemetry_store = CapabilityTelemetryStore(
        active_settings.capability_telemetry_path
    )
    active_learning_loop_store = LearningLoopStore(active_settings.learning_loop_path)
    active_subagent_consistency_store = AgentConsistencyStore(
        active_settings.subagent_consistency_path
    )
    active_spa_snapshot_store = SpaSnapshotStore(active_settings.spa_snapshots_path)
    active_api_contract_store = ApiContractStore(active_settings.api_contracts_path)
    active_proxy_session_store = ProxySessionStore(active_settings.proxy_sessions_path)
    active_project_memory_store = project_memory_store or LocalProjectMemoryStore(
        active_settings.project_memory_path
    )
    active_secret_store = SecretStore(Path.cwd() / "runtime" / "secrets")
    active_model_config_store = model_config_store or LocalModelConfigStore(
        active_settings.model_defaults,
        config_path=Path(active_settings.model_config_path),
        secret_path=Path(active_settings.model_secret_path),
        secret_store=active_secret_store,
    )
    try:
        active_app_config = load_app_config(active_settings.runtime_config_path)
        apply_network_context_environment(active_app_config, overwrite=False)
        # Local service integrations read their enable/base-url/key from the
        # *environment* (NETSEC_BURP_*, NETSEC_ZAP_*, MSF_RPC_*).  Bridge the
        # encrypted vault and the operator's integration overrides into it once
        # at startup so "configured in the console" and "usable by the adapter"
        # cannot drift apart; the credential routes re-run this on every change.
        try:
            from .local_integrations import (
                INTEGRATION_SECRET_NAMES,
                apply_local_integration_environment,
            )

            startup_secret_values = {}
            for name in INTEGRATION_SECRET_NAMES.values():
                try:
                    startup_secret_values[name] = active_secret_store.get_secret(name)
                except Exception:  # noqa: BLE001 - an absent key is a valid state
                    continue
            apply_local_integration_environment(
                runtime_config_path=active_settings.runtime_config_path,
                secret_values=startup_secret_values,
            )
        except Exception:  # noqa: BLE001 - startup must not fail on an integration bridge
            pass
        active_gate_policy = GatePolicy.from_mapping(
            {
                "human_gate_actions": list(
                    getattr(active_app_config.run, "require_human_gate_for", ()) or ()
                ),
                "open_mode_auto_approve": True,
                "default_timeout_seconds": 600,
            }
        )
    except (FileNotFoundError, ValueError):
        active_gate_policy = GatePolicy()
    active_mcp_connector_store = mcp_connector_store or LocalMCPConnectorConfigStore(
        defaults_path=Path(active_settings.runtime_config_path),
    )
    active_mcp_connector_prober = mcp_connector_prober or DefaultMCPConnectorProber()
    active_mcp_external_tool_caller = (
        mcp_external_tool_caller or DefaultMCPExternalToolCaller()
    )
    active_mcp_resource_caller = mcp_resource_caller or DefaultMCPResourceCaller()

    return SimpleNamespace(
        route_callbacks={},
        active_settings=active_settings,
        active_store=active_store,
        conversations_view_cache=conversations_view_cache,
        missions_view_cache=missions_view_cache,
        knowledge_catalog_view_cache=knowledge_catalog_view_cache,
        engagements_view_cache=engagements_view_cache,
        daemon_engagements_view_cache=daemon_engagements_view_cache,
        channel_graph_view_cache=channel_graph_view_cache,
        report_writer_single_flight=report_writer_single_flight,
        report_writer_single_flight_guard=report_writer_single_flight_guard,
        analytics_view_cache=analytics_view_cache,
        spans_view_cache=spans_view_cache,
        active_skill_learning_store=active_skill_learning_store,
        active_skill_registry=active_skill_registry,
        active_skill_draft_store=active_skill_draft_store,
        active_skill_lifecycle_store=active_skill_lifecycle_store,
        active_system_config_store=active_system_config_store,
        active_agent_runtime_config_store=active_agent_runtime_config_store,
        active_subagent_profile_config_store=active_subagent_profile_config_store,
        active_test_identity_store=active_test_identity_store,
        active_channel_journal_store=active_channel_journal_store,
        active_canary_store=active_canary_store,
        active_web_traffic_store=active_web_traffic_store,
        active_poc_store=active_poc_store,
        active_browser_session_store=active_browser_session_store,
        active_cve_intel_store=active_cve_intel_store,
        active_stage_gate_store=active_stage_gate_store,
        active_roe_store=active_roe_store,
        active_capability_telemetry_store=active_capability_telemetry_store,
        active_learning_loop_store=active_learning_loop_store,
        active_subagent_consistency_store=active_subagent_consistency_store,
        active_spa_snapshot_store=active_spa_snapshot_store,
        active_api_contract_store=active_api_contract_store,
        active_proxy_session_store=active_proxy_session_store,
        active_project_memory_store=active_project_memory_store,
        active_secret_store=active_secret_store,
        active_model_config_store=active_model_config_store,
        active_app_config=active_app_config,
        active_gate_policy=active_gate_policy,
        active_mcp_connector_store=active_mcp_connector_store,
        active_mcp_connector_prober=active_mcp_connector_prober,
        active_mcp_external_tool_caller=active_mcp_external_tool_caller,
        active_mcp_resource_caller=active_mcp_resource_caller,
    )
