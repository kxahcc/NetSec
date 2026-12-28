"""Build the shared Knowledge/RAG service graph for the control plane."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from agent.providers.llm.config import LLMConfig
from agent.providers.llm.factory import build_provider
from netsec_runtime_v3_contracts import discover_project_root
from .model_config import LocalModelConfigStore
from .system_config import LocalSystemConfigStore

if TYPE_CHECKING:
    from netsec_knowledge_service import (
        KnowledgeCatalogStore,
        KnowledgeOnlineSearchGateway,
        KnowledgeRegistry,
    )


class _AgentLlmLangChainChatModel:
    """Expose the shared NetSec provider through LangChain's chat interface."""

    def __init__(self, provider: Any, *, temperature: float = 0.0) -> None:
        self.provider = provider
        self.temperature = temperature

    def invoke(self, prompt_value: Any) -> Any:
        messages = [
            self._message(item)
            for item in getattr(prompt_value, "messages", ())
        ]
        result = self.provider.chat(
            messages=messages,
            tools=None,
            temperature=self.temperature,
            tool_choice="auto",
        )
        from langchain_core.messages import AIMessage

        return AIMessage(
            content=str(result.message.get("content") or ""),
            usage_metadata={
                str(key): int(value)
                for key, value in result.usage.items()
                if isinstance(value, int)
            },
        )

    @staticmethod
    def _message(item: Any) -> dict[str, Any]:
        role = str(getattr(item, "type", "human") or "human")
        content = getattr(item, "content", "")
        if role == "ai":
            role = "assistant"
        if isinstance(content, str):
            return {"role": role, "content": content}
        if isinstance(content, (list, tuple)):
            text_parts: list[str] = []
            for part in content:
                if isinstance(part, str):
                    text_parts.append(part)
                elif isinstance(part, dict):
                    value = part.get("text") or part.get("content")
                    if isinstance(value, str):
                        text_parts.append(value)
            content = "\n".join(text_parts)
        elif content is None:
            content = ""
        return {"role": role, "content": content}


def _build_knowledge_langchain_chat_model(
    status: Any,
    *,
    environ: Mapping[str, str],
    max_output_tokens: int | None = None,
    request_timeout: float | None = None,
) -> Any:
    del environ
    config = LLMConfig(
        provider=str(status.provider or ""),
        base_url=str(status.base_url or ""),
        api_path=str(status.api_path or ""),
        model=str(status.model or ""),
        auth_env=str(status.auth_env or ""),
        backend=str(status.resolved_backend or status.backend or "auto"),
        max_output_tokens=int(max_output_tokens or status.max_output_tokens or 2048),
        timeout_seconds=float(request_timeout or 45.0),
    )
    return _AgentLlmLangChainChatModel(
        build_provider(config),
        temperature=float(
            status.temperature if status.temperature is not None else 0.0
        ),
    )


def _runtime_secret_fingerprint(value: str | None) -> str:
    secret = str(value or "")
    return (
        hashlib.sha256(secret.encode("utf-8", errors="replace")).hexdigest()
        if secret
        else ""
    )


def build_knowledge_services(
    *,
    active_settings: Any,
    active_system_config_store: LocalSystemConfigStore,
    active_model_config_store: LocalModelConfigStore,
    knowledge_registry: KnowledgeRegistry | None = None,
    knowledge_embedding_provider: Any | None = None,
    knowledge_online_search_gateway: KnowledgeOnlineSearchGateway | None = None,
    knowledge_catalog_store: KnowledgeCatalogStore | None = None,
    enable_background_services: bool = False,
) -> SimpleNamespace:
    """Assemble the shared knowledge catalog, retrieval and ingestion services."""

    from netsec_knowledge_service import (
        HybridKnowledgeRetrievalBackend,
        KnowledgeCatalogStore,
        KnowledgeDocumentIngestionService,
        KnowledgeDocumentSqlStore,
        KnowledgeMaintenanceDaemon,
        KnowledgeOnlineSearchGateway,
        KnowledgeRefreshService,
        KnowledgeRegistry,
        KnowledgeSqlCatalogStore,
        LexicalKnowledgeRetrievalBackend,
        LocalContentAddressedObjectStore,
        Neo4jKnowledgeGraph,
        OpenSearchKnowledgeIndex,
        S3KnowledgeObjectStore,
        build_langchain_graph_extractor,
        build_langchain_query_rewriter,
        embedding_provider_from_config,
        reranker_from_config,
    )

    online_gateway = knowledge_online_search_gateway or KnowledgeOnlineSearchGateway()
    retrieval_config = getattr(active_settings, "knowledge_retrieval", None)
    retrieval_strategy = str(
        getattr(retrieval_config, "strategy", "bm25") or "bm25"
    ).strip().lower()
    graph_expansion_enabled = bool(
        getattr(retrieval_config, "graph_expansion_enabled", True)
    )
    hybrid_enabled = retrieval_strategy == "hybrid"
    retrieval_backend = (
        HybridKnowledgeRetrievalBackend(graph_expansion=graph_expansion_enabled)
        if hybrid_enabled
        else LexicalKnowledgeRetrievalBackend(
            graph_expansion=graph_expansion_enabled
        )
    )
    registry = knowledge_registry or KnowledgeRegistry(
        retrieval_backend=retrieval_backend
    )
    system_environment = active_system_config_store.effective_environment()
    sql_store = (
        KnowledgeSqlCatalogStore(
            active_settings.database_url,
            ann_algorithm=active_settings.knowledge_vector_index.algorithm,
            hnsw_ef_search=active_settings.knowledge_vector_index.hnsw_ef_search,
            ivfflat_probes=active_settings.knowledge_vector_index.ivfflat_probes,
        )
        if active_settings.database_url
        else None
    )
    if knowledge_embedding_provider is not None:
        embedding_provider = knowledge_embedding_provider
    elif hybrid_enabled:
        embedding_provider = embedding_provider_from_config(
            active_settings.knowledge_embedding,
            environ={
                **active_system_config_store.effective_environment(),
                **active_model_config_store.effective_environment(),
            },
        )
    else:
        embedding_provider = None
    reranker = (
        reranker_from_config(
            active_settings.knowledge_reranker,
            environ=system_environment,
        )
        if hybrid_enabled
        else None
    )
    query_rewriter = None
    graph_extractor = None
    llm_model_name = ""
    if hybrid_enabled:
        try:
            knowledge_model_status = active_model_config_store.get_status()
            if (
                knowledge_model_status.configured
                and knowledge_model_status.resolved_backend != "recorded_replay"
            ):
                chat_model = _build_knowledge_langchain_chat_model(
                    knowledge_model_status,
                    environ=active_model_config_store.effective_environment(),
                )
                query_rewriter = build_langchain_query_rewriter(chat_model)
                graph_chat_model = _build_knowledge_langchain_chat_model(
                    knowledge_model_status,
                    environ=active_model_config_store.effective_environment(),
                    max_output_tokens=16000,
                    request_timeout=240.0,
                )
                graph_extractor = build_langchain_graph_extractor(
                    graph_chat_model,
                    batch_mode=False,
                )
                llm_model_name = knowledge_model_status.model
        except Exception:  # noqa: BLE001 - optional hybrid planners degrade safely
            pass
    search_index = None
    if hybrid_enabled and active_settings.knowledge_search_index.provider != "disabled":
        search_config = active_settings.knowledge_search_index
        search_index = OpenSearchKnowledgeIndex(
            provider=search_config.provider,
            base_url=search_config.base_url,
            index_name=search_config.index_name,
            username=search_config.username,
            password=system_environment.get(search_config.password_env),
            verify_tls=search_config.verify_tls,
            timeout_seconds=search_config.timeout_seconds,
        )
    graph_replica = None
    if active_settings.knowledge_graph.provider == "neo4j":
        graph_config = active_settings.knowledge_graph
        graph_replica = Neo4jKnowledgeGraph(
            uri=graph_config.uri,
            database=graph_config.database,
            username=graph_config.username,
            password=system_environment.get(graph_config.password_env),
            encrypted=graph_config.encrypted,
            timeout_seconds=graph_config.timeout_seconds,
        )
    embedding_secret_fingerprint = _runtime_secret_fingerprint(
        system_environment.get(active_settings.knowledge_embedding.auth_env or "")
    )
    reranker_secret_fingerprint = _runtime_secret_fingerprint(
        system_environment.get(active_settings.knowledge_reranker.auth_env or "")
    )
    search_index_secret_fingerprint = _runtime_secret_fingerprint(
        system_environment.get(active_settings.knowledge_search_index.password_env)
    )
    graph_secret_fingerprint = _runtime_secret_fingerprint(
        system_environment.get(active_settings.knowledge_graph.password_env)
    )
    object_storage_access_fingerprint = _runtime_secret_fingerprint(
        system_environment.get(
            active_settings.knowledge_object_storage.access_key_env
        )
    )
    object_storage_secret_fingerprint = _runtime_secret_fingerprint(
        system_environment.get(
            active_settings.knowledge_object_storage.secret_key_env
        )
    )
    catalog_store = knowledge_catalog_store or KnowledgeCatalogStore(
        registry=registry,
        sql_store=sql_store,
        embedding_provider=embedding_provider,
        embedding_batch_size=active_settings.knowledge_embedding.batch_size,
        search_index=search_index,
        graph_replica=graph_replica,
        reranker=reranker,
        query_rewriter=query_rewriter,
        query_rewrite_model=llm_model_name,
        retrieval_strategy=retrieval_strategy,
        graph_expansion_enabled=graph_expansion_enabled,
    )
    document_sql_catalog = sql_store or getattr(catalog_store, "sql_store", None)
    document_service = None
    refresh_service = None
    maintenance_daemon = None
    if document_sql_catalog is not None:
        object_config = active_settings.knowledge_object_storage
        if object_config.provider == "s3":
            object_store = S3KnowledgeObjectStore(
                bucket=object_config.bucket,
                prefix=object_config.prefix,
                endpoint_url=object_config.endpoint_url,
                region_name=object_config.region_name,
                access_key_id=system_environment.get(object_config.access_key_env),
                secret_access_key=system_environment.get(
                    object_config.secret_key_env
                ),
                secure=object_config.secure,
            )
        else:
            object_root = Path(object_config.local_path).expanduser()
            if not object_root.is_absolute():
                object_root = discover_project_root(Path(__file__)) / object_root
            object_store = LocalContentAddressedObjectStore(object_root)
        document_service = KnowledgeDocumentIngestionService(
            object_store=object_store,
            document_store=KnowledgeDocumentSqlStore(document_sql_catalog.engine),
            catalog_store=catalog_store,
            graph_extraction_runnable=graph_extractor,
            graph_extraction_model=llm_model_name,
        )
        repo_root = discover_project_root(Path(__file__))
        inbox_root = Path(active_settings.knowledge_inbox_path).expanduser()
        manifest_path = Path(
            active_settings.knowledge_inbox_manifest_path
        ).expanduser()
        if not inbox_root.is_absolute():
            inbox_root = repo_root / inbox_root
        if not manifest_path.is_absolute():
            manifest_path = repo_root / manifest_path
        refresh_service = KnowledgeRefreshService(
            document_service,
            local_root=inbox_root,
            manifest_path=manifest_path,
        )
        if enable_background_services and active_settings.knowledge_maintenance_enabled:
            maintenance_daemon = KnowledgeMaintenanceDaemon(
                refresh_service,
                interval_seconds=active_settings.knowledge_maintenance_interval_seconds,
            )
    return SimpleNamespace(
        online_search_gateway=online_gateway,
        registry=registry,
        environment=system_environment,
        sql_store=sql_store,
        embedding_provider=embedding_provider,
        reranker=reranker,
        query_rewriter=query_rewriter,
        graph_extractor=graph_extractor,
        llm_model_name=llm_model_name,
        search_index=search_index,
        graph_replica=graph_replica,
        embedding_secret_fingerprint=embedding_secret_fingerprint,
        reranker_secret_fingerprint=reranker_secret_fingerprint,
        search_index_secret_fingerprint=search_index_secret_fingerprint,
        graph_secret_fingerprint=graph_secret_fingerprint,
        object_storage_access_fingerprint=object_storage_access_fingerprint,
        object_storage_secret_fingerprint=object_storage_secret_fingerprint,
        catalog_store=catalog_store,
        document_sql_catalog=document_sql_catalog,
        document_service=document_service,
        refresh_service=refresh_service,
        maintenance_daemon=maintenance_daemon,
    )


