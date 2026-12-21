"""Read model for persisted and active infrastructure configuration."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from .knowledge_bootstrap import _runtime_secret_fingerprint
from .runtime_v3_defaults import load_runtime_v3_defaults
from .runtime_status import database_runtime_status


def runtime_config_snapshot(
    *,
    active_settings: Any,
    active_system_config_store: Any,
    knowledge: Any,
    runtime_policy_provider: Any | None = None,
) -> dict[str, Any]:
    saved_document = active_system_config_store.get_document()
    saved_status = active_system_config_store.safe_status(saved_document)
    saved_environment = active_system_config_store.effective_environment()
    saved_database_url = active_system_config_store.effective_database_url(
        saved_document
    )
    retrieval_strategy = active_settings.knowledge_retrieval.strategy
    semantic_enabled = bool(
        retrieval_strategy == "hybrid"
        and active_settings.knowledge_embedding.provider != "disabled"
    )
    database_engine = getattr(
        getattr(knowledge, "sql_store", None),
        "engine",
        None,
    )
    active_database = database_runtime_status(
        active_settings.database_url,
        engine=database_engine,
        embedding_enabled=semantic_enabled,
    )
    active_embedding = active_settings.knowledge_embedding.model_dump(mode="json")
    saved_embedding = saved_document.embedding.to_runtime_config().model_dump(
        mode="json"
    )
    active_vector_index = active_settings.knowledge_vector_index.model_dump(
        mode="json"
    )
    saved_vector_index = saved_document.vector_index.model_dump(mode="json")
    active_reranker = active_settings.knowledge_reranker.model_dump(mode="json")
    saved_reranker = saved_document.reranker.model_dump(mode="json")
    active_search_index = active_settings.knowledge_search_index.model_dump(
        mode="json"
    )
    saved_search_index = saved_document.search_index.model_dump(mode="json")
    active_retrieval = active_settings.knowledge_retrieval.model_dump(mode="json")
    saved_retrieval = saved_document.retrieval.model_dump(mode="json")
    active_knowledge_graph = active_settings.knowledge_graph.model_dump(mode="json")
    saved_knowledge_graph = saved_document.knowledge_graph.model_dump(mode="json")
    active_object_storage = active_settings.knowledge_object_storage.model_dump(
        mode="json"
    )
    runtime_v3_defaults = load_runtime_v3_defaults()
    admission_policy = (
        runtime_policy_provider().model_dump(mode="json")
        if runtime_policy_provider is not None
        else asdict(runtime_v3_defaults.admission)
    )
    saved_object_storage = saved_document.object_storage.model_dump(mode="json")

    database_pending = (
        saved_database_url != active_settings.database_url
    )
    embedding_pending = (
        saved_embedding != active_embedding
        or _runtime_secret_fingerprint(
            saved_environment.get(saved_document.embedding.auth_env or "")
        )
        != knowledge.embedding_secret_fingerprint
    )
    vector_index_pending = saved_vector_index != active_vector_index
    reranker_pending = (
        saved_reranker != active_reranker
        or _runtime_secret_fingerprint(
            saved_environment.get(saved_document.reranker.auth_env or "")
        )
        != knowledge.reranker_secret_fingerprint
    )
    search_index_pending = (
        saved_search_index != active_search_index
        or _runtime_secret_fingerprint(
            saved_environment.get(saved_document.search_index.password_env)
        )
        != knowledge.search_index_secret_fingerprint
    )
    retrieval_pending = saved_retrieval != active_retrieval
    knowledge_graph_pending = (
        saved_knowledge_graph != active_knowledge_graph
        or _runtime_secret_fingerprint(
            saved_environment.get(saved_document.knowledge_graph.password_env)
        )
        != knowledge.graph_secret_fingerprint
    )
    object_storage_pending = (
        saved_object_storage != active_object_storage
        or _runtime_secret_fingerprint(
            saved_environment.get(saved_document.object_storage.access_key_env)
        )
        != knowledge.object_storage_access_fingerprint
        or _runtime_secret_fingerprint(
            saved_environment.get(saved_document.object_storage.secret_key_env)
        )
        != knowledge.object_storage_secret_fingerprint
    )
    index_runs: tuple[Any, ...] = ()
    if knowledge.sql_store is not None:
        try:
            index_runs = knowledge.sql_store.list_index_runs()
        except Exception:  # noqa: BLE001 - status remains readable
            index_runs = ()
    latest_index = index_runs[0] if index_runs else None
    embedding_enabled = semantic_enabled
    reranker_enabled = bool(
        retrieval_strategy == "hybrid"
        and active_settings.knowledge_reranker.provider != "disabled"
    )
    external_search_enabled = bool(
        retrieval_strategy == "hybrid"
        and active_settings.knowledge_search_index.provider != "disabled"
    )
    index_stale = bool(
        embedding_enabled
        and (
            latest_index is None
            or latest_index.embedding_count <= 0
            or latest_index.embedding_provider
            != active_settings.knowledge_embedding.provider
            or latest_index.embedding_model
            != active_settings.knowledge_embedding.model
        )
    )
    active = {
        "database": active_database.model_dump(mode="json"),
        "embedding": {
            **active_embedding,
            "enabled": embedding_enabled,
            "provider_available": knowledge.embedding_provider is not None,
            "index_run_count": len(index_runs),
            "latest_index": (
                latest_index.model_dump(mode="json")
                if latest_index is not None
                else None
            ),
            "index_stale": index_stale,
        },
        "vector_index": active_vector_index,
        "reranker": {
            **active_reranker,
            "enabled": reranker_enabled,
            "provider_available": knowledge.reranker is not None,
        },
        "retrieval": {
            **active_retrieval,
            "semantic_enabled": embedding_enabled,
            "reranker_enabled": reranker_enabled,
            "external_search_enabled": external_search_enabled,
        },
        "search_index": {
            **active_search_index,
            "enabled": external_search_enabled,
        },
        "knowledge_graph": {**active_knowledge_graph, "enabled": True},
        "object_storage": {
            **active_object_storage,
            "enabled": True,
            "initialized": knowledge.document_service is not None,
        },
        "system_config_path": str(active_system_config_store.config_path),
        "system_secret_path": str(active_system_config_store.secret_path),
        "runtime_v3": {
            "admission": admission_policy,
        },
    }
    pending_sections = [
        section
        for section, pending in (
            ("database", database_pending),
            ("embedding", embedding_pending),
            ("vector_index", vector_index_pending),
            ("reranker", reranker_pending),
            ("search_index", search_index_pending),
            ("retrieval", retrieval_pending),
            ("knowledge_graph", knowledge_graph_pending),
            ("object_storage", object_storage_pending),
        )
        if pending
    ]
    return {
        "schema_version": "netsec.runtime_config_status/1",
        "saved": saved_status,
        "active": active,
        "pending_restart": bool(pending_sections),
        "pending_sections": pending_sections,
        "reindex_required": bool(
            set(pending_sections)
            & {
                "embedding",
                "vector_index",
                "reranker",
                "search_index",
                "knowledge_graph",
            }
        )
        or index_stale,
        "migration_required": bool(
            database_pending
            and saved_document.database.backend == "postgresql"
        ),
    }

