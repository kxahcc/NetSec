from __future__ import annotations

import httpx
from pathlib import Path
from typing import Any
from sqlalchemy import create_engine
from netsec_runtime_v3_contracts import discover_project_root
from netsec_knowledge_service import (
    KnowledgeSqlCatalogStore,
    LocalContentAddressedObjectStore,
    Neo4jKnowledgeGraph,
    OpenSearchKnowledgeIndex,
    S3KnowledgeObjectStore,
    embedding_provider_from_config,
    reranker_from_config,
    migrate_pgvector_schema,
)
from .runtime_status import database_runtime_status
from .system_config import (
    DatabaseConfigCheckRequest,
    DatabaseMigrationRequest,
    EmbeddingConfigCheckRequest,
    KnowledgeGraphConfigCheckRequest,
    KnowledgeObjectStorageConfigCheckRequest,
    RuntimeConfigCheckResponse,
    RuntimeConfigMutationResponse,
    RerankerConfigCheckRequest,
    SearchIndexConfigCheckRequest,
    SystemConfigUpdate,
)
# NOTE: no names from the wildcard imports are used by this module.




def register_runtime_config_routes(
    app: Any,
    *,
    _snapshot_config_before_change: Any,
    active_knowledge_sql_store: Any,
    active_settings: Any,
    active_system_config_store: Any,
    runtime_config_snapshot: Any,
) -> None:
    @app.get("/runtime-config")
    def get_runtime_config() -> dict[str, Any]:
        return runtime_config_snapshot()
    @app.put("/runtime-config", response_model=RuntimeConfigMutationResponse)
    def update_runtime_config(request: SystemConfigUpdate) -> RuntimeConfigMutationResponse:
        _snapshot_config_before_change()
        previous = active_system_config_store.get_document()
        saved = active_system_config_store.update(request)
        changed_sections = tuple(
            section
            for section, changed in (
                ("database", previous.database != saved.database),
                ("embedding", previous.embedding != saved.embedding),
                (
                    "secrets",
                    bool(
                        request.database_password
                        or request.clear_database_password
                        or request.embedding_api_key
                        or request.clear_embedding_api_key
                        or request.reranker_api_key
                        or request.clear_reranker_api_key
                        or request.search_index_password
                        or request.clear_search_index_password
                        or request.knowledge_graph_password
                        or request.clear_knowledge_graph_password
                        or request.object_storage_access_key
                        or request.clear_object_storage_access_key
                        or request.object_storage_secret_key
                        or request.clear_object_storage_secret_key
                    ),
                ),
                ("vector_index", request.vector_index is not None and previous.vector_index != saved.vector_index),
                ("reranker", request.reranker is not None and previous.reranker != saved.reranker),
                ("search_index", request.search_index is not None and previous.search_index != saved.search_index),
                ("retrieval", request.retrieval is not None and previous.retrieval != saved.retrieval),
                ("knowledge_graph", request.knowledge_graph is not None and previous.knowledge_graph != saved.knowledge_graph),
                ("object_storage", request.object_storage is not None and previous.object_storage != saved.object_storage),
            )
            if changed
        )
        return RuntimeConfigMutationResponse(
            saved=active_system_config_store.safe_status(saved),
            restart_required=bool(
                {"database", "embedding", "vector_index", "reranker", "search_index", "retrieval", "knowledge_graph", "object_storage", "secrets"}.intersection(
                    changed_sections
                )
            ),
            reindex_required=bool(
                {"embedding", "vector_index", "reranker", "search_index", "knowledge_graph"}.intersection(changed_sections)
            ),
            migration_required="database" in changed_sections and saved.database.backend == "postgresql",
            changed_sections=changed_sections,
        )
    @app.post("/runtime-config/database:check", response_model=RuntimeConfigCheckResponse)
    def check_runtime_database(request: DatabaseConfigCheckRequest) -> RuntimeConfigCheckResponse:
        database_url = active_system_config_store.database_url_for(
            request.database,
            password_override=request.database_password,
        )
        if database_url is None:
            return RuntimeConfigCheckResponse(
                component="database",
                status="warning",
                message="In-memory storage is reachable but is not persistent.",
                details={"mode": "in_memory", "persistent": False},
            )
        engine = None
        try:
            engine = create_engine(database_url, future=True, pool_pre_ping=True)
            status = database_runtime_status(
                database_url,
                engine=engine,
                embedding_enabled=active_settings.knowledge_embedding.provider != "disabled",
            )
            if not status.connected:
                return RuntimeConfigCheckResponse(
                    component="database",
                    status="failed",
                    message="Database connection failed.",
                    details=status.model_dump(mode="json"),
                )
            schema = None
            if request.database.backend in {"sqlite", "postgresql"}:
                schema = KnowledgeSqlCatalogStore(engine).schema_status()
            pgvector_missing = request.database.backend == "postgresql" and not status.pgvector_available
            return RuntimeConfigCheckResponse(
                component="database",
                status="warning" if pgvector_missing else "ok",
                message=(
                    "PostgreSQL is connected, but the pgvector extension still requires migration."
                    if pgvector_missing
                    else "Database connection and Knowledge schema are available."
                ),
                details={**status.model_dump(mode="json"), "knowledge_schema": schema},
            )
        except Exception as exc:
            return RuntimeConfigCheckResponse(
                component="database",
                status="failed",
                message="Database probe failed.",
                details={"error_type": type(exc).__name__, "error": str(exc)},
            )
        finally:
            if engine is not None:
                engine.dispose()
    @app.post("/runtime-config/database:migrate", response_model=RuntimeConfigCheckResponse)
    def migrate_runtime_database(request: DatabaseMigrationRequest) -> RuntimeConfigCheckResponse:
        database_url = active_system_config_store.database_url_for(
            request.database,
            password_override=request.database_password,
        )
        if not database_url or request.database.backend != "postgresql":
            return RuntimeConfigCheckResponse(
                component="database",
                status="failed",
                message="pgvector migration requires a PostgreSQL configuration.",
                details={"backend": request.database.backend},
            )
        engine = None
        try:
            engine = create_engine(database_url, future=True, pool_pre_ping=True)
            migration = migrate_pgvector_schema(
                engine,
                dimension=request.embedding_dimension,
                create_extension=request.create_pgvector_extension,
                create_ann_index=request.create_ann_index,
                algorithm=request.vector_index.algorithm,
                hnsw_m=request.vector_index.hnsw_m,
                hnsw_ef_construction=request.vector_index.hnsw_ef_construction,
                hnsw_ef_search=request.vector_index.hnsw_ef_search,
                ivfflat_lists=request.vector_index.ivfflat_lists,
                ivfflat_probes=request.vector_index.ivfflat_probes,
            )
            return RuntimeConfigCheckResponse(
                component="database",
                status="ok",
                message="Knowledge schema and pgvector ANN storage are ready.",
                details=migration,
            )
        except Exception as exc:
            return RuntimeConfigCheckResponse(
                component="database",
                status="failed",
                message="Database migration failed.",
                details={"error_type": type(exc).__name__, "error": str(exc)},
            )
        finally:
            if engine is not None:
                engine.dispose()
    @app.post("/runtime-config/embedding:check", response_model=RuntimeConfigCheckResponse)
    def check_runtime_embedding(request: EmbeddingConfigCheckRequest) -> RuntimeConfigCheckResponse:
        config = request.embedding.to_runtime_config()
        if config.provider == "disabled":
            return RuntimeConfigCheckResponse(
                component="embedding",
                status="warning",
                message="Embedding is disabled; Knowledge retrieval will use lexical fallback only.",
                details={"provider": "disabled"},
            )
        environment = active_system_config_store.embedding_environment()
        if request.embedding_api_key and config.auth_env:
            environment[config.auth_env] = request.embedding_api_key
        try:
            provider = embedding_provider_from_config(config, environ=environment)
            if provider is None:
                raise RuntimeError("embedding provider was not created")
            details: dict[str, Any] = {"provider": config.provider, "model": config.model}
            if config.provider == "ollama":
                with httpx.Client(timeout=min(config.timeout_seconds, 10.0)) as client:
                    tags_response = client.get(f"{(config.base_url or '').rstrip('/')}/api/tags")
                    tags_response.raise_for_status()
                    tags = tags_response.json()
                models = [
                    str(item.get("name") or item.get("model") or "")
                    for item in tags.get("models", [])
                    if isinstance(item, dict)
                ] if isinstance(tags, dict) else []
                details["available_models"] = models
                details["model_present"] = any(name == config.model or name.startswith(f"{config.model}:") for name in models)
            vectors = provider.embed_texts(("NetSec Agent embedding connectivity probe",))
            dimension = len(vectors[0]) if vectors else 0
            details["observed_dimension"] = dimension
            details["configured_dimension"] = config.dimension
            dimension_mismatch = bool(dimension and dimension != config.dimension)
            details["dimension_matches"] = not dimension_mismatch
            return RuntimeConfigCheckResponse(
                component="embedding",
                status="warning" if dimension_mismatch else "ok",
                message=(
                    f"Embedding endpoint works, but returned dimension {dimension}; update the configured dimension before pgvector migration."
                    if dimension_mismatch
                    else "Embedding endpoint and model are available."
                ),
                details=details,
            )
        except Exception as exc:
            return RuntimeConfigCheckResponse(
                component="embedding",
                status="failed",
                message="Embedding probe failed.",
                details={
                    "provider": config.provider,
                    "model": config.model,
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                },
            )
    @app.post("/runtime-config/reranker:check", response_model=RuntimeConfigCheckResponse)
    def check_runtime_reranker(request: RerankerConfigCheckRequest) -> RuntimeConfigCheckResponse:
        config = request.reranker
        if config.provider == "disabled":
            return RuntimeConfigCheckResponse(
                component="reranker",
                status="warning",
                message="Cross-encoder reranking is disabled; deterministic metadata reranking remains active.",
                details={"provider": "disabled"},
            )
        environment = active_system_config_store.effective_environment()
        if request.reranker_api_key and config.auth_env:
            environment[config.auth_env] = request.reranker_api_key
        try:
            reranker = reranker_from_config(config, environ=environment)
            if reranker is None:
                raise RuntimeError("reranker provider was not created")
            scores = reranker.rerank(
                "NetSec Agent reranker connectivity probe",
                (
                    "NetSec Agent performs security knowledge retrieval.",
                    "Unrelated cooking recipe.",
                ),
            )
            return RuntimeConfigCheckResponse(
                component="reranker",
                status="ok",
                message="Cross-encoder reranker endpoint and model are available.",
                details={
                    "provider": config.provider,
                    "model": config.model,
                    "scores": list(scores),
                },
            )
        except Exception as exc:
            return RuntimeConfigCheckResponse(
                component="reranker",
                status="failed",
                message="Reranker probe failed.",
                details={
                    "provider": config.provider,
                    "model": config.model,
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                },
            )
    @app.post("/runtime-config/search-index:check", response_model=RuntimeConfigCheckResponse)
    def check_runtime_search_index(request: SearchIndexConfigCheckRequest) -> RuntimeConfigCheckResponse:
        config = request.search_index
        if config.provider == "disabled":
            return RuntimeConfigCheckResponse(
                component="search_index",
                status="warning",
                message="Production search index is disabled; SQL hybrid retrieval remains active.",
                details={"provider": "disabled"},
            )
        password = request.search_index_password or active_system_config_store.effective_environment().get(
            config.password_env
        )
        probe = OpenSearchKnowledgeIndex(
            provider=config.provider,
            base_url=config.base_url,
            index_name=config.index_name,
            username=config.username,
            password=password,
            verify_tls=config.verify_tls,
            timeout_seconds=config.timeout_seconds,
        ).probe()
        return RuntimeConfigCheckResponse(
            component="search_index",
            status=probe.status,
            message=probe.message,
            details=probe.details,
        )
    @app.post("/runtime-config/knowledge-graph:check", response_model=RuntimeConfigCheckResponse)
    def check_runtime_knowledge_graph(request: KnowledgeGraphConfigCheckRequest) -> RuntimeConfigCheckResponse:
        config = request.knowledge_graph
        if config.provider == "sql":
            schema = active_knowledge_sql_store.schema_status() if active_knowledge_sql_store is not None else {}
            graph_ready = bool(schema.get("knowledge_graph_ready"))
            return RuntimeConfigCheckResponse(
                component="knowledge_graph",
                status="ok" if graph_ready else "warning",
                message=(
                    "SQL knowledge graph is available."
                    if graph_ready
                    else "SQL knowledge graph is pending database initialization."
                ),
                details={"provider": "sql", "knowledge_graph": schema.get("knowledge_graph", {})},
            )
        password = request.knowledge_graph_password or active_system_config_store.effective_environment().get(
            config.password_env
        )
        probe = Neo4jKnowledgeGraph(
            uri=config.uri,
            database=config.database,
            username=config.username,
            password=password,
            encrypted=config.encrypted,
            timeout_seconds=config.timeout_seconds,
        ).probe()
        return RuntimeConfigCheckResponse(
            component="knowledge_graph",
            status=probe.status,
            message=probe.message,
            details=probe.details,
        )
    @app.post("/runtime-config/object-storage:check", response_model=RuntimeConfigCheckResponse)
    def check_runtime_object_storage(
        request: KnowledgeObjectStorageConfigCheckRequest,
    ) -> RuntimeConfigCheckResponse:
        config = request.object_storage
        try:
            if config.provider == "s3":
                environment = active_system_config_store.effective_environment()
                store = S3KnowledgeObjectStore(
                    bucket=config.bucket,
                    prefix=config.prefix,
                    endpoint_url=config.endpoint_url,
                    region_name=config.region_name,
                    access_key_id=request.access_key or environment.get(config.access_key_env),
                    secret_access_key=request.secret_key or environment.get(config.secret_key_env),
                    secure=config.secure,
                )
            else:
                root = Path(config.local_path).expanduser()
                if not root.is_absolute():
                    root = discover_project_root(Path(__file__)) / root
                store = LocalContentAddressedObjectStore(root)
            probe_payload = b"netsec-knowledge-object-store-probe-v1"
            reference = store.put_bytes(probe_payload, content_type="application/octet-stream", namespace="probes")
            if store.read_bytes(reference.uri) != probe_payload:
                raise RuntimeError("object storage read-after-write verification failed")
            return RuntimeConfigCheckResponse(
                component="object_storage",
                status="ok",
                message="Knowledge object storage passed content-addressed read/write verification.",
                details={
                    "provider": config.provider,
                    "uri": reference.uri,
                    "sha256": reference.sha256,
                    "byte_size": reference.byte_size,
                },
            )
        except Exception as exc:
            return RuntimeConfigCheckResponse(
                component="object_storage",
                status="failed",
                message="Knowledge object storage probe failed.",
                details={
                    "provider": config.provider,
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                },
            )
