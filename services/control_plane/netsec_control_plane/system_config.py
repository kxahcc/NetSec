from __future__ import annotations

import json
import os
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.engine import URL
import yaml

from netsec_knowledge_service import KnowledgeEmbeddingConfig, KnowledgeRerankerConfig
from netsec_runtime_v3_contracts import discover_project_root


SYSTEM_CONFIG_SCHEMA_VERSION = "netsec.system_config/1"


class DatabaseConfigDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    backend: Literal["memory", "sqlite", "postgresql"] = "sqlite"
    sqlite_path: str = "runtime/state/netsec-runtime-v3.sqlite3"
    host: str = "127.0.0.1"
    port: int = Field(default=5432, ge=1, le=65535)
    database: str = "netsec"
    username: str = "netsec"
    password_env: str = "NETSEC_DATABASE_PASSWORD"
    sslmode: str = "prefer"


class VectorIndexConfigDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    algorithm: Literal["hnsw", "ivfflat", "exact"] = "hnsw"
    distance: Literal["cosine"] = "cosine"
    hnsw_m: int = Field(default=16, ge=4, le=64)
    hnsw_ef_construction: int = Field(default=64, ge=16, le=512)
    hnsw_ef_search: int = Field(default=100, ge=1, le=1000)
    ivfflat_lists: int = Field(default=100, ge=1, le=65536)
    ivfflat_probes: int = Field(default=10, ge=1, le=65536)


class EmbeddingConfigDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: Literal["disabled", "hash", "ollama", "openai_compatible"] = "disabled"
    model: str = "bge-m3"
    base_url: str = "http://127.0.0.1:11434"
    api_path: str | None = None
    auth_env: str | None = None
    dimension: int = Field(default=1024, ge=8, le=8192)
    batch_size: int = Field(default=8, ge=1, le=256)
    timeout_seconds: float = Field(default=180.0, ge=1.0, le=300.0)
    max_retries: int = Field(default=2, ge=0, le=5)
    normalize: bool = True

    def to_runtime_config(self) -> KnowledgeEmbeddingConfig:
        return KnowledgeEmbeddingConfig(**self.model_dump(mode="python"))


class SearchIndexConfigDocument(BaseModel):
    """Production lexical/vector index configuration.

    OpenSearch/Elasticsearch are optional external lexical replicas. The local
    SQLite/SQL BM25 index is the primary low-cost retrieval path.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: Literal["disabled", "opensearch", "elasticsearch"] = "disabled"
    base_url: str = "http://127.0.0.1:9200"
    index_name: str = "netsec-knowledge-v1"
    username: str | None = None
    password_env: str = "NETSEC_SEARCH_INDEX_PASSWORD"
    verify_tls: bool = True
    timeout_seconds: float = Field(default=10.0, ge=1.0, le=120.0)


class KnowledgeRetrievalConfigDocument(BaseModel):
    """Runtime V3 knowledge retrieval policy.

    ``bm25`` is the low-cost local default: SQLite/SQL BM25 and metadata
    retrieval without embedding or reranker calls. ``hybrid`` explicitly opts
    into configured semantic/vector/external-index and reranker lanes.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    strategy: Literal["bm25", "hybrid"] = "bm25"
    graph_expansion_enabled: bool = True


class KnowledgeGraphConfigDocument(BaseModel):
    """Graph expansion configuration; SQL remains the portable local implementation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: Literal["sql", "neo4j"] = "sql"
    uri: str = "bolt://127.0.0.1:7687"
    database: str = "neo4j"
    username: str = "neo4j"
    password_env: str = "NETSEC_NEO4J_PASSWORD"
    encrypted: bool = False
    timeout_seconds: float = Field(default=10.0, ge=1.0, le=120.0)


class KnowledgeObjectStorageConfigDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: Literal["local", "s3"] = "local"
    local_path: str = "knowledge/objects"
    endpoint_url: str | None = None
    bucket: str = "netsec"
    prefix: str = "knowledge/objects"
    region_name: str | None = None
    access_key_env: str = "NETSEC_OBJECT_STORAGE_ACCESS_KEY"
    secret_key_env: str = "NETSEC_OBJECT_STORAGE_SECRET_KEY"
    secure: bool = True


class SystemConfigDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.system_config/1"] = SYSTEM_CONFIG_SCHEMA_VERSION
    database: DatabaseConfigDocument = Field(default_factory=DatabaseConfigDocument)
    embedding: EmbeddingConfigDocument = Field(default_factory=EmbeddingConfigDocument)
    vector_index: VectorIndexConfigDocument = Field(default_factory=VectorIndexConfigDocument)
    reranker: KnowledgeRerankerConfig = Field(default_factory=KnowledgeRerankerConfig)
    search_index: SearchIndexConfigDocument = Field(default_factory=SearchIndexConfigDocument)
    retrieval: KnowledgeRetrievalConfigDocument = Field(
        default_factory=KnowledgeRetrievalConfigDocument
    )
    knowledge_graph: KnowledgeGraphConfigDocument = Field(default_factory=KnowledgeGraphConfigDocument)
    object_storage: KnowledgeObjectStorageConfigDocument = Field(default_factory=KnowledgeObjectStorageConfigDocument)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_by: str = "system"


class SystemConfigUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    database: DatabaseConfigDocument
    embedding: EmbeddingConfigDocument
    vector_index: VectorIndexConfigDocument | None = None
    reranker: KnowledgeRerankerConfig | None = None
    search_index: SearchIndexConfigDocument | None = None
    retrieval: KnowledgeRetrievalConfigDocument | None = None
    knowledge_graph: KnowledgeGraphConfigDocument | None = None
    object_storage: KnowledgeObjectStorageConfigDocument | None = None
    database_password: str | None = Field(default=None, repr=False)
    clear_database_password: bool = False
    embedding_api_key: str | None = Field(default=None, repr=False)
    clear_embedding_api_key: bool = False
    reranker_api_key: str | None = Field(default=None, repr=False)
    clear_reranker_api_key: bool = False
    search_index_password: str | None = Field(default=None, repr=False)
    clear_search_index_password: bool = False
    knowledge_graph_password: str | None = Field(default=None, repr=False)
    clear_knowledge_graph_password: bool = False
    object_storage_access_key: str | None = Field(default=None, repr=False)
    clear_object_storage_access_key: bool = False
    object_storage_secret_key: str | None = Field(default=None, repr=False)
    clear_object_storage_secret_key: bool = False
    actor_id: str = Field(default="operator", min_length=1, max_length=120)


class RuntimeConfigMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.runtime_config_mutation/1"] = "netsec.runtime_config_mutation/1"
    saved: dict[str, Any]
    restart_required: bool
    reindex_required: bool
    migration_required: bool
    changed_sections: tuple[str, ...]


class RuntimeConfigCheckResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.runtime_config_check/1"] = "netsec.runtime_config_check/1"
    component: Literal["database", "embedding", "vector_index", "reranker", "search_index", "knowledge_graph", "object_storage"]
    status: Literal["ok", "warning", "failed"]
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class DatabaseConfigCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    database: DatabaseConfigDocument
    database_password: str | None = Field(default=None, repr=False)
    check_pgvector: bool = True


class DatabaseMigrationRequest(DatabaseConfigCheckRequest):
    embedding_dimension: int = Field(default=1024, ge=8, le=8192)
    create_pgvector_extension: bool = True
    create_ann_index: bool = True
    vector_index: VectorIndexConfigDocument = Field(default_factory=VectorIndexConfigDocument)


class EmbeddingConfigCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    embedding: EmbeddingConfigDocument
    embedding_api_key: str | None = Field(default=None, repr=False)


class RerankerConfigCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    reranker: KnowledgeRerankerConfig
    reranker_api_key: str | None = Field(default=None, repr=False)


class SearchIndexConfigCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    search_index: SearchIndexConfigDocument
    search_index_password: str | None = Field(default=None, repr=False)


class KnowledgeGraphConfigCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    knowledge_graph: KnowledgeGraphConfigDocument
    knowledge_graph_password: str | None = Field(default=None, repr=False)


class KnowledgeObjectStorageConfigCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    object_storage: KnowledgeObjectStorageConfigDocument
    access_key: str | None = Field(default=None, repr=False)
    secret_key: str | None = Field(default=None, repr=False)


class LocalSystemConfigStore:
    """Persist non-secret runtime settings and write-only secrets locally.

    The Web product writes this store; the control-plane launcher reads it on
    startup.  Database and embedding changes are intentionally restart-bound so
    open SQL engines and LangGraph checkpointers are never hot-swapped mid-run.
    """

    def __init__(
        self,
        *,
        config_path: Path | None = None,
        secret_path: Path | None = None,
        defaults_path: Path | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        repo_root = discover_project_root(Path(__file__))
        resolved_config_path = config_path or repo_root / "runtime" / "config" / "system.json"
        resolved_secret_path = secret_path or repo_root / "runtime" / "secrets" / "system.env"
        resolved_defaults_path = (
            defaults_path
            or repo_root / "configs" / "runtime-v3" / "control-plane.yaml"
        )
        self.config_path = (
            resolved_config_path
            if resolved_config_path.is_absolute()
            else repo_root / resolved_config_path
        )
        self.secret_path = (
            resolved_secret_path
            if resolved_secret_path.is_absolute()
            else repo_root / resolved_secret_path
        )
        self.defaults_path = (
            resolved_defaults_path
            if resolved_defaults_path.is_absolute()
            else repo_root / resolved_defaults_path
        )
        self.environ = environ

    def get_document(self) -> SystemConfigDocument:
        if not self.config_path.exists():
            return self._default_document()
        payload = json.loads(self.config_path.read_text(encoding="utf-8"))
        return SystemConfigDocument.model_validate(payload)

    def source(self) -> Literal["runtime_config", "runtime_defaults", "generated_defaults"]:
        if self.config_path.exists():
            return "runtime_config"
        if self.defaults_path.exists():
            return "runtime_defaults"
        return "generated_defaults"

    def update(self, request: SystemConfigUpdate) -> SystemConfigDocument:
        previous = self.get_document()
        document = SystemConfigDocument(
            database=request.database,
            embedding=request.embedding,
            vector_index=request.vector_index or previous.vector_index,
            reranker=request.reranker or previous.reranker,
            search_index=request.search_index or previous.search_index,
            retrieval=request.retrieval or previous.retrieval,
            knowledge_graph=request.knowledge_graph or previous.knowledge_graph,
            object_storage=request.object_storage or previous.object_storage,
            updated_by=request.actor_id,
        )
        secrets = self.secret_environment()
        if request.clear_database_password:
            secrets.pop(document.database.password_env, None)
        elif request.database_password:
            secrets[document.database.password_env] = request.database_password
        embedding_auth_env = document.embedding.auth_env
        if request.clear_embedding_api_key and embedding_auth_env:
            secrets.pop(embedding_auth_env, None)
        elif request.embedding_api_key:
            if not embedding_auth_env:
                raise ValueError("embedding.auth_env is required when embedding_api_key is provided")
            secrets[embedding_auth_env] = request.embedding_api_key
        reranker_auth_env = document.reranker.auth_env
        if request.clear_reranker_api_key and reranker_auth_env:
            secrets.pop(reranker_auth_env, None)
        elif request.reranker_api_key:
            if not reranker_auth_env:
                raise ValueError("reranker.auth_env is required when reranker_api_key is provided")
            secrets[reranker_auth_env] = request.reranker_api_key
        if request.clear_search_index_password:
            secrets.pop(document.search_index.password_env, None)
        elif request.search_index_password:
            secrets[document.search_index.password_env] = request.search_index_password
        if request.clear_knowledge_graph_password:
            secrets.pop(document.knowledge_graph.password_env, None)
        elif request.knowledge_graph_password:
            secrets[document.knowledge_graph.password_env] = request.knowledge_graph_password
        if request.clear_object_storage_access_key:
            secrets.pop(document.object_storage.access_key_env, None)
        elif request.object_storage_access_key:
            secrets[document.object_storage.access_key_env] = request.object_storage_access_key
        if request.clear_object_storage_secret_key:
            secrets.pop(document.object_storage.secret_key_env, None)
        elif request.object_storage_secret_key:
            secrets[document.object_storage.secret_key_env] = request.object_storage_secret_key
        # Write secrets first so a successfully published document never points
        # at credentials that were not durably persisted.
        self._write_secrets(secrets)
        try:
            self._write_json(document)
        except Exception:
            # Preserve the last valid non-secret document. Secret rotation is
            # deliberately not rolled back because doing so would require
            # retaining plaintext credentials in memory longer than necessary.
            self._write_json(previous)
            raise
        return document

    def effective_database_url(self, document: SystemConfigDocument | None = None) -> str | None:
        config = (document or self.get_document()).database
        return self.database_url_for(config)

    def database_url_for(
        self,
        config: DatabaseConfigDocument,
        *,
        password_override: str | None = None,
    ) -> str | None:
        if config.backend == "memory":
            return None
        if config.backend == "sqlite":
            path = Path(config.sqlite_path).expanduser()
            if not path.is_absolute():
                path = discover_project_root(Path(__file__)) / path
            path.parent.mkdir(parents=True, exist_ok=True)
            return f"sqlite:///{path.as_posix()}"
        password = password_override if password_override is not None else self.effective_environment().get(config.password_env)
        password = password or None
        return URL.create(
            drivername="postgresql+psycopg",
            username=config.username,
            password=password,
            host=config.host,
            port=config.port,
            database=config.database,
            query={"sslmode": config.sslmode} if config.sslmode else {},
        ).render_as_string(hide_password=False)

    def effective_embedding_config(self, document: SystemConfigDocument | None = None) -> KnowledgeEmbeddingConfig:
        return (document or self.get_document()).embedding.to_runtime_config()

    def embedding_environment(self) -> dict[str, str]:
        """Return the effective environment used by embedding providers.

        This is intentionally kept separate from model-provider credentials;
        callers may merge the two stores without exposing either through API
        responses.
        """

        return self.effective_environment()

    def effective_environment(self) -> dict[str, str]:
        env = dict(self.environ if self.environ is not None else os.environ)
        env.update(self.secret_environment())
        return env

    def safe_status(self, document: SystemConfigDocument | None = None) -> dict[str, object]:
        config = document or self.get_document()
        secrets = self.secret_environment()
        return {
            "schema_version": config.schema_version,
            "database": {
                **config.database.model_dump(mode="json"),
                "password_configured": bool(secrets.get(config.database.password_env)),
            },
            "embedding": {
                **config.embedding.model_dump(mode="json"),
                "api_key_configured": bool(config.embedding.auth_env and secrets.get(config.embedding.auth_env)),
            },
            "vector_index": config.vector_index.model_dump(mode="json"),
            "reranker": {
                **config.reranker.model_dump(mode="json"),
                "api_key_configured": bool(config.reranker.auth_env and secrets.get(config.reranker.auth_env)),
            },
            "retrieval": config.retrieval.model_dump(mode="json"),
            "search_index": {
                **config.search_index.model_dump(mode="json"),
                "password_configured": bool(secrets.get(config.search_index.password_env)),
            },
            "knowledge_graph": {
                **config.knowledge_graph.model_dump(mode="json"),
                "password_configured": bool(secrets.get(config.knowledge_graph.password_env)),
            },
            "object_storage": {
                **config.object_storage.model_dump(mode="json"),
                "access_key_configured": bool(secrets.get(config.object_storage.access_key_env)),
                "secret_key_configured": bool(secrets.get(config.object_storage.secret_key_env)),
            },
            "config_path": str(self.config_path),
            "secret_path": str(self.secret_path),
            "defaults_path": str(self.defaults_path),
            "source": self.source(),
            "updated_at": config.updated_at.isoformat(),
            "updated_by": config.updated_by,
        }

    def _default_document(self) -> SystemConfigDocument:
        if not self.defaults_path.exists():
            return SystemConfigDocument(updated_by="generated_defaults")
        try:
            raw = yaml.safe_load(self.defaults_path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            return SystemConfigDocument(updated_by="generated_defaults")
        defaults = raw.get("system_defaults") if isinstance(raw, dict) else None
        if not isinstance(defaults, dict):
            return SystemConfigDocument(updated_by="generated_defaults")
        return SystemConfigDocument.model_validate({**defaults, "updated_by": "runtime_defaults"})

    def secret_environment(self) -> dict[str, str]:
        if not self.secret_path.exists():
            return {}
        values: dict[str, str] = {}
        for raw_line in self.secret_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = _unquote(value.strip())
        return values

    def _write_json(self, document: SystemConfigDocument) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.config_path.with_suffix(self.config_path.suffix + ".tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        temporary.replace(self.config_path)

    def _write_secrets(self, values: Mapping[str, str]) -> None:
        self.secret_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.secret_path.with_suffix(self.secret_path.suffix + ".tmp")
        content = "".join(f"{key}={json.dumps(value, ensure_ascii=False)}\n" for key, value in sorted(values.items()))
        temporary.write_text(content, encoding="utf-8")
        temporary.replace(self.secret_path)


def _unquote(value: str) -> str:
    try:
        decoded = json.loads(value)
    except json.JSONDecodeError:
        return value
    return str(decoded) if isinstance(decoded, str) else value
