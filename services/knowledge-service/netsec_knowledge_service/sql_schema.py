from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Float,
    Integer,
    MetaData,
    PrimaryKeyConstraint,
    String,
    Table,
    Text,
    create_engine,
    inspect,
    func,
    select,
    text,
    update,
)
from sqlalchemy.engine import Engine

KNOWLEDGE_SQL_SCHEMA_VERSION = "netsec-knowledge/6"

knowledge_sql_metadata = MetaData()

knowledge_metadata = Table(
    "netsec_knowledge_metadata",
    knowledge_sql_metadata,
    Column("key", String(128), primary_key=True),
    Column("value", String(512), nullable=False),
)

knowledge_sources = Table(
    "netsec_knowledge_sources",
    knowledge_sql_metadata,
    Column("source_id", String(160), nullable=False),
    Column("version", String(96), nullable=False),
    Column("status", String(64), nullable=False),
    Column("source_type", String(64), nullable=False),
    Column("trust_level", String(64), nullable=False),
    Column("uri", Text, nullable=True),
    Column("retrieved_at", DateTime(timezone=True), nullable=True),
    Column("ttl_seconds", Integer, nullable=True),
    Column("content_sha256", String(64), nullable=False),
    Column("source_json", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("source_id", "version"),
)

knowledge_chunks = Table(
    "netsec_knowledge_chunks",
    knowledge_sql_metadata,
    Column("source_id", String(160), nullable=False),
    Column("version", String(96), nullable=False),
    Column("chunk_id", String(220), nullable=False),
    Column("ordinal", Integer, nullable=False),
    Column("title", Text, nullable=False),
    Column("text", Text, nullable=False),
    Column("text_sha256", String(64), nullable=False),
    Column("chunk_json", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("source_id", "version", "chunk_id"),
)

knowledge_embeddings = Table(
    "netsec_knowledge_embeddings",
    knowledge_sql_metadata,
    Column("source_id", String(160), nullable=False),
    Column("version", String(96), nullable=False),
    Column("chunk_id", String(220), nullable=False),
    Column("provider", String(96), nullable=False),
    Column("model", String(160), nullable=False),
    Column("dimension", Integer, nullable=False),
    Column("content_sha256", String(64), nullable=False),
    Column("text_sha256", String(64), nullable=False),
    Column("embedding_input_sha256", String(64), nullable=True),
    Column("embedding_json", JSON, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("source_id", "version", "chunk_id", "provider", "model"),
)

knowledge_index_runs = Table(
    "netsec_knowledge_index_runs",
    knowledge_sql_metadata,
    Column("index_id", String(160), primary_key=True),
    Column("backend", String(96), nullable=False),
    Column("embedding_provider", String(96), nullable=True),
    Column("embedding_model", String(160), nullable=True),
    Column("source_count", Integer, nullable=False),
    Column("chunk_count", Integer, nullable=False),
    Column("embedding_count", Integer, nullable=False),
    Column("metadata_json", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

knowledge_documents = Table(
    "netsec_knowledge_documents",
    knowledge_sql_metadata,
    Column("document_id", String(160), primary_key=True),
    Column("source_id", String(160), nullable=False, unique=True),
    Column("title", Text, nullable=False),
    Column("status", String(64), nullable=False),
    Column("active_version", Integer, nullable=True),
    Column("latest_version", Integer, nullable=False),
    Column("source_type", String(64), nullable=False),
    Column("trust_level", String(64), nullable=False),
    Column("tags_json", JSON, nullable=False),
    Column("metadata_json", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)

knowledge_document_versions = Table(
    "netsec_knowledge_document_versions",
    knowledge_sql_metadata,
    Column("document_id", String(160), nullable=False),
    Column("version", Integer, nullable=False),
    Column("status", String(64), nullable=False),
    Column("index_status", String(64), nullable=False),
    Column("original_filename", Text, nullable=False),
    Column("content_type", String(256), nullable=False),
    Column("byte_size", Integer, nullable=False),
    Column("object_uri", Text, nullable=False),
    Column("object_sha256", String(64), nullable=False),
    Column("source_id", String(160), nullable=True),
    Column("source_version", String(96), nullable=True),
    Column("extracted_markdown_path", Text, nullable=True),
    Column("extracted_markdown_uri", Text, nullable=True),
    Column("extracted_text_sha256", String(64), nullable=True),
    Column("parser", String(96), nullable=True),
    Column("parser_version", String(96), nullable=True),
    Column("page_count", Integer, nullable=False),
    Column("chunk_count", Integer, nullable=False),
    Column("warnings_json", JSON, nullable=False),
    Column("replication_json", JSON, nullable=False),
    Column("error_message", Text, nullable=True),
    Column("metadata_json", JSON, nullable=False),
    Column("published_at", DateTime(timezone=True), nullable=True),
    Column("superseded_at", DateTime(timezone=True), nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("document_id", "version"),
)

knowledge_ingestion_jobs = Table(
    "netsec_knowledge_ingestion_jobs",
    knowledge_sql_metadata,
    Column("job_id", String(160), primary_key=True),
    Column("document_id", String(160), nullable=False),
    Column("version", Integer, nullable=False),
    Column("stage", String(64), nullable=False),
    Column("status", String(64), nullable=False),
    Column("attempts", Integer, nullable=False),
    Column("error_type", String(160), nullable=True),
    Column("error_message", Text, nullable=True),
    Column("metadata_json", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    Column("completed_at", DateTime(timezone=True), nullable=True),
)

knowledge_outbox = Table(
    "netsec_knowledge_outbox",
    knowledge_sql_metadata,
    Column("event_id", String(160), primary_key=True),
    Column("aggregate_type", String(96), nullable=False),
    Column("aggregate_id", String(160), nullable=False),
    Column("event_type", String(160), nullable=False),
    Column("payload_json", JSON, nullable=False),
    Column("status", String(64), nullable=False),
    Column("attempts", Integer, nullable=False),
    Column("available_at", DateTime(timezone=True), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("processed_at", DateTime(timezone=True), nullable=True),
    Column("last_error", Text, nullable=True),
)

# SQL graph tables preserve portable provenance and local fallback. Neo4j is a
# generation-matched, rebuildable production projection of the same records.
knowledge_graph_entities = Table(
    "netsec_knowledge_graph_entities",
    knowledge_sql_metadata,
    Column("entity_id", String(160), primary_key=True),
    Column("entity_type", String(64), nullable=False),
    Column("name", String(256), nullable=False),
    Column("aliases_json", JSON, nullable=False),
    Column("metadata_json", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)

knowledge_graph_mentions = Table(
    "netsec_knowledge_graph_mentions",
    knowledge_sql_metadata,
    Column("source_id", String(160), nullable=False),
    Column("version", String(96), nullable=False),
    Column("chunk_id", String(220), nullable=False),
    Column("entity_id", String(160), nullable=False),
    Column("provenance", String(64), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("source_id", "version", "chunk_id", "entity_id"),
)

knowledge_graph_relations = Table(
    "netsec_knowledge_graph_relations",
    knowledge_sql_metadata,
    Column("relation_id", String(160), primary_key=True),
    Column("source_id", String(160), nullable=False),
    Column("version", String(96), nullable=False),
    Column("chunk_id", String(220), nullable=True),
    Column("subject_entity_id", String(160), nullable=False),
    Column("predicate", String(96), nullable=False),
    Column("object_entity_id", String(160), nullable=False),
    Column("confidence", Float, nullable=False),
    Column("provenance_json", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

# LLM extraction is stored as an auditable candidate lane. Only records with
# status=confirmed are merged into the published graph tables above.
knowledge_graph_candidates = Table(
    "netsec_knowledge_graph_candidates",
    knowledge_sql_metadata,
    Column("candidate_id", String(160), primary_key=True),
    Column("source_id", String(160), nullable=False),
    Column("version", String(96), nullable=False),
    Column("chunk_id", String(220), nullable=False),
    Column("candidate_kind", String(32), nullable=False),
    Column("status", String(32), nullable=False),
    Column("confidence", Float, nullable=False),
    Column("model", String(200), nullable=False),
    Column("prompt_version", String(160), nullable=False),
    Column("ontology_version", String(160), nullable=False),
    Column("payload_json", JSON, nullable=False),
    Column("validation_errors_json", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)

knowledge_retrieval_evaluations = Table(
    "netsec_knowledge_retrieval_evaluations",
    knowledge_sql_metadata,
    Column("evaluation_id", String(160), primary_key=True),
    Column("dataset_id", String(160), nullable=False),
    Column("query_count", Integer, nullable=False),
    Column("result_json", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)


def initialize_knowledge_schema(engine_or_url: Engine | str) -> Engine:
    engine = create_engine(engine_or_url, future=True) if isinstance(engine_or_url, str) else engine_or_url
    knowledge_sql_metadata.create_all(engine)
    _ensure_embedding_input_hash_column(engine)
    with engine.begin() as conn:
        current_version = conn.execute(
            select(knowledge_metadata.c.value).where(knowledge_metadata.c.key == "schema_version")
        ).scalar_one_or_none()
        if current_version is None:
            conn.execute(knowledge_metadata.insert().values(key="schema_version", value=KNOWLEDGE_SQL_SCHEMA_VERSION))
        elif current_version in {
            "netsec-knowledge/1",
            "netsec-knowledge/2",
            "netsec-knowledge/3",
            "netsec-knowledge/4",
            "netsec-knowledge/5",
        }:
            # create_all above is idempotent. v2 added graph projection tables;
            # v3 added document/version ingestion and outbox lifecycle tables;
            # v4 adds the graph-candidate audit lane; v5 adds persisted
            # offline retrieval evaluation records; v6 adds an exact
            # embedding-input fingerprint for safe resumable reuse.
            conn.execute(
                update(knowledge_metadata)
                .where(knowledge_metadata.c.key == "schema_version")
                .values(value=KNOWLEDGE_SQL_SCHEMA_VERSION)
            )
        elif current_version != KNOWLEDGE_SQL_SCHEMA_VERSION:
            raise RuntimeError(
                f"unsupported knowledge schema version {current_version!r}; expected {KNOWLEDGE_SQL_SCHEMA_VERSION!r}"
            )
        conn.execute(
            update(knowledge_metadata)
            .where(knowledge_metadata.c.key == "last_initialized_at")
            .values(value=_utc_now().isoformat())
        )
        if conn.execute(
            select(knowledge_metadata.c.value).where(knowledge_metadata.c.key == "last_initialized_at")
        ).scalar_one_or_none() is None:
            conn.execute(
                knowledge_metadata.insert().values(key="last_initialized_at", value=_utc_now().isoformat())
            )
    return engine


def _ensure_embedding_input_hash_column(engine: Engine) -> None:
    """Add the resumable embedding fingerprint to databases created before v6."""

    dialect = engine.dialect.name.lower()
    if dialect == "postgresql":
        columns, _indexes = _postgresql_embedding_schema_state(engine)
        present = "embedding_input_sha256" in columns
    else:
        present = "embedding_input_sha256" in {
            str(column["name"])
            for column in inspect(engine).get_columns(knowledge_embeddings.name)
        }
    if present:
        return
    with engine.begin() as conn:
        conn.execute(
            text(
                f"ALTER TABLE {knowledge_embeddings.name} "
                "ADD COLUMN embedding_input_sha256 VARCHAR(64)"
            )
        )


def knowledge_schema_status(engine: Engine) -> dict[str, Any]:
    inspector = inspect(engine)
    dialect = engine.dialect.name.lower()
    table_names = sorted(name for name in inspector.get_table_names() if name.startswith("netsec_knowledge_"))
    schema_version = ""
    if "netsec_knowledge_metadata" in table_names:
        with engine.begin() as conn:
            schema_version = str(
                conn.execute(
                    select(knowledge_metadata.c.value).where(knowledge_metadata.c.key == "schema_version")
                ).scalar_one_or_none()
                or ""
            )
    embedding_table_exists = knowledge_embeddings.name in table_names
    embedding_columns: dict[str, str] = {}
    index_names: set[str] = set()
    if embedding_table_exists and dialect == "postgresql":
        # Do not reflect this table through SQLAlchemy.  A stock SQLAlchemy
        # installation does not know pgvector's ``vector`` type and emits a
        # misleading SAWarning even though the migration succeeded.
        embedding_columns, index_names = _postgresql_embedding_schema_state(engine)
    elif embedding_table_exists:
        embedding_columns = {
            str(column["name"]): str(column["type"])
            for column in inspector.get_columns(knowledge_embeddings.name)
        }
        index_names = {str(item.get("name") or "") for item in inspector.get_indexes(knowledge_embeddings.name)}
    pgvector_available = False
    pgvector_version: str | None = None
    if dialect == "postgresql":
        with engine.connect() as conn:
            extension_version = conn.execute(
                text("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
            ).scalar_one_or_none()
            pgvector_available = bool(extension_version)
            pgvector_version = str(extension_version) if extension_version else None
    vector_column_available = "embedding_vector" in embedding_columns
    hnsw_index_available = "ix_netsec_knowledge_embeddings_vector_hnsw" in index_names
    ivfflat_index_available = "ix_netsec_knowledge_embeddings_vector_ivfflat" in index_names
    ann_index_available = hnsw_index_available or ivfflat_index_available
    vector_index_config: dict[str, Any] = {}
    if "netsec_knowledge_metadata" in table_names:
        with engine.connect() as conn:
            raw_vector_config = conn.execute(
                select(knowledge_metadata.c.value).where(knowledge_metadata.c.key == "vector_index_config")
            ).scalar_one_or_none()
        if raw_vector_config:
            try:
                vector_index_config = dict(json.loads(str(raw_vector_config)))
            except (TypeError, ValueError, json.JSONDecodeError):
                vector_index_config = {}
    graph_tables = {
        knowledge_graph_entities.name,
        knowledge_graph_mentions.name,
        knowledge_graph_relations.name,
    }
    graph_ready = graph_tables.issubset(set(table_names))
    graph_stats = {"entity_count": 0, "mention_count": 0, "relation_count": 0, "candidate_count": 0}
    if graph_ready:
        with engine.connect() as conn:
            graph_stats = {
                "entity_count": int(conn.execute(select(func.count()).select_from(knowledge_graph_entities)).scalar_one()),
                "mention_count": int(conn.execute(select(func.count()).select_from(knowledge_graph_mentions)).scalar_one()),
                "relation_count": int(conn.execute(select(func.count()).select_from(knowledge_graph_relations)).scalar_one()),
                "candidate_count": int(conn.execute(select(func.count()).select_from(knowledge_graph_candidates)).scalar_one()),
            }
    return {
        "schema_version": schema_version,
        "tables": table_names,
        "database_dialect": dialect,
        "pgvector_required": dialect == "postgresql",
        "pgvector_available": pgvector_available,
        "pgvector_version": pgvector_version,
        "pgvector_extension_sql": PGVECTOR_EXTENSION_SQL,
        "embedding_table": knowledge_embeddings.name,
        "embedding_columns": embedding_columns,
        "vector_column_available": vector_column_available,
        "ann_index_available": ann_index_available,
        "ann_algorithm": (
            "hnsw" if hnsw_index_available else "ivfflat" if ivfflat_index_available else "exact"
        ),
        "vector_index_config": vector_index_config,
        "retrieval_backend": (
            "pgvector_ann"
            if vector_column_available and ann_index_available
            else "pgvector_exact"
            if dialect == "postgresql" and vector_column_available
            else "python_json_cosine"
        ),
        "knowledge_graph_ready": graph_ready,
        "knowledge_graph": graph_stats,
    }


def _postgresql_embedding_schema_state(engine: Engine) -> tuple[dict[str, str], set[str]]:
    """Read pgvector column/index state from PostgreSQL catalogs without type reflection."""

    with engine.connect() as conn:
        column_rows = conn.execute(
            text(
                "SELECT column_name, "
                "CASE WHEN data_type = 'USER-DEFINED' THEN udt_name ELSE data_type END AS column_type "
                "FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = :table_name "
                "ORDER BY ordinal_position"
            ),
            {"table_name": knowledge_embeddings.name},
        ).mappings()
        index_rows = conn.execute(
            text(
                "SELECT indexname FROM pg_indexes "
                "WHERE schemaname = current_schema() AND tablename = :table_name"
            ),
            {"table_name": knowledge_embeddings.name},
        ).mappings()
        columns = {
            str(row["column_name"]): str(row["column_type"])
            for row in column_rows
        }
        indexes = {str(row["indexname"]) for row in index_rows}
    return columns, indexes


PGVECTOR_EXTENSION_SQL = "CREATE EXTENSION IF NOT EXISTS vector;"


def pgvector_embedding_column_sql(*, dimension: int, column_name: str = "embedding_vector") -> str:
    if dimension <= 0:
        raise ValueError("pgvector dimension must be positive")
    safe_column = "".join(char for char in column_name if char.isalnum() or char == "_")
    if not safe_column:
        raise ValueError("pgvector column_name must contain at least one safe identifier character")
    return (
        f"ALTER TABLE {knowledge_embeddings.name} "
        f"ADD COLUMN IF NOT EXISTS {safe_column} vector({int(dimension)});"
    )


def migrate_pgvector_schema(
    engine: Engine,
    *,
    dimension: int,
    create_extension: bool = True,
    create_ann_index: bool = True,
    algorithm: str = "hnsw",
    hnsw_m: int = 16,
    hnsw_ef_construction: int = 64,
    hnsw_ef_search: int = 100,
    ivfflat_lists: int = 100,
    ivfflat_probes: int = 10,
) -> dict[str, Any]:
    """Create the production pgvector storage path without affecting SQLite.

    The migration is idempotent and deliberately explicit: operators can test
    credentials first, then invoke this migration from Web settings.  Existing
    JSON embeddings remain as a portable fallback and audit representation.
    """

    if engine.dialect.name.lower() != "postgresql":
        raise ValueError("pgvector migration requires PostgreSQL")
    initialize_knowledge_schema(engine)
    statements: list[str] = []
    with engine.begin() as conn:
        if create_extension:
            conn.execute(text(PGVECTOR_EXTENSION_SQL))
            statements.append("create_extension")
        extension = conn.execute(
            text("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
        ).scalar_one_or_none()
        if not extension:
            raise RuntimeError("PostgreSQL vector extension is not installed or cannot be enabled")
        conn.execute(text(pgvector_embedding_column_sql(dimension=dimension)))
        statements.append("create_vector_column")
        normalized_algorithm = str(algorithm or "hnsw").strip().lower()
        if normalized_algorithm not in {"hnsw", "ivfflat", "exact"}:
            raise ValueError(f"unsupported pgvector ANN algorithm {algorithm!r}")
        if create_ann_index and normalized_algorithm != "exact":
            if dimension > 2000:
                raise ValueError("pgvector vector ANN indexes support at most 2000 vector dimensions")
            if normalized_algorithm == "hnsw":
                conn.execute(text("DROP INDEX IF EXISTS ix_netsec_knowledge_embeddings_vector_ivfflat"))
                conn.execute(
                    text(
                        "CREATE INDEX IF NOT EXISTS ix_netsec_knowledge_embeddings_vector_hnsw "
                        "ON netsec_knowledge_embeddings USING hnsw (embedding_vector vector_cosine_ops) "
                        f"WITH (m = {int(hnsw_m)}, ef_construction = {int(hnsw_ef_construction)}) "
                        "WHERE embedding_vector IS NOT NULL"
                    )
                )
                statements.append("create_hnsw_index")
            else:
                conn.execute(text("DROP INDEX IF EXISTS ix_netsec_knowledge_embeddings_vector_hnsw"))
                conn.execute(
                    text(
                        "CREATE INDEX IF NOT EXISTS ix_netsec_knowledge_embeddings_vector_ivfflat "
                        "ON netsec_knowledge_embeddings USING ivfflat (embedding_vector vector_cosine_ops) "
                        f"WITH (lists = {int(ivfflat_lists)}) WHERE embedding_vector IS NOT NULL"
                    )
                )
                statements.append("create_ivfflat_index")
        else:
            conn.execute(text("DROP INDEX IF EXISTS ix_netsec_knowledge_embeddings_vector_hnsw"))
            conn.execute(text("DROP INDEX IF EXISTS ix_netsec_knowledge_embeddings_vector_ivfflat"))
            statements.append("use_exact_vector_scan")
        vector_config = {
            "algorithm": normalized_algorithm if create_ann_index else "exact",
            "distance": "cosine",
            "dimension": int(dimension),
            "hnsw_m": int(hnsw_m),
            "hnsw_ef_construction": int(hnsw_ef_construction),
            "hnsw_ef_search": int(hnsw_ef_search),
            "ivfflat_lists": int(ivfflat_lists),
            "ivfflat_probes": int(ivfflat_probes),
        }
        serialized = json.dumps(vector_config, sort_keys=True)
        existing = conn.execute(
            select(knowledge_metadata.c.value).where(knowledge_metadata.c.key == "vector_index_config")
        ).scalar_one_or_none()
        if existing is None:
            conn.execute(knowledge_metadata.insert().values(key="vector_index_config", value=serialized))
        else:
            conn.execute(
                update(knowledge_metadata)
                .where(knowledge_metadata.c.key == "vector_index_config")
                .values(value=serialized)
            )
    return {**knowledge_schema_status(engine), "migration_steps": statements, "dimension": dimension}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)
