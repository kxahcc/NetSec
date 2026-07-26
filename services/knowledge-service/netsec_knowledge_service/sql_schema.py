from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Integer,
    MetaData,
    PrimaryKeyConstraint,
    String,
    Table,
    Text,
    create_engine,
    inspect,
    select,
    text,
    update,
)
from sqlalchemy.engine import Engine

KNOWLEDGE_SQL_SCHEMA_VERSION = "netsec-knowledge/1"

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


def initialize_knowledge_schema(engine_or_url: Engine | str) -> Engine:
    engine = create_engine(engine_or_url, future=True) if isinstance(engine_or_url, str) else engine_or_url
    knowledge_sql_metadata.create_all(engine)
    with engine.begin() as conn:
        current_version = conn.execute(
            select(knowledge_metadata.c.value).where(knowledge_metadata.c.key == "schema_version")
        ).scalar_one_or_none()
        if current_version is None:
            conn.execute(knowledge_metadata.insert().values(key="schema_version", value=KNOWLEDGE_SQL_SCHEMA_VERSION))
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
    embedding_columns = (
        {str(column["name"]): str(column["type"]) for column in inspector.get_columns(knowledge_embeddings.name)}
        if knowledge_embeddings.name in table_names
        else {}
    )
    pgvector_available = False
    pgvector_version: str | None = None
    if dialect == "postgresql":
        with engine.connect() as conn:
            extension_version = conn.execute(text("SELECT extversion FROM pg_extension WHERE extname = 'vector'" )).scalar_one_or_none()
            pgvector_available = bool(extension_version)
            pgvector_version = str(extension_version) if extension_version else None
    vector_column_available = "embedding_vector" in embedding_columns
    index_names = (
        {str(item.get("name") or "") for item in inspector.get_indexes(knowledge_embeddings.name)}
        if knowledge_embeddings.name in table_names
        else set()
    )
    ann_index_available = "ix_netsec_knowledge_embeddings_vector_hnsw" in index_names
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
        "retrieval_backend": "pgvector_ann" if vector_column_available and ann_index_available else "python_json_cosine",
    }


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
        if create_ann_index:
            if dimension > 2000:
                raise ValueError("pgvector HNSW vector index supports at most 2000 dimensions")
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_netsec_knowledge_embeddings_vector_hnsw "
                    "ON netsec_knowledge_embeddings USING hnsw (embedding_vector vector_cosine_ops) "
                    "WHERE embedding_vector IS NOT NULL"
                )
            )
            statements.append("create_hnsw_index")
    return {**knowledge_schema_status(engine), "migration_steps": statements, "dimension": dimension}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)
