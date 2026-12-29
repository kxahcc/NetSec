"""Versioned schema bootstrap for Runtime V3 product metadata."""

from __future__ import annotations

import sqlite3

from .runtime_v3_assessment_store import ASSESSMENT_SCHEMA
from .runtime_v3_project_config_store import PROJECT_CONFIG_SCHEMA
from .runtime_v3_project_material_store import PROJECT_MATERIAL_SCHEMA
from .runtime_v3_project_registry import PROJECT_RECORD_SCHEMA
from .runtime_v3_runtime_policy_store import (
    NOTIFICATION_SCHEMA,
    RUNTIME_POLICY_SCHEMA,
)
from .runtime_v3_trigger_store import TRIGGER_SCHEMA
from .runtime_v3_work_session_store import WORK_SESSION_SCHEMA


PRODUCT_SCHEMA_VERSION = "netsec.runtime_v3_product_schema/11"
_ADDITIVE_MIGRATIONS = {
    "netsec.runtime_v3_product_schema/10",
    "netsec.runtime_v3_product_schema/9",
    "netsec.runtime_v3_product_schema/8",
    "netsec.runtime_v3_product_schema/7",
    "netsec.runtime_v3_product_schema/6",
    "netsec.runtime_v3_product_schema/5",
    "netsec.runtime_v3_product_schema/4",
    "netsec.runtime_v3_product_schema/3",
}

_SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS runtime_v3_product_schema (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

def initialize_product_schema(connection: sqlite3.Connection) -> None:
    connection.execute(_SCHEMA_DDL)
    initial_row = connection.execute(
        "SELECT value FROM runtime_v3_product_schema "
        "WHERE key = 'schema_version'"
    ).fetchone()
    if initial_row is not None:
        _validate_schema_version(str(initial_row["value"]))
    connection.executescript(PROJECT_CONFIG_SCHEMA)
    connection.executescript(PROJECT_RECORD_SCHEMA)
    connection.executescript(WORK_SESSION_SCHEMA)
    connection.executescript(PROJECT_MATERIAL_SCHEMA)
    connection.executescript(ASSESSMENT_SCHEMA)
    connection.executescript(TRIGGER_SCHEMA)
    connection.executescript(RUNTIME_POLICY_SCHEMA)
    connection.executescript(NOTIFICATION_SCHEMA)
    connection.execute("BEGIN IMMEDIATE")
    try:
        # Re-read after acquiring the write lock. Two worker processes may
        # bootstrap an empty RuntimeHome concurrently; the initial SELECT can
        # legitimately observe an empty table on both sides before either one
        # inserts the singleton schema row.
        row = connection.execute(
            "SELECT value FROM runtime_v3_product_schema "
            "WHERE key = 'schema_version'"
        ).fetchone()
        if row is not None:
            _validate_schema_version(str(row["value"]))
        _ensure_column(
            connection,
            "runtime_v3_project_snapshots",
            "assessment_focus_json",
            "TEXT NOT NULL DEFAULT '[]'",
        )
        _ensure_column(
            connection,
            "runtime_v3_project_snapshots",
            "default_environment_profile",
            "TEXT NOT NULL DEFAULT ''",
        )
        _ensure_column(
            connection,
            "runtime_v3_project_snapshots",
            "model_policy_json",
            "TEXT NOT NULL DEFAULT '{}'",
        )
        _ensure_column(
            connection,
            "runtime_v3_project_snapshots",
            "memory_policy_json",
            "TEXT NOT NULL DEFAULT '{}'",
        )
        _ensure_column(
            connection,
            "runtime_v3_projects",
            "retired_at",
            "TEXT",
        )
        _ensure_column(
            connection,
            "runtime_v3_work_sessions",
            "execution_defaults_json",
            "TEXT NOT NULL DEFAULT '{}'",
        )
        _ensure_column(
            connection,
            "runtime_v3_work_session_versions",
            "execution_defaults_json",
            "TEXT NOT NULL DEFAULT '{}'",
        )
        if row is None:
            connection.execute(
                "INSERT INTO runtime_v3_product_schema (key, value) "
                "VALUES ('schema_version', ?)",
                (PRODUCT_SCHEMA_VERSION,),
            )
        elif str(row["value"]) in _ADDITIVE_MIGRATIONS:
            connection.execute(
                "UPDATE runtime_v3_product_schema SET value = ? "
                "WHERE key = 'schema_version'",
                (PRODUCT_SCHEMA_VERSION,),
            )
        connection.commit()
    except Exception:
        connection.rollback()
        raise


def read_product_schema_version(connection: sqlite3.Connection) -> str:
    row = connection.execute(
        "SELECT value FROM runtime_v3_product_schema "
        "WHERE key = 'schema_version'"
    ).fetchone()
    return str(row["value"]) if row is not None else ""


def _validate_schema_version(current_version: str) -> None:
    if current_version == PRODUCT_SCHEMA_VERSION:
        return
    if current_version in _ADDITIVE_MIGRATIONS:
        return
    raise RuntimeError(
        f"unsupported runtime v3 product schema version {current_version!r}; "
        f"expected {PRODUCT_SCHEMA_VERSION!r}"
    )


def _ensure_column(
    connection: sqlite3.Connection,
    table: str,
    column: str,
    ddl: str,
) -> None:
    columns = {
        str(row["name"])
        for row in connection.execute(f"PRAGMA table_info({table})").fetchall()
    }
    if column not in columns:
        connection.execute(
            f"ALTER TABLE {table} ADD COLUMN {column} {ddl}"
        )
