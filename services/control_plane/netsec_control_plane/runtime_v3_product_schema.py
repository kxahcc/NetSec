"""Versioned schema bootstrap and additive migrations for product metadata."""

from __future__ import annotations

import sqlite3

from .runtime_v3_project_config_store import PROJECT_CONFIG_SCHEMA
from .runtime_v3_work_session_store import WORK_SESSION_SCHEMA


PRODUCT_SCHEMA_VERSION = "netsec.runtime_v3_product_schema/1"

_SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS runtime_v3_product_schema (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_ADDITIVE_COLUMNS = {
    "runtime_v3_work_session_versions": {
        "config_snapshot_id": "TEXT NOT NULL DEFAULT ''",
    },
    "runtime_v3_work_session_runs": {
        "config_snapshot_id": "TEXT NOT NULL DEFAULT ''",
    },
}


def initialize_product_schema(connection: sqlite3.Connection) -> None:
    connection.execute(_SCHEMA_DDL)
    connection.executescript(PROJECT_CONFIG_SCHEMA)
    connection.executescript(WORK_SESSION_SCHEMA)
    connection.execute("BEGIN IMMEDIATE")
    try:
        row = connection.execute(
            "SELECT value FROM runtime_v3_product_schema "
            "WHERE key = 'schema_version'"
        ).fetchone()
        if row is None:
            _apply_additive_migrations(connection)
            connection.execute(
                "INSERT INTO runtime_v3_product_schema (key, value) "
                "VALUES ('schema_version', ?)",
                (PRODUCT_SCHEMA_VERSION,),
            )
        else:
            _validate_schema_version(str(row["value"]))
            _apply_additive_migrations(connection)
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
    raise RuntimeError(
        f"unsupported runtime v3 product schema version {current_version!r}; "
        f"expected {PRODUCT_SCHEMA_VERSION!r}"
    )


def _apply_additive_migrations(connection: sqlite3.Connection) -> None:
    for table, required in _ADDITIVE_COLUMNS.items():
        present = {
            str(row["name"])
            for row in connection.execute(
                f"PRAGMA table_info({table})"
            ).fetchall()
        }
        for column, declaration in required.items():
            if column not in present:
                connection.execute(
                    f"ALTER TABLE {table} ADD COLUMN {column} {declaration}"
                )
