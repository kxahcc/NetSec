"""Versioned schema bootstrap and additive migrations for product metadata."""

from __future__ import annotations

import sqlite3

from .runtime_v3_project_config_store import PROJECT_CONFIG_SCHEMA
from .runtime_v3_project_registry import PROJECT_RECORD_SCHEMA
from .runtime_v3_work_session_store import WORK_SESSION_SCHEMA


PRODUCT_SCHEMA_VERSION = "netsec.runtime_v3_product_schema/2"
_MIGRATABLE_SCHEMA_VERSIONS = frozenset(
    {
        "netsec.runtime_v3_product_schema/1",
        PRODUCT_SCHEMA_VERSION,
    }
)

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

_RETIRED_COLUMNS = {
    "runtime_v3_projects": (
        "engagement_id",
        PROJECT_RECORD_SCHEMA,
    ),
    "runtime_v3_project_snapshots": (
        "engagement_id",
        PROJECT_CONFIG_SCHEMA,
    ),
}


def initialize_product_schema(connection: sqlite3.Connection) -> None:
    connection.execute(_SCHEMA_DDL)
    connection.executescript(PROJECT_CONFIG_SCHEMA)
    connection.executescript(PROJECT_RECORD_SCHEMA)
    connection.executescript(WORK_SESSION_SCHEMA)
    connection.execute("BEGIN IMMEDIATE")
    try:
        row = connection.execute(
            "SELECT value FROM runtime_v3_product_schema "
            "WHERE key = 'schema_version'"
        ).fetchone()
        if row is None:
            _apply_additive_migrations(connection)
            _apply_retired_column_migrations(connection)
            connection.execute(
                "INSERT INTO runtime_v3_product_schema (key, value) "
                "VALUES ('schema_version', ?)",
                (PRODUCT_SCHEMA_VERSION,),
            )
        else:
            _validate_schema_version(str(row["value"]))
            _apply_additive_migrations(connection)
            _apply_retired_column_migrations(connection)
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
    if current_version in _MIGRATABLE_SCHEMA_VERSIONS:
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


def _apply_retired_column_migrations(connection: sqlite3.Connection) -> None:
    """Remove retired project aliases from existing Runtime V3 SQLite stores."""

    for table, (column, ddl) in _RETIRED_COLUMNS.items():
        columns = [
            str(row["name"])
            for row in connection.execute(f"PRAGMA table_info({table})").fetchall()
        ]
        if not columns or column not in columns:
            continue
        for index_row in connection.execute(f"PRAGMA index_list({table})").fetchall():
            if str(index_row["origin"]) != "c":
                continue
            index_name = str(index_row["name"]).replace('"', '""')
            connection.execute(f'DROP INDEX IF EXISTS "{index_name}"')
        legacy_table = f"{table}__retired_{column}"
        connection.execute(f"ALTER TABLE {table} RENAME TO {legacy_table}")
        for statement in ddl.split(";"):
            rendered = statement.strip()
            if rendered:
                connection.execute(rendered)
        retained = [name for name in columns if name != column]
        quoted = ", ".join(f'"{name.replace(chr(34), chr(34) * 2)}"' for name in retained)
        connection.execute(
            f"INSERT INTO {table} ({quoted}) SELECT {quoted} FROM {legacy_table}"
        )
        connection.execute(f"DROP TABLE {legacy_table}")
