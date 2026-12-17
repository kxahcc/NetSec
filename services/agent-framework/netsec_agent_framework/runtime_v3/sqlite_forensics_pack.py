from __future__ import annotations

import base64
import sqlite3
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from .arguments import CapabilityArgumentError
from .capability_pack_support import bounded_int, descriptor, workspace_path
from .capability_packs import CapabilityPack
from .execution_limits import raise_if_deadline_expired


SQLITE_FILE_LIMIT = 256 * 1024 * 1024
SQLITE_OBJECT_LIMIT = 256
SQLITE_TABLE_LIMIT = 32
SQLITE_COLUMN_LIMIT = 128
SQLITE_SAMPLE_CELL_LIMIT = 5000
SQLITE_TEXT_LIMIT = 2000
SQLITE_BLOB_PREVIEW = 1024


def _quote_identifier(value: str) -> str:
    return '"' + str(value).replace('"', '""') + '"'


def _bounded_text(value: str) -> str:
    if len(value) <= SQLITE_TEXT_LIMIT:
        return value
    return value[:SQLITE_TEXT_LIMIT] + "...[truncated]"


def _cell_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, bytes):
        return {
            "encoding": "base64",
            "size": len(value),
            "data": base64.b64encode(value[:SQLITE_BLOB_PREVIEW]).decode("ascii"),
            "truncated": len(value) > SQLITE_BLOB_PREVIEW,
        }
    if isinstance(value, str):
        return _bounded_text(value)
    return _bounded_text(repr(value))


def _pragma_value(connection: sqlite3.Connection, name: str) -> Any:
    row = connection.execute(f"PRAGMA {name}").fetchone()
    if row is None:
        return None
    return row[0]


def _validated_sidecars(source: Path, workspace: Path) -> list[tuple[Path, str]]:
    workspace_root = workspace.resolve()
    sidecars: list[tuple[Path, str]] = []
    for suffix in ("-wal", "-shm", "-journal"):
        candidate = Path(str(source) + suffix)
        if not candidate.exists() and not candidate.is_symlink():
            continue
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise CapabilityArgumentError(
                f"SQLite related file {suffix} cannot be resolved"
            ) from exc
        try:
            resolved.relative_to(workspace_root)
        except ValueError as exc:
            raise CapabilityArgumentError(
                f"SQLite related file {suffix} is outside the task workspace"
            ) from exc
        if not resolved.is_file():
            raise CapabilityArgumentError(
                f"SQLite related file {suffix} must be a regular file"
            )
        sidecars.append((candidate, suffix))
    return sidecars


def _backup_progress(_status: int, _remaining: int, _total: int) -> None:
    raise_if_deadline_expired()


def _copy_evidence(
    source: Path,
    target_directory: Path,
    workspace: Path,
) -> tuple[Path, list[str]]:
    related = _validated_sidecars(source, workspace)
    total = source.stat().st_size
    for candidate, _suffix in related:
        total += candidate.resolve().stat().st_size
    if total > SQLITE_FILE_LIMIT:
        raise CapabilityArgumentError(
            f"SQLite evidence exceeds {SQLITE_FILE_LIMIT} bytes"
        )
    copied = target_directory / "evidence.sqlite"
    source_uri = source.resolve().as_uri() + "?mode=ro"
    source_connection = sqlite3.connect(source_uri, uri=True, timeout=5)
    copied_connection = sqlite3.connect(copied, timeout=5)
    try:
        source_connection.backup(
            copied_connection,
            pages=256,
            progress=_backup_progress,
            sleep=0.0,
        )
    finally:
        copied_connection.close()
        source_connection.close()
    return copied, [suffix for _candidate, suffix in related]


def _object_rows(
    connection: sqlite3.Connection,
) -> tuple[list[dict[str, Any]], bool]:
    rows = connection.execute(
        """
        SELECT type, name, tbl_name, sql
        FROM sqlite_master
        WHERE name NOT LIKE 'sqlite_%'
        ORDER BY type, name
        LIMIT ?
        """,
        (SQLITE_OBJECT_LIMIT + 1,),
    ).fetchall()
    truncated = len(rows) > SQLITE_OBJECT_LIMIT
    return [
        {
            "type": str(row["type"]),
            "name": str(row["name"]),
            "table": str(row["tbl_name"]),
            "sql": _bounded_text(str(row["sql"] or "")),
        }
        for row in rows[:SQLITE_OBJECT_LIMIT]
    ], truncated


def _columns(connection: sqlite3.Connection, name: str) -> list[dict[str, Any]]:
    rows = connection.execute(
        f"PRAGMA table_info({_quote_identifier(name)})"
    ).fetchall()[:SQLITE_COLUMN_LIMIT]
    return [
        {
            "cid": int(row["cid"]),
            "name": str(row["name"]),
            "type": str(row["type"] or ""),
            "not_null": bool(row["notnull"]),
            "default": _cell_value(row["dflt_value"]),
            "primary_key": int(row["pk"]),
        }
        for row in rows
    ]


def _sample_rows(
    connection: sqlite3.Connection,
    name: str,
    limit: int,
    column_names: list[str],
) -> tuple[list[dict[str, Any]], bool]:
    selected_columns = ", ".join(
        _quote_identifier(column) for column in column_names[:SQLITE_COLUMN_LIMIT]
    ) or "*"
    rows = connection.execute(
        f"SELECT {selected_columns} FROM {_quote_identifier(name)} LIMIT ?",
        (limit + 1,),
    ).fetchall()
    truncated = len(rows) > limit
    selected = rows[:limit]
    return (
        [
            {key: _cell_value(row[key]) for key in row.keys()}
            for row in selected
        ],
        truncated,
    )


def inspect_sqlite(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    path = workspace_path(workspace, arguments.get("path"), required=True)
    assert path is not None
    if not path.is_file():
        raise CapabilityArgumentError("SQLite path must be a workspace file")
    limit = bounded_int(arguments, "limit", default=5, minimum=1, maximum=100)
    include_samples = bool(arguments.get("include_samples", True))
    quick_check = bool(arguments.get("quick_check", False))
    selected_name = str(arguments.get("table") or "").strip()
    source = f"workspace:{path.relative_to(workspace.resolve()).as_posix()}"

    try:
        with tempfile.TemporaryDirectory(prefix="netsec-sqlite-") as temporary:
            copied, sidecars = _copy_evidence(path, Path(temporary), workspace)
            connection = sqlite3.connect(copied, timeout=5)
            connection.row_factory = sqlite3.Row
            try:
                objects, objects_truncated = _object_rows(connection)
                object_types = {
                    str(item["name"]): str(item["type"]) for item in objects
                }
                if selected_name and selected_name not in object_types:
                    direct = connection.execute(
                        """
                        SELECT type, name, tbl_name, sql
                        FROM sqlite_master
                        WHERE name = ? AND type IN ('table', 'view')
                        """,
                        (selected_name,),
                    ).fetchone()
                    if direct is None:
                        raise CapabilityArgumentError(
                            "requested table or view is not present in sqlite_master"
                        )
                    record = {
                        "type": str(direct["type"]),
                        "name": str(direct["name"]),
                        "table": str(direct["tbl_name"]),
                        "sql": _bounded_text(str(direct["sql"] or "")),
                    }
                    objects.append(record)
                    object_types[selected_name] = record["type"]
                if selected_name:
                    sample_names = [selected_name]
                    tables_truncated = False
                else:
                    candidate_names = [
                        str(item["name"])
                        for item in objects
                        if item["type"] in {"table", "view"}
                    ]
                    sample_names = candidate_names[:SQLITE_TABLE_LIMIT]
                    tables_truncated = len(candidate_names) > SQLITE_TABLE_LIMIT
                tables: list[dict[str, Any]] = []
                sample_cell_budget = SQLITE_SAMPLE_CELL_LIMIT
                samples_truncated = False
                for name in sample_names:
                    columns = _columns(connection, name)
                    record: dict[str, Any] = {
                        "name": name,
                        "type": object_types[name],
                        "columns": columns,
                    }
                    if include_samples:
                        column_names = [str(item["name"]) for item in columns]
                        column_count = max(
                            1, min(len(column_names), SQLITE_COLUMN_LIMIT)
                        )
                        if sample_cell_budget <= 0:
                            rows, truncated = [], True
                            record["sample_omitted"] = True
                        else:
                            table_limit = min(
                                limit,
                                max(1, sample_cell_budget // column_count),
                            )
                            rows, truncated = _sample_rows(
                                connection,
                                name,
                                table_limit,
                                column_names,
                            )
                            sample_cell_budget = max(
                                0,
                                sample_cell_budget - len(rows) * column_count,
                            )
                            if table_limit < limit:
                                truncated = True
                        record["sample_rows"] = rows
                        record["sample_truncated"] = truncated
                        samples_truncated = samples_truncated or truncated
                    tables.append(record)
                pragma = {
                    "page_size": _pragma_value(connection, "page_size"),
                    "page_count": _pragma_value(connection, "page_count"),
                    "encoding": _pragma_value(connection, "encoding"),
                    "user_version": _pragma_value(connection, "user_version"),
                    "application_id": _pragma_value(connection, "application_id"),
                    "journal_mode": _pragma_value(connection, "journal_mode"),
                }
                integrity: str | None = None
                if quick_check:
                    check = connection.execute("PRAGMA quick_check(1)").fetchone()
                    integrity = str(check[0]) if check else "unknown"
            finally:
                connection.close()
    except CapabilityArgumentError:
        raise
    except (OSError, sqlite3.Error) as exc:
        return {
            "kind": "forensics_sqlite",
            "status": "error",
            "summary": f"SQLite inspection failed: {type(exc).__name__}: {exc}",
            "payload": {"source": source, "size": path.stat().st_size},
        }

    by_type = {
        kind: [item for item in objects if item["type"] == kind]
        for kind in ("table", "view", "index", "trigger")
    }
    payload: dict[str, Any] = {
        "source": source,
        "size": path.stat().st_size,
        "read_copy_sidecars": sidecars,
        "snapshot_method": "sqlite_backup_api",
        "sqlite_version": sqlite3.sqlite_version,
        "pragma": pragma,
        "objects": objects,
        "tables": tables,
        "views": by_type["view"],
        "indexes": by_type["index"],
        "triggers": by_type["trigger"],
        "limits": {"limit": limit, "table_limit": SQLITE_TABLE_LIMIT},
        "truncated": objects_truncated
        or tables_truncated
        or samples_truncated,
    }
    if integrity is not None:
        payload["quick_check"] = integrity
    return {
        "kind": "forensics_sqlite",
        "status": "ok",
        "summary": (
            f"SQLite evidence contains {len(by_type['table'])} table(s) and "
            f"{len(by_type['view'])} view(s)"
        ),
        "payload": payload,
    }


def build_sqlite_forensics_pack(workspace: Path) -> CapabilityPack:
    def handler(arguments, task, provider):
        del task, provider
        return inspect_sqlite(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="forensics-sqlite",
            domains=("forensics", "sqlite", "browser", "application"),
            description="Read-only SQLite database schema and bounded row inspection on an isolated copy.",
            capabilities=(
                descriptor(
                    "forensics.sqlite.inspect",
                    ("forensics", "sqlite", "database"),
                    "Inspect a workspace SQLite database through a temporary evidence copy, including schema, bounded samples, pragmas and optional quick_check.",
                    input_schema={
                        "path": {"type": "string", "required": True},
                        "table": {"type": "string", "required": False},
                        "limit": {"type": "integer", "required": False},
                        "include_samples": {"type": "boolean", "required": False},
                        "quick_check": {"type": "boolean", "required": False},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "forensics.sqlite.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: handler,
            }
        },
    )
