from __future__ import annotations

import sqlite3
from pathlib import Path

from agent.kernel.arguments import CapabilityArgumentError
from agent.kernel.execution_limits import raise_if_deadline_expired


SQLITE_SNAPSHOT_FILE_LIMIT = 256 * 1024 * 1024


def validate_sqlite_sidecars(source: Path, workspace: Path) -> list[tuple[Path, str]]:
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


def snapshot_sqlite_database(
    source: Path,
    target_directory: Path,
    workspace: Path,
    *,
    file_limit: int = SQLITE_SNAPSHOT_FILE_LIMIT,
) -> tuple[Path, list[str]]:
    related = validate_sqlite_sidecars(source, workspace)
    total = source.stat().st_size
    for candidate, _suffix in related:
        total += candidate.resolve().stat().st_size
    if total > file_limit:
        raise CapabilityArgumentError(f"SQLite evidence exceeds {file_limit} bytes")
    target_directory.mkdir(parents=True, exist_ok=True)
    copied = target_directory / "evidence.sqlite"
    source_uri = source.resolve().as_uri() + "?mode=ro"
    source_connection: sqlite3.Connection | None = None
    copied_connection: sqlite3.Connection | None = None
    try:
        source_connection = sqlite3.connect(source_uri, uri=True, timeout=5)
        copied_connection = sqlite3.connect(copied, timeout=5)
        source_connection.backup(
            copied_connection,
            pages=256,
            progress=_backup_progress,
            sleep=0.0,
        )
    except sqlite3.Error as exc:
        raise CapabilityArgumentError(
            "SQLite evidence is invalid or could not be snapshotted"
        ) from exc
    finally:
        if copied_connection is not None:
            copied_connection.close()
        if source_connection is not None:
            source_connection.close()
    return copied, [suffix for _candidate, suffix in related]
