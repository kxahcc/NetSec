from __future__ import annotations

import atexit
import os
import sqlite3
from pathlib import Path
from threading import RLock
from typing import Any


class DurableCheckpointerUnavailable(RuntimeError):
    pass


class LangGraphCheckpointerRegistry:
    """Process-scoped durable checkpointer registry.

    LangGraph savers own open database connections and must outlive a single
    request. The registry keeps those resources stable across pause/resume/fork
    operations and closes them during process shutdown.
    """

    def __init__(self) -> None:
        self._lock = RLock()
        self._savers: dict[str, Any] = {}
        self._resources: dict[str, Any] = {}

    def get(self, uri: str) -> Any:
        normalized = uri.strip()
        if not normalized:
            raise DurableCheckpointerUnavailable("checkpoint URI is empty")
        with self._lock:
            existing = self._savers.get(normalized)
            if existing is not None:
                return existing
            prune_report = prune_checkpoint_history(normalized)
            if prune_report.get("removed_checkpoints"):
                print(
                    "[checkpoints] pruned "
                    f"{prune_report['removed_threads']} old thread(s), "
                    f"{prune_report['removed_checkpoints']} checkpoint(s), "
                    f"{prune_report['removed_writes']} write(s)",
                    flush=True,
                )
            saver, resource = _open_checkpointer(normalized)
            setup = getattr(saver, "setup", None)
            if callable(setup):
                setup()
            self._savers[normalized] = saver
            self._resources[normalized] = resource
            return saver

    def close(self) -> None:
        with self._lock:
            for resource in reversed(tuple(self._resources.values())):
                try:
                    exit_method = getattr(resource, "__exit__", None)
                    if callable(exit_method):
                        exit_method(None, None, None)
                    else:
                        close = getattr(resource, "close", None)
                        if callable(close):
                            close()
                except Exception:  # noqa: BLE001 - best-effort checkpointer resource cleanup.
                    pass
            self._resources.clear()
            self._savers.clear()


def _open_checkpointer(uri: str) -> tuple[Any, Any]:
    if uri.startswith("postgresql://") or uri.startswith("postgresql+psycopg://"):
        try:
            from langgraph.checkpoint.postgres import PostgresSaver
        except ImportError as exc:
            raise DurableCheckpointerUnavailable(
                "Install langgraph-checkpoint-postgres for PostgreSQL graph persistence."
            ) from exc
        connection_uri = uri.replace("postgresql+psycopg://", "postgresql://", 1)
        context = PostgresSaver.from_conn_string(connection_uri)
        saver = context.__enter__()
        return saver, context

    sqlite_path = _sqlite_path(uri)
    try:
        from langgraph.checkpoint.sqlite import SqliteSaver
    except ImportError as exc:
        raise DurableCheckpointerUnavailable(
            "Install langgraph-checkpoint-sqlite for local durable graph persistence."
        ) from exc
    sqlite_path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(sqlite_path), check_same_thread=False)
    return SqliteSaver(connection), connection


def _sqlite_path(uri: str) -> Path:
    if uri.startswith("sqlite:///"):
        return Path(uri.removeprefix("sqlite:///"))
    if uri.startswith("sqlite://"):
        return Path(uri.removeprefix("sqlite://"))
    return Path(uri)


CHECKPOINTERS = LangGraphCheckpointerRegistry()
atexit.register(CHECKPOINTERS.close)


def durable_checkpointer(uri: str) -> Any:
    return CHECKPOINTERS.get(uri)


def prune_checkpoint_history(
    uri: str,
    *,
    keep_threads: int | None = None,
    keep_checkpoints_per_thread: int | None = None,
) -> dict[str, int | str]:
    """Bound SQLite graph history before a process opens the checkpointer.

    LangGraph's SQLite saver retains every checkpoint and write for every thread.
    The product keeps the event ledger as the audit authority, so an unbounded
    execution snapshot history has no product value after the recovery window:
    measured on the development store, 1,983 threads had accumulated 61,481
    checkpoints and 1,351,461 writes in a 4.3 GB database.

    Keep the most recently active threads and their latest recovery snapshots.
    Older thread ids are selected by their newest checkpoint id (LangGraph uses
    sortable time-based ids); the event ledger remains the permanent audit trail.
    PostgreSQL and non-SQLite URIs report ``skipped`` and are left untouched.
    """

    thread_limit = max(
        1,
        int(
            keep_threads
            if keep_threads is not None
            else os.getenv("NETSEC_CHECKPOINT_RETENTION_THREADS", "256")
        ),
    )
    checkpoint_limit = max(
        1,
        int(
            keep_checkpoints_per_thread
            if keep_checkpoints_per_thread is not None
            else os.getenv("NETSEC_CHECKPOINT_RETENTION_PER_THREAD", "32")
        ),
    )
    if uri.startswith(("postgresql://", "postgresql+psycopg://")):
        return {
            "skipped": "postgresql",
            "removed_threads": 0,
            "removed_checkpoints": 0,
            "removed_writes": 0,
        }
    path = _sqlite_path(uri)
    if not path.is_file():
        return {
            "skipped": "missing_database",
            "removed_threads": 0,
            "removed_checkpoints": 0,
            "removed_writes": 0,
        }
    connection = sqlite3.connect(str(path), timeout=30)
    try:
        tables = {
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        if "checkpoints" not in tables:
            return {
                "skipped": "schema_not_initialized",
                "removed_threads": 0,
                "removed_checkpoints": 0,
                "removed_writes": 0,
            }
        has_writes = "writes" in tables
        kept_threads = [
            str(row[0])
            for row in connection.execute(
                "SELECT thread_id FROM checkpoints "
                "GROUP BY thread_id ORDER BY MAX(checkpoint_id) DESC LIMIT ?",
                (thread_limit,),
            )
        ]
        kept = set(kept_threads)
        all_threads = [
            str(row[0])
            for row in connection.execute("SELECT DISTINCT thread_id FROM checkpoints")
        ]
        old_threads = [thread_id for thread_id in all_threads if thread_id not in kept]
        removed_checkpoints = 0
        removed_writes = 0
        with connection:
            for thread_id in old_threads:
                removed_checkpoints += connection.execute(
                    "DELETE FROM checkpoints WHERE thread_id = ?",
                    (thread_id,),
                ).rowcount or 0
                if has_writes:
                    removed_writes += connection.execute(
                        "DELETE FROM writes WHERE thread_id = ?",
                        (thread_id,),
                    ).rowcount or 0
            for thread_id in kept_threads:
                keep_ids = [
                    str(row[0])
                    for row in connection.execute(
                        "SELECT checkpoint_id FROM checkpoints "
                        "WHERE thread_id = ? ORDER BY checkpoint_id DESC LIMIT ?",
                        (thread_id, checkpoint_limit),
                    )
                ]
                if not keep_ids:
                    continue
                placeholders = ",".join("?" for _ in keep_ids)
                removed_checkpoints += connection.execute(
                    "DELETE FROM checkpoints WHERE thread_id = ? "
                    f"AND checkpoint_id NOT IN ({placeholders})",
                    (thread_id, *keep_ids),
                ).rowcount or 0
                if has_writes:
                    removed_writes += connection.execute(
                        "DELETE FROM writes WHERE thread_id = ? "
                        f"AND checkpoint_id NOT IN ({placeholders})",
                        (thread_id, *keep_ids),
                    ).rowcount or 0
        return {
            "skipped": "",
            "kept_threads": len(kept_threads),
            "removed_threads": len(old_threads),
            "removed_checkpoints": removed_checkpoints,
            "removed_writes": removed_writes,
        }
    finally:
        connection.close()
