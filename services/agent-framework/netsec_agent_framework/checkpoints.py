from __future__ import annotations

import atexit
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
