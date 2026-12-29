"""Composite SQLite store for R2 project configuration and WorkSessions."""

from __future__ import annotations

import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from .runtime_v3_product_schema import (
    PRODUCT_SCHEMA_VERSION as PRODUCT_SCHEMA_VERSION,
    initialize_product_schema,
    read_product_schema_version,
)
from .runtime_v3_assessment_store import AssessmentStoreMixin
from .runtime_v3_project_config_store import ProjectConfigStoreMixin
from .runtime_v3_project_material_store import ProjectMaterialStoreMixin
from .runtime_v3_project_registry import ProjectRecordStoreMixin
from .runtime_v3_runtime_policy_store import RuntimeV3RuntimePolicyStoreMixin
from .runtime_v3_trigger_store import TriggerStoreMixin
from .runtime_v3_work_session_cleanup import WorkSessionCleanupMixin
from .runtime_v3_work_session_store import WorkSessionStoreMixin


class RuntimeV3ProductStore(
    AssessmentStoreMixin,
    ProjectRecordStoreMixin,
    ProjectConfigStoreMixin,
    ProjectMaterialStoreMixin,
    RuntimeV3RuntimePolicyStoreMixin,
    TriggerStoreMixin,
    WorkSessionCleanupMixin,
    WorkSessionStoreMixin,
):
    """Co-located product metadata store with responsibility-specific mixins."""

    def __init__(self, path: str | Path, *, create_schema: bool = True) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        if create_schema:
            self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.path,
            timeout=30,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=15000")
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._lock:
            for attempt in range(20):
                try:
                    with self._connection() as connection:
                        initialize_product_schema(connection)
                    return
                except sqlite3.OperationalError as exc:
                    detail = str(exc).casefold()
                    if (
                        attempt >= 19
                        or ("locked" not in detail and "busy" not in detail)
                    ):
                        raise
                    time.sleep(min(0.05 * (attempt + 1), 0.5))

    def schema_version(self) -> str:
        with self._connection() as connection:
            return read_product_schema_version(connection)
