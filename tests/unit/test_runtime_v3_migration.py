from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    RuntimeV3OperationStore,
    RuntimeV3SQLiteStore,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    RuntimeSelection,
    RuntimeVersion,
    TaskSpec,
)


def test_v2_execution_is_frozen_and_v3_is_explicit() -> None:
    with pytest.raises(ValueError, match="V2 is frozen"):
        RuntimeSelection(version=RuntimeVersion.V2)

    selection = RuntimeSelection(version=RuntimeVersion.V3)
    assert selection.allow_v3_new_run is True


def test_v3_sqlite_schema_is_additive_and_has_no_dual_write_tables(
    tmp_path: Path,
) -> None:
    database = tmp_path / "additive.sqlite3"
    store = RuntimeV3SQLiteStore(database)
    RuntimeV3OperationStore(database)
    store.create_run(
        "run-1",
        TaskSpec(
            task_id="task-1",
            objective="Migration fixture.",
            task_type="general",
        ),
    )
    store.close()

    with sqlite3.connect(database) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
            if not row[0].startswith("sqlite_")
        }

    assert tables == {
        "runtime_v3_checkpoints",
        "runtime_v3_events",
        "runtime_v3_operation_leases",
        "runtime_v3_operations",
        "runtime_v3_run_leases",
        "runtime_v3_runs",
    }
