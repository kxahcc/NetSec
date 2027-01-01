from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    RuntimeV3OperationStore,
    RuntimeV3SQLiteStore,
)
import netsec_runtime_v3_contracts as contracts  # noqa: E402
from netsec_runtime_v3_contracts import TaskSpec  # noqa: E402


def test_v2_runtime_selection_contract_is_retired() -> None:
    assert not hasattr(contracts, "RuntimeVersion")
    assert not hasattr(contracts, "RuntimeSelection")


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
        "runtime_v3_task_facts",
        "runtime_v3_task_goals",
        "runtime_v3_task_hints",
        "runtime_v3_task_intent_edges",
        "runtime_v3_task_intents",
        "runtime_v3_task_leases",
        "runtime_v3_task_worker_traces",
    }
