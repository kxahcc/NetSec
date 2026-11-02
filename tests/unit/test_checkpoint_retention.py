from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "services" / "agent-framework"))

from netsec_agent_framework.checkpoints import prune_checkpoint_history  # noqa: E402


def _database(path: Path) -> None:
    connection = sqlite3.connect(path)
    try:
        connection.executescript(
            """
            CREATE TABLE checkpoints (
                thread_id TEXT NOT NULL,
                checkpoint_ns TEXT NOT NULL DEFAULT '',
                checkpoint_id TEXT NOT NULL,
                parent_checkpoint_id TEXT,
                type TEXT,
                checkpoint BLOB,
                metadata BLOB,
                PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id)
            );
            CREATE TABLE writes (
                thread_id TEXT NOT NULL,
                checkpoint_ns TEXT NOT NULL DEFAULT '',
                checkpoint_id TEXT NOT NULL,
                task_id TEXT NOT NULL,
                idx INTEGER NOT NULL,
                channel TEXT NOT NULL,
                type TEXT,
                value BLOB,
                PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, idx)
            );
            """
        )
        for thread_index in range(5):
            thread_id = f"thread-{thread_index}"
            for checkpoint_index in range(6):
                checkpoint_id = f"000{thread_index}-{checkpoint_index}"
                connection.execute(
                    "INSERT INTO checkpoints VALUES (?, '', ?, NULL, 'pickle', ?, ?)",
                    (thread_id, checkpoint_id, b"checkpoint", b"metadata"),
                )
                connection.execute(
                    "INSERT INTO writes VALUES (?, '', ?, 'task', 0, 'channel', 'json', ?)",
                    (thread_id, checkpoint_id, b"write"),
                )
        connection.commit()
    finally:
        connection.close()


def _remaining(path: Path) -> tuple[int, int, list[str]]:
    connection = sqlite3.connect(path)
    try:
        checkpoints = connection.execute("SELECT COUNT(*) FROM checkpoints").fetchone()[0]
        writes = connection.execute("SELECT COUNT(*) FROM writes").fetchone()[0]
        threads = [
            row[0]
            for row in connection.execute(
                "SELECT DISTINCT thread_id FROM checkpoints ORDER BY thread_id"
            )
        ]
        return int(checkpoints), int(writes), threads
    finally:
        connection.close()


def test_checkpoint_history_keeps_only_the_recovery_window(tmp_path: Path) -> None:
    path = tmp_path / "checkpoints.sqlite3"
    _database(path)

    report = prune_checkpoint_history(
        f"sqlite:///{path}",
        keep_threads=2,
        keep_checkpoints_per_thread=3,
    )

    checkpoints, writes, threads = _remaining(path)
    assert threads == ["thread-3", "thread-4"]
    assert checkpoints == 6
    assert writes == 6
    assert report["removed_threads"] == 3
    assert report["removed_checkpoints"] == 24
    assert report["removed_writes"] == 24


def test_postgres_is_not_pruned_by_the_sqlite_maintenance_path() -> None:
    report = prune_checkpoint_history("postgresql://db.example/netsec")

    assert report["skipped"] == "postgresql"
    assert report["removed_checkpoints"] == 0
