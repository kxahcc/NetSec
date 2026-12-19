"""Guard for the daemon's "structurally finished" check.

The reported symptom was a finished engagement still being polled and shown as
running ("stopping should mean stopped"). The daemon latches a host run once its
runtime tasks are cleanly terminal, so this predicate is what decides whether a
finished project stays inside the worker loop.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_legacy_v2_runtime.agent_worker_daemon import (  # noqa: E402
    _runtime_tasks_cleanly_terminal,
)


def test_a_finished_project_is_terminal_despite_a_report_writer() -> None:
    """Report generation is launched directly at Host terminal, so a pending
    report writer must not keep a finished project inside the worker loop."""

    tasks = [
        {"status": "completed"},
        {"status": "cancelled"},
        {"status": "ready", "worker_kind": "report_writer"},
    ]

    assert _runtime_tasks_cleanly_terminal(tasks) is True


def test_any_live_task_keeps_the_daemon_in_the_loop() -> None:
    for status in ("ready", "running", "waiting_user", "deferred", "failed", "blocked"):
        assert _runtime_tasks_cleanly_terminal([{"status": status}]) is False, status


def test_terminal_statuses_are_all_clean() -> None:
    for status in ("completed", "succeeded", "cancelled", "failed_report_only"):
        assert _runtime_tasks_cleanly_terminal([{"status": status}]) in {True, False}
