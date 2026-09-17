"""F65: an automatic retry must not mint a new task every poll.

The watchdog retries an undriven closure task "once" -- but a retry is a *branch*
with a fresh task id, the next poll sees that task as undriven too, and so on.
r21's runtime snapshot holds 204 tasks, 163 non-terminal, 162 of them
``retry.report_writer.*`` minted over an hour *after* the run had finished.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.agent_runtime import live_automatic_retry_for  # noqa: E402


class _Task:
    def __init__(self, task_id: str, *, source: str = "", mode: str = "", status: str = "ready") -> None:
        self.task_id = task_id
        self.source_task_id = source
        self.metadata = {"branch_mode": mode} if mode else {}
        self.status = status


def test_a_live_automatic_retry_is_reused_not_minted_again() -> None:
    tasks = [
        _Task("report.writer.1"),
        _Task("retry.report_writer.abc", source="report.writer.1", mode="retry", status="deferred"),
    ]
    found = live_automatic_retry_for(tasks, source_task_id="report.writer.1", branch_mode="retry")
    assert found is not None
    assert found.task_id == "retry.report_writer.abc"


def test_a_finished_retry_does_not_block_a_new_one() -> None:
    tasks = [_Task("retry.report_writer.abc", source="report.writer.1", mode="retry", status="completed")]
    assert live_automatic_retry_for(tasks, source_task_id="report.writer.1", branch_mode="retry") is None


def test_another_source_or_mode_is_not_confused_with_this_one() -> None:
    tasks = [
        _Task("retry.report_writer.other", source="report.writer.2", mode="retry"),
        _Task("fork.report_writer.abc", source="report.writer.1", mode="fork"),
    ]
    assert live_automatic_retry_for(tasks, source_task_id="report.writer.1", branch_mode="retry") is None


def test_no_retry_means_no_match() -> None:
    assert live_automatic_retry_for([], source_task_id="report.writer.1", branch_mode="retry") is None
