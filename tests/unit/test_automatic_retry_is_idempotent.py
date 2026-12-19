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
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.agent_runtime import (  # noqa: E402
    automatic_retry_root,
    live_automatic_retry_for,
)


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


class _ChainTask:
    def __init__(self, task_id: str, *, source: str = "", automatic: bool = False, status: str = "ready") -> None:
        self.task_id = task_id
        self.source_task_id = source
        self.metadata = {"branch_mode": "retry"} if source else {}
        if automatic:
            self.metadata["automatic_retry"] = True
        self.status = status


def test_a_retry_of_a_retry_collapses_to_the_original_subject() -> None:
    """The watchdog retries the undriven task it found -- which is often a retry."""

    root = _ChainTask("report.writer.1")
    gen2 = _ChainTask("retry.report_writer.a", source="report.writer.1", automatic=True, status="deferred")
    gen3 = _ChainTask("retry.report_writer.b", source="retry.report_writer.a", automatic=True)
    tasks = [root, gen2, gen3]
    by_id = {task.task_id: task for task in tasks}

    assert automatic_retry_root(root, by_id) == "report.writer.1"
    assert automatic_retry_root(gen2, by_id) == "report.writer.1"
    assert automatic_retry_root(gen3, by_id) == "report.writer.1"

    # Retrying gen3 finds the live retry of the same root and reuses it, instead of
    # minting generation 4.
    found = live_automatic_retry_for(tasks, source_task_id="retry.report_writer.b", branch_mode="retry")
    assert found is not None
    assert found.task_id == "retry.report_writer.a"


def test_an_operator_task_is_its_own_root() -> None:
    plain = _ChainTask("report.writer.1")
    assert automatic_retry_root(plain, {"report.writer.1": plain}) == "report.writer.1"
    assert automatic_retry_root(None, {}) == ""
