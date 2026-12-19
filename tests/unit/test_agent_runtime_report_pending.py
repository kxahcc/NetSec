from __future__ import annotations

from pathlib import Path
import sys
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.agent_runtime import (  # noqa: E402
    _report_writer_blocked_count,
    _report_writer_pending_count,
)


def _task(worker_kind: str, status: str, *, projection: bool = False):
    return SimpleNamespace(
        worker_kind=worker_kind,
        status=status,
        metadata={"source": "derived_projection"} if projection else {},
    )


def test_report_pending_counts_only_live_report_writer_work() -> None:
    tasks = (
        _task("report_writer", "running"),
        _task("report_writer", "ready"),
        _task("report_writer", "completed"),
        _task("report_writer", "deferred"),
        _task("report_writer", "blocked"),
        _task("report_writer", "running", projection=True),
        _task("host_pentest", "running"),
    )

    assert _report_writer_pending_count(tasks) == 4
    assert _report_writer_blocked_count(tasks) == 2
