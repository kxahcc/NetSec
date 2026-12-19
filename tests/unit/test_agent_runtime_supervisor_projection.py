from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
for sub in ("packages/contracts", "services/agent-framework", "services/web-intel-agent", "services/skill-service", "services/knowledge-service", "services/api"):
    sys.path.insert(0, str(ROOT / sub))

from netsec_control_plane.agent_runtime import (  # noqa: E402
    _derive_supervisor_root_status,
    _superseded_active_host_run_ids,
    _task_is_control_plane_direct,
)


def _run(status: str | None, *, run_id: str = "", created_at: str = ""):
    return SimpleNamespace(status=status, run_id=run_id, created_at=created_at)


def test_supervisor_root_running_without_host_runs():
    assert _derive_supervisor_root_status(()) == "running"


def test_supervisor_root_running_while_host_runs_active():
    assert _derive_supervisor_root_status(
        (
            _run("succeeded", run_id="old", created_at="2026-01-01T00:00:00Z"),
            _run("running", run_id="latest", created_at="2026-01-01T00:10:00Z"),
        )
    ) == "running"


def test_supervisor_root_not_started_while_host_run_is_only_prepared():
    assert _derive_supervisor_root_status((_run("prepared"),)) == "planned"
    assert _derive_supervisor_root_status((_run("queued"),)) == "planned"


def test_supervisor_root_ignores_an_older_abandoned_running_run():
    assert _derive_supervisor_root_status(
        (
            _run("running", run_id="old", created_at="2026-01-01T00:00:00Z"),
            _run("succeeded", run_id="latest", created_at="2026-01-01T00:10:00Z"),
        )
    ) == "completed"
    assert _superseded_active_host_run_ids(
        (
            _run("running", run_id="old", created_at="2026-01-01T00:00:00Z"),
            _run("succeeded", run_id="latest", created_at="2026-01-01T00:10:00Z"),
        )
    ) == frozenset({"old"})


def test_supervisor_root_completed_when_all_host_runs_terminal():
    assert _derive_supervisor_root_status((_run("succeeded"),)) == "completed"
    assert _derive_supervisor_root_status((_run("failed"), _run("cancelled"))) == "failed"
    assert _derive_supervisor_root_status((_run("budget_exhausted"),)) == "failed"


def test_supervisor_root_accepts_enum_status_value():
    class _Status:
        value = "succeeded"

    assert _derive_supervisor_root_status((SimpleNamespace(status=_Status()),)) == "completed"


def test_direct_report_writer_task_is_not_reaped_as_an_unleased_worker() -> None:
    task = SimpleNamespace(metadata={"execution_owner": "control_plane_direct"})
    assert _task_is_control_plane_direct(task) is True
