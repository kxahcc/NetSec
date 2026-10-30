from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
for sub in ("packages/contracts", "services/agent-framework", "services/web-intel-agent", "services/skill-service", "services/knowledge-service", "services/api"):
    sys.path.insert(0, str(ROOT / sub))

from netsec_control_plane.agent_runtime import _derive_supervisor_root_status  # noqa: E402


def _run(status: str | None):
    return SimpleNamespace(status=status)


def test_supervisor_root_running_without_host_runs():
    assert _derive_supervisor_root_status(()) == "running"


def test_supervisor_root_running_while_host_runs_active():
    assert _derive_supervisor_root_status((_run("running"), _run("succeeded"))) == "running"
    assert _derive_supervisor_root_status((_run("prepared"),)) == "running"


def test_supervisor_root_completed_when_all_host_runs_terminal():
    assert _derive_supervisor_root_status((_run("succeeded"),)) == "completed"
    assert _derive_supervisor_root_status((_run("failed"), _run("cancelled"))) == "failed"
    assert _derive_supervisor_root_status((_run("budget_exhausted"),)) == "failed"


def test_supervisor_root_accepts_enum_status_value():
    class _Status:
        value = "succeeded"

    assert _derive_supervisor_root_status((SimpleNamespace(status=_Status()),)) == "completed"
