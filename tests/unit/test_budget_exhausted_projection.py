from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.missions import _host_mission_status  # noqa: E402
from netsec_v2_contracts import HostRunStatus, MissionStatus  # noqa: E402


def test_budget_exhausted_host_run_is_not_projected_as_completed() -> None:
    host_run = SimpleNamespace(status=HostRunStatus.BUDGET_EXHAUSTED)

    assert _host_mission_status(host_run, ()) is MissionStatus.FAILED
