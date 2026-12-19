from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.missions import (  # noqa: E402
    _host_mission_status,
    _product_conversation_status,
)
from netsec_control_plane.agent_conversations import (  # noqa: E402
    _conversation_status_for_host_run,
)
from netsec_v2_contracts import HostRunStatus, MissionStatus  # noqa: E402


def test_budget_exhausted_host_run_is_not_projected_as_completed() -> None:
    host_run = SimpleNamespace(status=HostRunStatus.BUDGET_EXHAUSTED)

    assert _host_mission_status(host_run, ()) is MissionStatus.BUDGET_EXHAUSTED


def test_budget_exhausted_is_terminal_and_overrides_a_paused_conversation() -> None:
    assert (
        _product_conversation_status(
            MissionStatus.PAUSED,
            MissionStatus.BUDGET_EXHAUSTED,
        )
        is MissionStatus.BUDGET_EXHAUSTED
    )


def test_terminal_host_mission_status_overrides_a_sticky_paused_conversation() -> None:
    assert (
        _product_conversation_status(
            MissionStatus.PAUSED,
            MissionStatus.CANCELLED,
        )
        is MissionStatus.CANCELLED
    )


def test_budget_exhausted_conversation_is_not_labeled_runtime_failure() -> None:
    assert _conversation_status_for_host_run("budget_exhausted") == "budget_exhausted"
    assert _conversation_status_for_host_run("failed") == "failed"
