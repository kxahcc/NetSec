from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.host_stage_graph import HostPentestStageState  # noqa: E402
from netsec_control_plane.app_helpers import _host_stage_run_agent_task_status  # noqa: E402


def _state(*, status: str, latest_node_status: str) -> HostPentestStageState:
    return HostPentestStageState(
        engagement_id="eng",
        mission_id="mission",
        conversation_id="conv",
        graph_run_id="graph",
        host_run_id="run",
        handoff_id="handoff",
        target_asset_id="asset",
        target="http://example.test/",
        phase="host_context_bootstrap",
        status=status,  # type: ignore[arg-type]
        risk_mode="open_mode",
        metadata={"latest_host_stage_node_status": latest_node_status},
    )


def test_run_agent_stays_ready_when_global_state_completed_but_node_pending() -> None:
    state = _state(status="completed", latest_node_status="waiting_worker")
    assert _host_stage_run_agent_task_status(state) == "ready"


def test_run_agent_completes_only_after_node_completed() -> None:
    state = _state(status="completed", latest_node_status="completed")
    assert _host_stage_run_agent_task_status(state) == "completed"
