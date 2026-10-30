from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.host_stage_graph import HostPentestStageState  # noqa: E402
from netsec_control_plane.app import _host_run_completion_outcome  # noqa: E402
from netsec_control_plane.app_helpers import _host_stage_run_agent_task_status  # noqa: E402
from netsec_v2_contracts import HostRunStatus  # noqa: E402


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


def test_terminal_host_graph_without_open_work_is_successful() -> None:
    state = SimpleNamespace(blockers=(), terminal_markers=())

    assert (
        _host_run_completion_outcome(state, open_obligation_count=0)
        is HostRunStatus.SUCCEEDED
    )


def test_terminal_host_graph_with_gaps_is_budget_exhausted() -> None:
    blocked = SimpleNamespace(
        blockers=("l2_reopen_budget_exhausted",),
        terminal_markers=(),
    )
    open_obligation = SimpleNamespace(blockers=(), terminal_markers=())

    assert (
        _host_run_completion_outcome(blocked, open_obligation_count=0)
        is HostRunStatus.BUDGET_EXHAUSTED
    )
    assert (
        _host_run_completion_outcome(open_obligation, open_obligation_count=1)
        is HostRunStatus.BUDGET_EXHAUSTED
    )


def test_executed_node_ids_accumulate_across_graph_passes() -> None:
    """r13 (2026-09-16): ``host_run.completed`` reported exactly one node
    ("host_report_recovery") for a run that had walked five, because the field
    was this pass's list.  The run's history must not understate the work.
    """

    from netsec_control_plane.app import _host_run_executed_node_ids

    class _Event:
        def __init__(self, payload: dict) -> None:
            self.event_type = "agent_runtime.host_stage_run_completed"
            self.payload = payload

    class _Record:
        def __init__(self, node_id: str) -> None:
            self.node_id = node_id

    class _Store:
        def list_events(self, engagement_id: str) -> tuple[_Event, ...]:
            return (
                _Event({"run_id": "run-1", "executed_node_ids": ["host_context_bootstrap", "web_existence_validation"]}),
                _Event({"run_id": "run-other", "executed_node_ids": ["l5_impact_validation"]}),
            )

    nodes = _host_run_executed_node_ids(
        "eng-1",
        "run-1",
        execution_records=[_Record("web_access_validation"), _Record("host_report_recovery")],
        active_store=_Store(),
    )

    assert nodes == (
        "host_context_bootstrap",
        "web_existence_validation",
        "web_access_validation",
        "host_report_recovery",
    )
    assert "l5_impact_validation" not in nodes, "another run's nodes are not this run's history"
