from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.app_helpers import _build_flow_state
from netsec_v2_contracts import HostRunRecord, HostRunStatus  # noqa: E402


def _mk_host_run(run_id: str, status: HostRunStatus) -> HostRunRecord:
    return HostRunRecord.model_construct(
        run_id=run_id,
        engagement_id="eng-flow-metrics",
        status=status,
        handoff=None,
    )


def test_host_run_terminal_counts_do_not_leak_into_completed() -> None:
    host_runs = (
        _mk_host_run("run-succeeded", HostRunStatus.SUCCEEDED),
        _mk_host_run("run-budget", HostRunStatus.BUDGET_EXHAUSTED),
        _mk_host_run("run-failed", HostRunStatus.FAILED),
        _mk_host_run("run-cancelled", HostRunStatus.CANCELLED),
        _mk_host_run("run-running", HostRunStatus.RUNNING),
    )
    state = _build_flow_state(
        "eng-flow-metrics",
        assets=(),
        assessment=None,
        host_runs=host_runs,
        model_provider=None,
    )
    m = state.metrics
    assert m["completed_host_run_count"] == 1  # only succeeded
    assert m["budget_exhausted_host_run_count"] == 1
    assert m["failed_host_run_count"] == 1
    assert m["cancelled_host_run_count"] == 1
    assert m["terminal_host_run_count"] == 4
    assert m["running_host_run_count"] == 1
    assert m["host_run_count"] == 5
