from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.app_helpers import (
    _build_flow_state,
    _evidence_lifecycle_counts,
    _host_target_tool_call_count,
    _judgement_is_observation_evidence,
)
from netsec_v2_contracts import AgentEvent, HostRunRecord, HostRunStatus  # noqa: E402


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


def test_legacy_host_target_evidence_source_is_observation() -> None:
    assert _judgement_is_observation_evidence(
        {"information_source": "target_evidence", "status": "accepted"}
    )


def test_host_judgement_plural_refs_count_as_accepted_evidence() -> None:
    event = AgentEvent(
        event_id="evt-host-judged",
        engagement_id="eng-evidence",
        event_type="host.evidence.judged",
        actor="host_target_agent",
        payload={
            "evidence_judgements": [
                {
                    "information_source": "target_evidence",
                    "status": "accepted",
                    "evidence_refs": ["ev-one", "ev-two"],
                }
            ]
        },
    )

    counts = _evidence_lifecycle_counts((event,), ())

    assert counts["judged"] == 1
    assert counts["accepted"] == 2


def test_summary_lifecycle_events_are_not_limited_to_recent_window() -> None:
    event = AgentEvent(
        event_id="evt-host-judged-summary",
        engagement_id="eng-evidence-summary",
        event_type="host.evidence.judged",
        actor="host_target_agent",
        payload={
            "evidence_judgements": [
                {
                    "information_source": "observation",
                    "status": "accepted",
                    "evidence_refs": ["ev-summary-one", "ev-summary-two"],
                }
            ]
        },
    )

    state = _build_flow_state(
        "eng-evidence-summary",
        assets=(),
        assessment=None,
        host_runs=(),
        model_provider=None,
        evidence_events=(event,),
    )

    assert state.metrics["evidence_accepted_count"] == 2


def test_host_target_tool_calls_come_from_durable_run_budget() -> None:
    class Store:
        @staticmethod
        def get_host_target_state(engagement_id: str, run_id: str) -> dict:
            assert engagement_id == "eng-calls"
            return {
                "host_run_id": run_id,
                "budget": {"tool_calls_used": 166},
            }

    assert _host_target_tool_call_count(
        Store(),
        engagement_id="eng-calls",
        host_runs=(SimpleNamespace(run_id="host-calls"),),
    ) == 166
