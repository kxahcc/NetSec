"""Guards for the single Host-run phase projection.

The defect this encodes: a Host run that had already executed its validation
nodes still showed ``host_context_bootstrap`` on some surfaces, because each
consumer derived the phase from a different source.  All consumers now go
through ``project_host_run_phase``.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.host_phase import (  # noqa: E402
    BOOTSTRAP_PHASE,
    project_host_event_phase,
    project_host_run_phase,
    settle_host_phase,
)

from netsec_control_plane.app_helpers import (  # noqa: E402
    _flow_steps,
    _host_stage_blockers,
    _host_stage_repair_actions,
)


def _task(node_id: str, status: str) -> dict:
    return {"node_id": node_id, "status": status}


def test_terminal_run_never_reports_an_in_flight_node() -> None:
    """Terminal state outranks runtime projection: a finished run must not show a
    node that a stale task still claims to be running."""

    phase, source = project_host_run_phase(
        run_status="succeeded",
        node_tasks=[
            _task("web_access_validation", "running"),
            _task("host_report_recovery", "completed"),
        ],
        recorded_phase="host_report_recovery",
    )
    assert (phase, source) == ("host_report_recovery", "terminal_run")


def test_budget_exhausted_run_is_terminal_for_phase_projection() -> None:
    phase, source = project_host_run_phase(
        run_status="budget_exhausted",
        node_tasks=[_task("l3_safe_validation", "ready")],
        recorded_phase="host_report_recovery",
    )

    assert (phase, source) == ("host_report_recovery", "terminal_run")


def test_budget_exhausted_host_run_is_blocked_not_pending_in_flow_state() -> None:
    run = SimpleNamespace(status=SimpleNamespace(value="budget_exhausted"))
    steps = _flow_steps(
        assets=(),
        candidate_assets=(),
        approved_assets=(),
        approved_assessed=(),
        approved_unassessed=(),
        approved_unmeasured=(),
        assessment=None,
        candidate_findings=(),
        host_runs=(run,),
        prepared_runs=(),
        running_runs=(),
        succeeded_runs=(),
        budget_exhausted_runs=(run,),
        failed_runs=(),
        cancelled_runs=(),
        current_phase="host_run_review",
    )

    host_step = next(step for step in steps if step.step_id == "host_runs")
    assert host_step.status == "blocked"
    assert "1 budget exhausted" in host_step.detail
    assert host_step.action_label == "Inspect incomplete Host run"


def test_terminal_run_falls_back_to_the_last_completed_node() -> None:
    phase, source = project_host_run_phase(
        run_status="failed",
        node_tasks=[_task("l4_control_validation", "completed")],
    )
    assert (phase, source) == ("l4_control_validation", "terminal_run")


def test_live_task_wins_over_completed_history() -> None:
    phase, source = project_host_run_phase(
        run_status="running",
        node_tasks=[
            _task("web_attack_channel_review", "completed"),
            _task("web_access_validation", "running"),
        ],
        recorded_phase=BOOTSTRAP_PHASE,
    )
    assert (phase, source) == ("web_access_validation", "live_task")


def test_completed_history_is_used_when_nothing_is_live() -> None:
    phase, source = project_host_run_phase(
        run_status="running",
        node_tasks=[
            _task("web_existence_validation", "completed"),
            _task("l5_impact_validation", "completed"),
        ],
    )
    assert (phase, source) == ("l5_impact_validation", "last_completed")


def test_recorded_phase_then_bootstrap_default() -> None:
    assert project_host_run_phase(run_status="running", recorded_phase="l1_service_recheck") == (
        "l1_service_recheck",
        "recorded",
    )
    assert project_host_run_phase(run_status="prepared") == (BOOTSTRAP_PHASE, "default")


def test_projection_is_a_function_of_its_inputs_only() -> None:
    """Two consumers asking about the same run must get the same answer."""

    kwargs = {
        "run_status": "running",
        "node_tasks": [_task("poc_strategy_selection", "running")],
        "recorded_phase": "host_context_bootstrap",
    }
    assert project_host_run_phase(**kwargs) == project_host_run_phase(**kwargs)


def test_a_completed_node_still_advances_the_phase() -> None:
    """The framework state used to advance ``phase`` only for in-flight node
    statuses, so the moment a node reported ``completed`` the projection reverted
    to the evidence-derived fallback and the run looked stuck at bootstrap."""

    assert (
        settle_host_phase(
            run_status="running",
            latest_node_id="l5_impact_validation",
            fallback_phase=BOOTSTRAP_PHASE,
        )
        == "l5_impact_validation"
    )


def test_terminal_run_keeps_its_settled_phase() -> None:
    assert (
        settle_host_phase(
            run_status="succeeded",
            latest_node_id="web_access_validation",
            fallback_phase="host_report_recovery",
        )
        == "host_report_recovery"
    )


def test_fallback_is_used_when_no_node_has_run() -> None:
    assert (
        settle_host_phase(run_status="running", fallback_phase="l1_service_recheck")
        == "l1_service_recheck"
    )
    assert settle_host_phase(run_status="prepared") == BOOTSTRAP_PHASE


def test_event_phase_is_scoped_to_the_requested_host_run() -> None:
    events = (
        SimpleNamespace(
            run_id="other-run",
            payload={"metadata": {"host_stage_node": "l5_impact_validation"}},
        ),
        SimpleNamespace(
            run_id="run-1",
            payload={"metadata": {"host_stage_node": "host_checkpoint_resume"}},
        ),
    )

    assert (
        project_host_event_phase(
            events,
            run_id="run-1",
            fallback="host_context_bootstrap",
        )
        == "host_checkpoint_resume"
    )


def test_persistent_target_loop_phase_uses_model_phase_label() -> None:
    events = (
        SimpleNamespace(
            run_id="run-1",
            payload={
                "transition": "agent_turn",
                "phase_label": "validate",
            },
        ),
    )

    assert project_host_event_phase(events, run_id="run-1") == "validate"


def test_host_stage_blockers_use_the_latest_state_not_history() -> None:
    """A successful contract retry must clear the old blocker projection."""

    host_run = SimpleNamespace(
        status=SimpleNamespace(value="running"),
        execution_requested=True,
    )
    recovery = SimpleNamespace(snapshot_check=None)
    events = (
        SimpleNamespace(payload={"update": {"blockers": ["evidence_not_read:ev_1"]}}),
        SimpleNamespace(payload={"blockers": ["source_attribution_missing:skill_search"]}),
        SimpleNamespace(payload={"update": {"blockers": []}}),
    )

    assert _host_stage_blockers(host_run, recovery, events) == ()


def test_worker_evidence_gap_survives_task_lifecycle_cleanup() -> None:
    host_run = SimpleNamespace(
        status=SimpleNamespace(value="running"),
        execution_requested=True,
    )
    recovery = SimpleNamespace(snapshot_check=None)
    events = (
        SimpleNamespace(
            event_type="agent_runtime.worker_reported",
            payload={"blockers": ["host_evidence_needs_evidence"]},
        ),
        SimpleNamespace(
            event_type="agent_runtime.task_updated",
            payload={"update": {"blockers": []}},
        ),
    )

    assert _host_stage_blockers(host_run, recovery, events) == (
        "host_evidence_needs_evidence",
    )


def test_latest_worker_repair_actions_replace_stale_history() -> None:
    host_run = SimpleNamespace(
        status=SimpleNamespace(value="running"),
        execution_requested=True,
    )
    recovery = SimpleNamespace(
        flow=SimpleNamespace(pending_actions=("stale_recovery_action",))
    )
    events = (
        SimpleNamespace(
            event_type="agent_runtime.worker_reported",
            payload={"repair_actions": ["old_web_action"]},
        ),
        SimpleNamespace(
            event_type="agent_runtime.worker_reported",
            payload={
                "metadata": {
                    "repair_actions": [
                        {"repair_route": "repair_validation"},
                    ],
                },
            },
        ),
    )

    actions = _host_stage_repair_actions(host_run, recovery, events)

    assert actions == ("{'repair_route': 'repair_validation'}",)
