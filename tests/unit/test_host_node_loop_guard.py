"""r11: the Host graph re-entered completed nodes for ~50 minutes.

Root cause: ``_host_stage_run_entrypoint`` fell back to the projected phase,
which still named the *last completed* node (``web_attack_channel_review``), so
every ``graph:run`` replayed it and never reached the node whose worker task was
actually pending.  These tests pin the resolution order and the visit backstop.
"""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_stage_graph import (  # noqa: E402
    HostPentestStageState,
    build_host_pentest_graph_spec,
    host_stage_successor_node,
)
from netsec_control_plane.runner_helpers import (  # noqa: E402
    MAX_HOST_STAGE_NODE_MODEL_CALLS,
)
from netsec_control_plane.app import (  # noqa: E402
    _host_stage_agent_execution_envelope,
    _apply_l2_reopen_budget_state,
    _arm_host_stage_run_agent_for_explicit_start,
    _sync_host_stage_run_agent_after_graph,
    _host_stage_l2_category_coverage_missing,
    _host_stage_node_waits_for_agent_worker,
    _latest_host_stage_tool_loop_progress_event,
    _host_stage_node_last_output_signature,
    _host_stage_node_requires_reopen,
    _host_stage_node_output_signature,
    _host_stage_node_visit_count,
    _host_stage_node_waiting_pass_count,
    _host_stage_node_budget_guard,
    _host_stage_effective_resume_checkpoint_id,
    _merge_host_stage_input_evidence_ids,
    _host_stage_reopen_counts,
    _host_stage_run_entrypoint,
    _host_stage_run_agent_pending_execution,
)
from netsec_control_plane.app_helpers import _host_stage_candidate_channel  # noqa: E402


LEGACY_HOST_STAGE_SYNC_RETIRED = pytest.mark.skip(
    reason=(
        "the legacy Host stage run-agent sync is read-only history; the persistent "
        "host_target_loop owns status, budget and checkpoints"
    )
)


def _state(**patch) -> HostPentestStageState:
    base = dict(
        engagement_id="eng-loop",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        host_run_id="host-loop",
        handoff_id="handoff-loop",
        target_asset_id="asset-web-1",
        target="http://example.test/",
        phase="web_attack_channel_review",
        status="running",
        risk_mode="open_mode",
        autonomy_mode="lab_expansive",
        attack_channels=(),
        service_finding_refs=(),
        hypothesis_refs=(),
        work_order_refs=(),
        web_existence_refs=(),
        web_access_refs=(),
        l3_candidate_refs=(),
        poc_strategy_refs=(),
        command_primitive_refs=(),
        l4_control_refs=(),
        l5_impact_refs=(),
        evidence_refs=(),
        pending_gate_ids=(),
        blockers=(),
    )
    base.update(patch)
    return HostPentestStageState(**base)


def test_completed_node_is_never_re_entered() -> None:
    state = _state(
        metadata={
            "latest_host_stage_node": "web_attack_channel_review",
            "latest_host_stage_node_status": "completed",
        }
    )
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={
            "host_context_bootstrap": "completed",
            "web_attack_channel_review": "completed",
        },
    )
    assert entry != "web_attack_channel_review"


@LEGACY_HOST_STAGE_SYNC_RETIRED
def test_run_agent_re_arms_at_next_node_after_l2(monkeypatch) -> None:
    state = _state(
        phase="l2_hypothesis_generation",
        metadata={
            "latest_host_stage_node": "l2_hypothesis_generation",
            "latest_host_stage_node_status": "completed",
            "recovery_latest_phase": "l3_safe_validation",
        },
    )
    state_response = SimpleNamespace(
        state=state,
        node_tasks=(
            SimpleNamespace(node_id="l2_hypothesis_generation", status="completed"),
            SimpleNamespace(node_id="l3_safe_validation", status="planned"),
        ),
    )
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="ready",
        phase="l2_hypothesis_generation",
        next_action="continue",
        lease=None,
        metadata={"input_evidence_refs": ("ev-1",)},
    )
    appended: dict[str, object] = {}

    monkeypatch.setattr(
        "netsec_control_plane.app._build_host_stage_framework_state",
        lambda *args, **kwargs: state_response,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task",
        lambda *args, **kwargs: run_agent,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._input_evidence_context_from_refs",
        lambda *args, **kwargs: {"input_evidence_refs": ("ev-1",)},
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task_status",
        lambda *args, **kwargs: "ready",
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_node_waits_for_runtime_start",
        lambda *args, **kwargs: False,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_requires_explicit_runtime_start",
        lambda *args, **kwargs: False,
    )

    class Store:
        @staticmethod
        def get_host_run(*args: object, **kwargs: object) -> object:
            return SimpleNamespace(status="running", graph_entrypoint="host_target_loop")

        @staticmethod
        def append_event(*args: object, **kwargs: object) -> dict[str, object]:
            appended.update(kwargs)
            return appended

    _sync_host_stage_run_agent_after_graph(
        engagement_id="eng-loop",
        run_id="host-loop",
        actor_id="embedded_agent_worker",
        last_executed_node="l2_hypothesis_generation",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )

    update = appended["payload"]["update"]  # type: ignore[index]
    assert update["phase"] == "l3_safe_validation"
    assert update["metadata"]["host_stage_node"] == "l3_safe_validation"

    # The same state also covers the deferred case: when L3 itself was the last
    # graph attempt and is still pending, the run agent must stay on L3 instead
    # of jumping to an unrelated planned branch such as L1.
    appended.clear()
    _sync_host_stage_run_agent_after_graph(
        engagement_id="eng-loop",
        run_id="host-loop",
        actor_id="embedded_agent_worker",
        last_executed_node="l3_safe_validation",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )
    deferred_update = appended["payload"]["update"]  # type: ignore[index]
    assert deferred_update["phase"] == "l3_safe_validation"
    assert deferred_update["metadata"]["host_stage_node"] == "l3_safe_validation"


def test_running_target_loop_cannot_be_reblocked_by_stale_stage_graph(monkeypatch) -> None:
    state = _state(
        phase="host_context_bootstrap",
        status="blocked",
        metadata={"latest_host_stage_node": "host_context_bootstrap"},
    )
    state_response = SimpleNamespace(
        state=state,
        node_tasks=(SimpleNamespace(node_id="host_context_bootstrap", status="blocked"),),
    )
    run_agent = SimpleNamespace(
        task_id="run-agent-target",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="blocked",
        phase="host_context_bootstrap",
        next_action="inspect_host_run_recovery:host-loop",
        lease=None,
        metadata={
            "host_target_loop": True,
            "host_stage_node": "host_context_bootstrap",
            "input_evidence_refs": ("ev-1",),
            "input_evidence_frozen": True,
        },
    )
    appended: dict[str, object] = {}

    monkeypatch.setattr(
        "netsec_control_plane.app._build_host_stage_framework_state",
        lambda *args, **kwargs: state_response,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task",
        lambda *args, **kwargs: run_agent,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._input_evidence_context_from_refs",
        lambda *args, **kwargs: {"input_evidence_refs": ("ev-1",)},
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_requires_explicit_runtime_start",
        lambda *args, **kwargs: False,
    )

    class Store:
        @staticmethod
        def get_host_run(*args: object, **kwargs: object) -> object:
            return SimpleNamespace(status="running", graph_entrypoint="host_target_loop")

        @staticmethod
        def append_event(*args: object, **kwargs: object) -> dict[str, object]:
            appended.update(kwargs)
            return appended

    _sync_host_stage_run_agent_after_graph(
        engagement_id="eng-loop",
        run_id="host-loop",
        actor_id="embedded_agent_worker",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )

    assert appended == {}, "the target loop must not be reblocked by the stale stage graph"


def test_target_loop_budget_recovery_does_not_reenter_legacy_rearm(monkeypatch) -> None:
    state = _state(
        phase="l3_safe_validation",
        metadata={
            "latest_host_stage_node": "l3_safe_validation",
            "latest_host_stage_node_status": "deferred",
            "recovery_latest_phase": "l3_safe_validation",
        },
    )
    state_response = SimpleNamespace(
        state=state,
        node_tasks=(SimpleNamespace(node_id="l3_safe_validation", status="planned"),),
    )
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="ready",
        phase="l3_safe_validation",
        next_action="continue",
        lease=None,
        metadata={
            "host_stage_node": "l3_safe_validation",
            "tool_budget_exhausted_force_final": True,
            "node_budget_recovery": True,
            "node_budget_recovery_reason": "graph_reopened_node_after_budget",
            "node_budget_recovery_baseline_call_count": 0,
            "host_stage_node_model_call_count": {"l3_safe_validation": 6},
            "host_stage_node_uncached_tokens": {"l3_safe_validation": 50_000},
        },
    )
    appended: dict[str, object] = {}

    monkeypatch.setattr(
        "netsec_control_plane.app._build_host_stage_framework_state",
        lambda *args, **kwargs: state_response,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task",
        lambda *args, **kwargs: run_agent,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._input_evidence_context_from_refs",
        lambda *args, **kwargs: {},
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task_status",
        lambda *args, **kwargs: "ready",
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_node_waits_for_runtime_start",
        lambda *args, **kwargs: False,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_requires_explicit_runtime_start",
        lambda *args, **kwargs: False,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_node_requires_reopen",
        lambda *args, **kwargs: False,
    )

    class Store:
        @staticmethod
        def get_host_run(*args: object, **kwargs: object) -> object:
            return SimpleNamespace(status="running", graph_entrypoint="host_target_loop")

        @staticmethod
        def append_event(*args: object, **kwargs: object) -> dict[str, object]:
            appended.update(kwargs)
            return appended

    _sync_host_stage_run_agent_after_graph(
        engagement_id="eng-loop",
        run_id="host-loop",
        actor_id="embedded_agent_worker",
        last_executed_node="l3_safe_validation",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )

    # The persistent target loop owns its own budget and checkpoint.  Entering
    # the retired stage-run-agent rebind path here would create a second owner.
    assert appended == {}


@LEGACY_HOST_STAGE_SYNC_RETIRED
def test_genuine_graph_reopen_uses_bounded_recovery(monkeypatch) -> None:
    state = _state(
        phase="l3_safe_validation",
        metadata={
            "latest_host_stage_node": "l3_safe_validation",
            "latest_host_stage_node_status": "deferred",
        },
    )
    state_response = SimpleNamespace(
        state=state,
        node_tasks=(SimpleNamespace(node_id="l3_safe_validation", status="planned"),),
    )
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="ready",
        phase="l3_safe_validation",
        next_action="continue",
        lease=None,
        metadata={
            "host_stage_node": "l3_safe_validation",
            "tool_budget_exhausted_force_final": True,
            "contract_failure_count": 5,
            "contract_retries_exhausted": True,
            "contract_retry_summary": "command_primitive_refs_missing",
            "contract_failure_signature": "command_primitive_refs_missing",
            "host_stage_node_model_call_count": {"l3_safe_validation": 6},
        },
    )
    appended: dict[str, object] = {}
    for name, value in {
        "_build_host_stage_framework_state": lambda *args, **kwargs: state_response,
        "_host_stage_run_agent_task": lambda *args, **kwargs: run_agent,
        "_input_evidence_context_from_refs": lambda *args, **kwargs: {},
        "_host_stage_run_agent_task_status": lambda *args, **kwargs: "ready",
        "_host_stage_node_waits_for_runtime_start": lambda *args, **kwargs: False,
        "_host_stage_requires_explicit_runtime_start": lambda *args, **kwargs: False,
        "_host_stage_node_requires_reopen": lambda *args, **kwargs: True,
    }.items():
        monkeypatch.setattr(f"netsec_control_plane.app.{name}", value)

    class Store:
        @staticmethod
        def get_host_run(*args: object, **kwargs: object) -> object:
            return SimpleNamespace(
                status="running",
                graph_entrypoint="host_target_loop",
            )

        @staticmethod
        def append_event(*args: object, **kwargs: object) -> dict[str, object]:
            appended.update(kwargs)
            return appended

    _sync_host_stage_run_agent_after_graph(
        engagement_id="eng-loop",
        run_id="host-loop",
        actor_id="embedded_agent_worker",
        last_executed_node="l3_safe_validation",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )

    metadata = appended["payload"]["update"]["metadata"]  # type: ignore[index]
    assert metadata["node_budget_recovery"] is True
    assert metadata["node_budget_recovery_baseline_call_count"] == 6
    assert metadata["tool_budget_exhausted_force_final"] is False
    assert metadata["contract_repair_only"] is False
    assert metadata["contract_failure_count"] == 0
    assert metadata["contract_retries_exhausted"] is False
    assert metadata["contract_retry_summary"] == ""
    assert metadata["contract_failure_signature"] == ""


def test_explicit_start_re_arms_completed_run_agent(monkeypatch) -> None:
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="completed",
        phase="host_evidence_judge",
        lease=None,
        metadata={
            "host_stage_run_agent": True,
            "host_stage_node": "host_report_recovery",
            "tool_budget_exhausted_force_final": True,
            "contract_repair_only": True,
            "contract_failure_count": 5,
            "contract_retries_exhausted": True,
            "contract_retry_summary": "command_primitive_refs_missing",
            "contract_retry_correction": "rewrite proof refs",
            "contract_retry_previous_response": "{}",
            "contract_failure_signature": "command_primitive_refs_missing",
        },
    )
    appended: dict[str, object] = {}

    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task",
        lambda *args, **kwargs: run_agent,
    )

    class Store:
        @staticmethod
        def append_event(*args: object, **kwargs: object) -> dict[str, object]:
            appended.update(kwargs)
            return appended

    event = _arm_host_stage_run_agent_for_explicit_start(
        engagement_id="eng-loop",
        run_id="host-loop",
        start_node="host_evidence_judge",
        actor_id="operator",
        reason="rerun judge after contract fix",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )

    assert event is not None
    update = appended["payload"]["update"]  # type: ignore[index]
    assert update["status"] == "ready"
    assert update["metadata"]["host_stage_node"] == "host_evidence_judge"
    assert update["metadata"]["node_budget_recovery"] is True
    assert update["metadata"]["node_budget_recovery_baseline_call_count"] == 0
    assert update["metadata"]["tool_budget_exhausted_force_final"] is False
    assert update["metadata"]["contract_repair_only"] is False
    assert update["metadata"]["contract_failure_count"] == 0
    assert update["metadata"]["contract_retries_exhausted"] is False
    assert update["metadata"]["contract_retry_summary"] == ""
    assert update["metadata"]["contract_retry_correction"] == ""
    assert update["metadata"]["contract_retry_previous_response"] == ""
    assert update["metadata"]["contract_failure_signature"] == ""


def test_explicit_start_refreshes_stale_terminal_markers_on_ready_recovery(monkeypatch) -> None:
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="ready",
        lease=None,
        metadata={
            "host_stage_node": "command_primitive_verification",
            "node_budget_recovery": True,
            "node_budget_recovery_reason": "old recovery",
            "node_budget_recovery_baseline_call_count": 16,
            "tool_budget_exhausted_force_final": True,
            "contract_repair_only": True,
            "contract_retries_exhausted": True,
        },
    )
    appended: dict[str, object] = {}
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task",
        lambda *args, **kwargs: run_agent,
    )

    class Store:
        @staticmethod
        def append_event(*args: object, **kwargs: object) -> dict[str, object]:
            appended.update(kwargs)
            return appended

    event = _arm_host_stage_run_agent_for_explicit_start(
        engagement_id="eng-loop",
        run_id="host-loop",
        start_node="command_primitive_verification",
        actor_id="operator",
        reason="refresh stale recovery markers",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )

    assert event is not None
    metadata = appended["payload"]["update"]["metadata"]  # type: ignore[index]
    assert metadata["tool_budget_exhausted_force_final"] is False
    assert metadata["contract_repair_only"] is False
    assert metadata["contract_retries_exhausted"] is False
    assert metadata["node_budget_recovery_reason"] == "refresh stale recovery markers"


def test_explicit_recovery_is_limited_to_one_attempt_per_node(monkeypatch) -> None:
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="ready",
        lease=None,
        metadata={
            "host_stage_node": "l4_control_validation",
            "node_budget_recovery": True,
            "node_budget_recovery_attempt_counts": {"l4_control_validation": 1},
            "tool_budget_exhausted_force_final": True,
            "contract_repair_only": True,
            "contract_retries_exhausted": True,
        },
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task",
        lambda *args, **kwargs: run_agent,
    )

    assert _arm_host_stage_run_agent_for_explicit_start(
        engagement_id="eng-loop",
        run_id="host-loop",
        start_node="l4_control_validation",
        actor_id="operator",
        reason="second recovery",
        active_model_config_store=SimpleNamespace(),
        active_store=SimpleNamespace(),
    ) is None


def test_first_explicit_recovery_records_the_attempt_count(monkeypatch) -> None:
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="ready",
        lease=None,
        metadata={
            "host_stage_node": "l4_control_validation",
            "node_budget_recovery": False,
        },
    )
    appended: dict[str, object] = {}
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task",
        lambda *args, **kwargs: run_agent,
    )

    class Store:
        @staticmethod
        def append_event(*args: object, **kwargs: object) -> dict[str, object]:
            appended.update(kwargs)
            return appended

    event = _arm_host_stage_run_agent_for_explicit_start(
        engagement_id="eng-loop",
        run_id="host-loop",
        start_node="l4_control_validation",
        actor_id="operator",
        reason="first recovery",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )

    assert event is not None
    metadata = appended["payload"]["update"]["metadata"]  # type: ignore[index]
    assert metadata["node_budget_recovery_attempt_counts"] == {
        "l4_control_validation": 1
    }


@LEGACY_HOST_STAGE_SYNC_RETIRED
def test_waiting_worker_node_resets_stale_contract_retries(monkeypatch) -> None:
    state = _state(phase="l4_control_validation")
    state_response = SimpleNamespace(
        state=state,
        node_tasks=(SimpleNamespace(node_id="l4_control_validation", status="waiting_worker"),),
    )
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="ready",
        phase="l4_control_validation",
        lease=None,
        next_action="continue",
        metadata={
            "host_stage_run_agent": True,
            "host_stage_node": "l4_control_validation",
            "contract_failure_count": 4,
            "contract_retries_exhausted": True,
            "contract_retry_summary": "l4_control_refs_missing",
            "contract_retry_correction": "emit top-level refs",
            "contract_retry_previous_response": "{}",
            "contract_failure_signature": "l4_control_refs_missing",
            "host_stage_node_model_call_count": {"l4_control_validation": 12},
        },
    )
    appended: dict[str, object] = {}
    for name, value in {
        "_build_host_stage_framework_state": lambda *args, **kwargs: state_response,
        "_host_stage_run_agent_task": lambda *args, **kwargs: run_agent,
        "_input_evidence_context_from_refs": lambda *args, **kwargs: {},
        "_host_stage_run_agent_task_status": lambda *args, **kwargs: "ready",
        "_host_stage_node_waits_for_runtime_start": lambda *args, **kwargs: False,
        "_host_stage_requires_explicit_runtime_start": lambda *args, **kwargs: False,
        "_host_stage_node_requires_reopen": lambda *args, **kwargs: False,
    }.items():
        monkeypatch.setattr(f"netsec_control_plane.app.{name}", value)

    class Store:
        @staticmethod
        def get_host_run(*args: object, **kwargs: object) -> object:
            return SimpleNamespace(status="running")

        @staticmethod
        def append_event(*args: object, **kwargs: object) -> dict[str, object]:
            appended.update(kwargs)
            return appended

    _sync_host_stage_run_agent_after_graph(
        engagement_id="eng-loop",
        run_id="host-loop",
        actor_id="embedded_agent_worker",
        last_executed_node="l4_control_validation",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )

    metadata = appended["payload"]["update"]["metadata"]  # type: ignore[index]
    assert metadata["contract_failure_count"] == 0
    assert metadata["contract_retries_exhausted"] is False
    assert metadata["contract_retry_summary"] == ""


@LEGACY_HOST_STAGE_SYNC_RETIRED
def test_interrupted_node_on_running_host_is_treated_as_waiting_worker(monkeypatch) -> None:
    state = _state(phase="l4_control_validation")
    state_response = SimpleNamespace(
        state=state,
        node_tasks=(SimpleNamespace(node_id="l4_control_validation", status="interrupted"),),
    )
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="ready",
        phase="l4_control_validation",
        lease=None,
        next_action="continue",
        metadata={
            "host_stage_run_agent": True,
            "host_stage_node": "l4_control_validation",
            "contract_retries_exhausted": True,
            "host_stage_node_model_call_count": {"l4_control_validation": 12},
        },
    )
    appended: dict[str, object] = {}
    for name, value in {
        "_build_host_stage_framework_state": lambda *args, **kwargs: state_response,
        "_host_stage_run_agent_task": lambda *args, **kwargs: run_agent,
        "_input_evidence_context_from_refs": lambda *args, **kwargs: {},
        "_host_stage_run_agent_task_status": lambda *args, **kwargs: "ready",
        "_host_stage_node_waits_for_runtime_start": lambda *args, **kwargs: False,
        "_host_stage_requires_explicit_runtime_start": lambda *args, **kwargs: False,
        "_host_stage_node_requires_reopen": lambda *args, **kwargs: False,
    }.items():
        monkeypatch.setattr(f"netsec_control_plane.app.{name}", value)

    class Store:
        @staticmethod
        def get_host_run(*args: object, **kwargs: object) -> object:
            return SimpleNamespace(status="running")

        @staticmethod
        def append_event(*args: object, **kwargs: object) -> dict[str, object]:
            appended.update(kwargs)
            return appended

    _sync_host_stage_run_agent_after_graph(
        engagement_id="eng-loop",
        run_id="host-loop",
        actor_id="embedded_agent_worker",
        last_executed_node="l4_control_validation",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )

    metadata = appended["payload"]["update"]["metadata"]  # type: ignore[index]
    assert metadata["contract_retries_exhausted"] is False


def test_explicit_start_does_not_re_arm_human_or_graph_owned_gates(monkeypatch) -> None:
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task",
        lambda *args, **kwargs: SimpleNamespace(
            task_id="run-agent-1",
            mission_id="mission-loop",
            conversation_id="session-loop",
            graph_run_id="graph-loop",
            status="completed",
            lease=None,
            metadata={},
        ),
    )

    assert _arm_host_stage_run_agent_for_explicit_start(
        engagement_id="eng-loop",
        run_id="host-loop",
        start_node="host_high_risk_gate",
        actor_id="operator",
        reason="approve gate",
        active_model_config_store=SimpleNamespace(),
        active_store=SimpleNamespace(),
    ) is None


def test_explicit_start_overrides_historical_worker_progress(monkeypatch) -> None:
    state = _state(phase="host_evidence_judge")
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        status="ready",
        lease=None,
        metadata={"host_stage_run_agent": True},
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task",
        lambda *args, **kwargs: run_agent,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_runtime_task_for_node",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._latest_host_stage_tool_loop_progress_event",
        lambda **kwargs: SimpleNamespace(event_id="old-final-progress"),
    )

    assert not _host_stage_node_waits_for_agent_worker(
        node_id="host_evidence_judge",
        task=None,
        stage_state=state,
        approved_gate_ids=(),
        force_agent_worker=False,
        active_model_config_store=SimpleNamespace(),
        active_store=SimpleNamespace(),
    )
    assert _host_stage_node_waits_for_agent_worker(
        node_id="host_evidence_judge",
        task=None,
        stage_state=state,
        approved_gate_ids=(),
        force_agent_worker=True,
        active_model_config_store=SimpleNamespace(),
        active_store=SimpleNamespace(),
    )


@LEGACY_HOST_STAGE_SYNC_RETIRED
def test_explicit_recovery_marker_clears_after_new_worker_result(monkeypatch) -> None:
    state = _state(
        phase="host_evidence_judge",
        metadata={
            "latest_host_stage_node": "host_evidence_judge",
            "latest_host_stage_node_status": "completed",
        },
    )
    state_response = SimpleNamespace(
        state=state,
        node_tasks=(SimpleNamespace(node_id="host_evidence_judge", status="completed"),),
    )
    recovery_started_at = datetime.now(timezone.utc)
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="completed",
        phase="host_evidence_judge",
        lease=None,
        next_action="continue",
        metadata={
            "host_stage_run_agent": True,
            "host_stage_node": "host_evidence_judge",
            "node_budget_recovery": True,
            "node_budget_recovery_at": recovery_started_at.isoformat(),
            "node_budget_recovery_reason": "operator requested targeted rerun",
        },
    )
    appended: dict[str, object] = {}

    monkeypatch.setattr(
        "netsec_control_plane.app._build_host_stage_framework_state",
        lambda *args, **kwargs: state_response,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task",
        lambda *args, **kwargs: run_agent,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._input_evidence_context_from_refs",
        lambda *args, **kwargs: {"input_evidence_refs": ("ev-1",)},
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._latest_host_stage_tool_loop_progress_event",
        lambda **kwargs: SimpleNamespace(
            created_at=recovery_started_at + timedelta(seconds=1),
            payload={
                "status": "completed",
                "blockers": [],
                "failure_category": "",
            },
        ),
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task_status",
        lambda *args, **kwargs: "completed",
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_node_waits_for_runtime_start",
        lambda *args, **kwargs: False,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_requires_explicit_runtime_start",
        lambda *args, **kwargs: False,
    )

    class Store:
        @staticmethod
        def append_event(*args: object, **kwargs: object) -> dict[str, object]:
            appended.update(kwargs)
            return appended

    _sync_host_stage_run_agent_after_graph(
        engagement_id="eng-loop",
        run_id="host-loop",
        actor_id="embedded_agent_worker",
        last_executed_node="host_evidence_judge",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )

    update = appended["payload"]["update"]  # type: ignore[index]
    assert update["metadata"]["node_budget_recovery"] is False
    assert update["metadata"]["node_budget_recovery_at"] == ""


@LEGACY_HOST_STAGE_SYNC_RETIRED
def test_explicit_recovery_reason_survives_graph_sync(monkeypatch) -> None:
    state = _state(phase="host_evidence_judge")
    state_response = SimpleNamespace(
        state=state,
        node_tasks=(SimpleNamespace(node_id="host_evidence_judge", status="waiting_worker"),),
    )
    recovery_started_at = datetime.now(timezone.utc)
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="ready",
        phase="host_evidence_judge",
        lease=None,
        next_action="continue",
        metadata={
            "host_stage_run_agent": True,
            "host_stage_node": "host_evidence_judge",
            "node_budget_recovery": True,
            "node_budget_recovery_at": recovery_started_at.isoformat(),
            "node_budget_recovery_reason": "operator requested targeted rerun",
            "node_budget_recovery_attempt_counts": {"host_evidence_judge": 1},
            "host_stage_node_model_call_count": {"host_evidence_judge": 16},
        },
    )
    appended: dict[str, object] = {}
    for name, value in {
        "_build_host_stage_framework_state": lambda *args, **kwargs: state_response,
        "_host_stage_run_agent_task": lambda *args, **kwargs: run_agent,
        "_input_evidence_context_from_refs": lambda *args, **kwargs: {},
        "_host_stage_run_agent_task_status": lambda *args, **kwargs: "ready",
        "_host_stage_node_waits_for_runtime_start": lambda *args, **kwargs: False,
        "_host_stage_requires_explicit_runtime_start": lambda *args, **kwargs: False,
        "_host_stage_node_requires_reopen": lambda *args, **kwargs: False,
        "_latest_host_stage_tool_loop_progress_event": lambda **kwargs: None,
    }.items():
        monkeypatch.setattr(f"netsec_control_plane.app.{name}", value)

    class Store:
        @staticmethod
        def append_event(*args: object, **kwargs: object) -> dict[str, object]:
            appended.update(kwargs)
            return appended

    _sync_host_stage_run_agent_after_graph(
        engagement_id="eng-loop",
        run_id="host-loop",
        actor_id="embedded_agent_worker",
        last_executed_node="host_evidence_judge",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )

    metadata = appended["payload"]["update"]["metadata"]  # type: ignore[index]
    assert metadata["node_budget_recovery"] is True
    assert metadata["node_budget_recovery_reason"] == "operator requested targeted rerun"
    assert metadata["node_budget_recovery_attempt_counts"] == {"host_evidence_judge": 1}
    assert metadata["node_budget_recovery_baseline_call_count"] == 16


@LEGACY_HOST_STAGE_SYNC_RETIRED
def test_explicit_recovery_marker_survives_deferred_worker_result(monkeypatch) -> None:
    state = _state(phase="host_evidence_judge")
    state_response = SimpleNamespace(
        state=state,
        node_tasks=(SimpleNamespace(node_id="host_evidence_judge", status="waiting_worker"),),
    )
    recovery_started_at = datetime.now(timezone.utc)
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="ready",
        phase="host_evidence_judge",
        lease=None,
        next_action="continue",
        metadata={
            "host_stage_run_agent": True,
            "host_stage_node": "host_evidence_judge",
            "node_budget_recovery": True,
            "node_budget_recovery_at": recovery_started_at.isoformat(),
        },
    )
    appended: dict[str, object] = {}
    monkeypatch.setattr(
        "netsec_control_plane.app._build_host_stage_framework_state",
        lambda *args, **kwargs: state_response,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task",
        lambda *args, **kwargs: run_agent,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._input_evidence_context_from_refs",
        lambda *args, **kwargs: {},
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._latest_host_stage_tool_loop_progress_event",
        lambda **kwargs: SimpleNamespace(
            created_at=recovery_started_at + timedelta(seconds=1),
            payload={"status": "deferred", "blockers": ["judge_judgement_queue_coverage_incomplete"]},
        ),
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task_status",
        lambda *args, **kwargs: "ready",
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_node_waits_for_runtime_start",
        lambda *args, **kwargs: False,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_requires_explicit_runtime_start",
        lambda *args, **kwargs: False,
    )

    class Store:
        @staticmethod
        def append_event(*args: object, **kwargs: object) -> dict[str, object]:
            appended.update(kwargs)
            return appended

    _sync_host_stage_run_agent_after_graph(
        engagement_id="eng-loop",
        run_id="host-loop",
        actor_id="embedded_agent_worker",
        last_executed_node="host_evidence_judge",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )
    update = appended.get("payload", {}).get("update", {})  # type: ignore[union-attr]
    assert update.get("metadata", {}).get("node_budget_recovery") is not False


@LEGACY_HOST_STAGE_SYNC_RETIRED
def test_explicit_recovery_does_not_require_prior_progress_event(monkeypatch) -> None:
    state = _state(phase="host_evidence_judge")
    state_response = SimpleNamespace(
        state=state,
        node_tasks=(
            SimpleNamespace(node_id="host_evidence_judge", status="waiting_worker"),
        ),
    )
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="ready",
        phase="host_evidence_judge",
        lease=None,
        next_action="continue",
        metadata={
            "host_stage_run_agent": True,
            "host_stage_node": "host_evidence_judge",
            "node_budget_recovery": True,
            "node_budget_recovery_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    appended: dict[str, object] = {}
    monkeypatch.setattr(
        "netsec_control_plane.app._build_host_stage_framework_state",
        lambda *args, **kwargs: state_response,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task",
        lambda *args, **kwargs: run_agent,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._input_evidence_context_from_refs",
        lambda *args, **kwargs: {},
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._latest_host_stage_tool_loop_progress_event",
        lambda **kwargs: None,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task_status",
        lambda *args, **kwargs: "ready",
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_node_waits_for_runtime_start",
        lambda *args, **kwargs: False,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_requires_explicit_runtime_start",
        lambda *args, **kwargs: False,
    )

    class Store:
        @staticmethod
        def append_event(*args: object, **kwargs: object) -> dict[str, object]:
            appended.update(kwargs)
            return appended

    _sync_host_stage_run_agent_after_graph(
        engagement_id="eng-loop",
        run_id="host-loop",
        actor_id="embedded_agent_worker",
        last_executed_node="host_evidence_judge",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )

    update = appended.get("payload", {}).get("update", {})  # type: ignore[union-attr]
    assert update["status"] == "ready"
    assert update["metadata"]["node_budget_recovery_at"]


def test_budget_exhausted_node_is_not_rearmed(monkeypatch) -> None:
    state = _state(phase="command_primitive_verification")
    state_response = SimpleNamespace(
        state=state,
        node_tasks=(
            SimpleNamespace(
                node_id="command_primitive_verification",
                status="completed",
            ),
        ),
    )
    run_agent = SimpleNamespace(
        task_id="run-agent-1",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        status="ready",
        phase="command_primitive_verification",
        lease=None,
        next_action="continue",
        metadata={
            "host_stage_run_agent": True,
            "host_stage_node": "command_primitive_verification",
            "host_stage_node_model_call_count": {
                "command_primitive_verification": MAX_HOST_STAGE_NODE_MODEL_CALLS
            },
        },
    )
    appended: dict[str, object] = {}
    monkeypatch.setattr(
        "netsec_control_plane.app._build_host_stage_framework_state",
        lambda *args, **kwargs: state_response,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task",
        lambda *args, **kwargs: run_agent,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._input_evidence_context_from_refs",
        lambda *args, **kwargs: {},
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_agent_task_status",
        lambda *args, **kwargs: "ready",
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_run_entrypoint",
        lambda *args, **kwargs: "command_primitive_verification",
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_node_waits_for_runtime_start",
        lambda *args, **kwargs: False,
    )
    monkeypatch.setattr(
        "netsec_control_plane.app._host_stage_requires_explicit_runtime_start",
        lambda *args, **kwargs: False,
    )

    class Store:
        @staticmethod
        def get_host_run(*args: object, **kwargs: object) -> object:
            return SimpleNamespace(
                status="running",
                graph_entrypoint="host_target_loop",
            )

        @staticmethod
        def append_event(*args: object, **kwargs: object) -> dict[str, object]:
            appended.update(kwargs)
            return appended

    _sync_host_stage_run_agent_after_graph(
        engagement_id="eng-loop",
        run_id="host-loop",
        actor_id="embedded_agent_worker",
        last_executed_node="host_evidence_judge",
        active_model_config_store=SimpleNamespace(),
        active_store=Store,
    )

    assert appended == {}, "the target loop is the only owner of its terminal budget"


def test_host_graph_resume_policy_is_centralized() -> None:
    source = (ROOT / "services/api/netsec_control_plane/app.py").read_text(encoding="utf-8")
    assert "def _host_stage_effective_resume_checkpoint_id" in source
    assert "_host_stage_effective_resume_checkpoint_id(" in source
    assert "requested_start_node=" in source
    assert "approved_gate_ids=" in source


def test_waiting_worker_pass_publishes_new_checkpoint() -> None:
    source = (ROOT / "services/api/netsec_control_plane/app.py").read_text(encoding="utf-8")
    assert 'run_status == "waiting_worker"' in source
    assert '"resume_checkpoint_id": checkpoint_id' in source
    assert 'event_type="host_run.resume_checkpoint_updated"' in source


def test_pending_node_task_wins_over_the_projected_phase() -> None:
    state = _state(
        phase="web_attack_channel_review",
        metadata={
            "latest_host_stage_node": "web_attack_channel_review",
            "latest_host_stage_node_status": "completed",
            "recovery_latest_phase": "web_access_validation",
        },
    )
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={
            "web_attack_channel_review": "completed",
            "web_existence_validation": "completed",
            "web_access_validation": "waiting_worker",
        },
    )
    assert entry == "web_access_validation"


def test_interrupted_node_is_pending_for_successor_resolution() -> None:
    state = _state(
        l3_candidate_refs=("l3-1",),
        metadata={
            "latest_host_stage_node": "l3_safe_validation",
            "latest_host_stage_node_status": "completed",
        },
    )
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={
            "l3_safe_validation": "completed",
            "poc_strategy_selection": "completed",
            "host_high_risk_gate": "completed",
            "command_primitive_verification": "completed",
            "host_evidence_judge": "interrupted",
            "l1_service_recheck": "planned",
        },
    )
    assert entry == "host_evidence_judge"


def test_active_poc_strategies_reopen_empty_command_primitive() -> None:
    state = _state(
        poc_strategy_refs=("poc_strategy:sqli_safe", "poc_strategy:evidence_only_disclosures"),
        command_primitive_refs=(),
    )
    assert _host_stage_node_requires_reopen("command_primitive_verification", state) is True

    state = _state(
        poc_strategy_refs=("poc_strategy:evidence_only_disclosures",),
        command_primitive_refs=(),
    )
    assert _host_stage_node_requires_reopen("command_primitive_verification", state) is False


def test_reopened_host_node_is_not_closed_by_history() -> None:
    source = (ROOT / "services/api/netsec_control_plane/app.py").read_text(encoding="utf-8")
    assert 'reopened = bool(task.metadata.get("host_stage_reopen_reason"))' in source
    assert 'if not reopened and record.get("concluded")' in source
    assert '"host_stage_reopen_reason": str(' in source
    assert "and not _host_stage_node_requires_reopen(" in source


def test_claim_next_refreshes_runtime_snapshot() -> None:
    route_source = (
        ROOT / "services/api/netsec_control_plane/route_engagements_runtime.py"
    ).read_text(encoding="utf-8")
    authority_source = (
        ROOT / "services/api/netsec_control_plane/execution_authority.py"
    ).read_text(encoding="utf-8")

    assert "return execution_authority.claim_next(engagement_id, request)" in route_source
    assert "snapshot = self._snapshot(engagement_id, force_refresh=True)" in authority_source


def test_run_agent_execution_envelope_uses_fresh_node_identity() -> None:
    app_source = (ROOT / "services/api/netsec_control_plane/app.py").read_text(encoding="utf-8")
    route_source = (
        ROOT / "services/api/netsec_control_plane/route_engagements_runtime.py"
    ).read_text(encoding="utf-8")
    assert "force_refresh: bool = False" in app_source
    assert "not is_run_agent or cached_node == current_node" in app_source
    assert "_runtime_task_by_id(engagement_id, task_id, force_refresh=True)" in route_source


def test_authenticated_surface_does_not_imply_a_fixed_class_checklist() -> None:
    state = _state(
        credential_accepted_refs=("credential:accepted",),
        authenticated_surface_refs=("authenticated:surface",),
        attack_channels=(
            {
                "channel_id": "sqli",
                "title": "SQL injection",
                "category": "sqli",
                "validation_strategy": "sqlmap_safe_probe",
            },
            {
                "channel_id": "csrf",
                "title": "CSRF",
                "category": "csrf",
                "validation_strategy": "session pair",
            },
        ),
        repair_actions=(),
    )

    missing = _host_stage_l2_category_coverage_missing(state)
    assert missing == ()
    assert _host_stage_node_requires_reopen("l2_hypothesis_generation", state) is False

    advisory_only = state.model_copy(
        update={"repair_actions": ("consider command injection later",)}
    )
    assert _host_stage_l2_category_coverage_missing(advisory_only) == ()


def test_explicit_objective_narrows_l2_category_coverage() -> None:
    state = _state(
        credential_accepted_refs=("credential:accepted",),
        authenticated_surface_refs=("authenticated:surface",),
        attack_channels=(
            {
                "channel_id": "csrf",
                "title": "CSRF password change",
                "category": "csrf",
                "validation_strategy": "state-change replay",
            },
        ),
        metadata={"scope_objectives": "Only validate CSRF; do not test other classes."},
    )

    assert _host_stage_l2_category_coverage_missing(state) == ()

    two_classes = state.model_copy(
        update={
            "metadata": {
                "scope_objectives": "Validate SQL injection and CSRF only."
            }
        }
    )
    missing = _host_stage_l2_category_coverage_missing(two_classes)
    assert "sql_injection" in missing
    assert "csrf" not in missing
    assert "path_traversal" not in missing


def test_l2_reopen_budget_marker_clears_after_coverage_is_repaired() -> None:
    state = _state(
        credential_accepted_refs=("credential:accepted",),
        authenticated_surface_refs=("authenticated:surface",),
        attack_channels=(
            {
                "channel_id": "obligation:sqli",
                "title": "SQL injection",
                "category": "sqli",
                "validation_strategy": "sqlmap_safe_probe",
            },
        ),
        metadata={"scope_objectives": "Only validate SQL injection."},
        blockers=("l2_reopen_budget_exhausted",),
        terminal_markers=("l2_coverage_gap_terminal",),
    )
    state.metadata["l2_coverage_gap_terminal"] = True

    _apply_l2_reopen_budget_state(
        state,
        reopen_counts={"l2_hypothesis_generation": 2},
    )

    assert state.blockers == ()
    assert state.terminal_markers == ()
    assert "l2_coverage_gap_terminal" not in state.metadata


def test_judgement_queue_respects_objective_allowlist() -> None:
    state = _state(
        attack_channels=(
            {
                "channel_id": "csrf",
                "finding_id": "csrf",
                "title": "CSRF password change",
                "category": "csrf",
                "url": "http://example.test/vulnerabilities/csrf/",
                "method": "GET",
            },
            {
                "channel_id": "sqli",
                "finding_id": "sqli",
                "title": "SQL injection",
                "category": "sqli",
                "url": "http://example.test/vulnerabilities/sqli/",
                "method": "GET",
            },
        ),
        metadata={"scope_objectives": "Only validate CSRF; do not test other classes."},
    )
    node = next(
        node for node in build_host_pentest_graph_spec().nodes
        if node.node_id == "host_evidence_judge"
    )

    class Store:
        @staticmethod
        def list_events(_engagement_id: str) -> tuple[()]:
            return ()

        @staticmethod
        def get_web_assessment(_engagement_id: str) -> None:
            return None

    envelope = _host_stage_agent_execution_envelope(
        node=node,
        state=state,
        objective="Judge evidence",
        task_metadata={},
        obligations=(),
        active_store=Store(),
    )
    queue = envelope.context_refs["extra_context"]["judgement_queue"]

    assert [row["category"] for row in queue] == ["csrf"]


def test_judgement_queue_excludes_prerequisite_auth_from_completion() -> None:
    state = _state(
        attack_channels=(
            {
                "channel_id": "obligation:sqli",
                "category": "sqli",
                "url": "http://example.test/vulnerabilities/sqli/",
                "method": "GET",
                "evidence_refs": ["ev_l3_proof"],
            },
            {
                "channel_id": "obligation:auth",
                "category": "auth",
                "url": "http://example.test/login.php",
                "method": "POST",
            },
        ),
        metadata={
            "scope_objectives": (
                "Prove SQL injection. Authentication is only a prerequisite. "
                "Do not test other classes."
            )
        },
    )
    node = next(
        node for node in build_host_pentest_graph_spec().nodes
        if node.node_id == "host_evidence_judge"
    )

    class Store:
        @staticmethod
        def list_events(_engagement_id: str) -> tuple[()]:
            return ()

        @staticmethod
        def get_web_assessment(_engagement_id: str) -> None:
            return None

    envelope = _host_stage_agent_execution_envelope(
        node=node,
        state=state,
        objective="Judge evidence",
        task_metadata={},
        obligations=(),
        active_store=Store(),
    )
    queue = envelope.context_refs["extra_context"]["judgement_queue"]

    assert [row["category"] for row in queue] == ["sqli"]
    assert queue[0]["evidence_refs"] == ["ev_l3_proof"]


def test_web_access_envelope_respects_objective_allowlist() -> None:
    state = _state(
        attack_channels=(
            {
                "channel_id": "obligation:sqli",
                "finding_id": "candidate:sqli",
                "title": "SQL injection",
                "category": "sqli",
                "url": "http://example.test/login.php",
                "method": "POST",
            },
            {
                "channel_id": "obligation:xss",
                "finding_id": "candidate:xss",
                "title": "Reflected XSS",
                "category": "xss",
                "url": "http://example.test/search",
                "method": "GET",
            },
        ),
        metadata={"scope_objectives": "Only validate SQL injection. Do not test other classes."},
    )
    node = next(
        node for node in build_host_pentest_graph_spec().nodes
        if node.node_id == "web_access_validation"
    )

    envelope = _host_stage_agent_execution_envelope(
        node=node,
        state=state,
        objective="Validate access",
        task_metadata={},
    )

    assert [channel["category"] for channel in envelope.context_refs["attack_channels"]] == ["sqli"]


def test_web_access_envelope_keeps_prerequisite_auth_but_not_excluded_classes() -> None:
    state = _state(
        attack_channels=(
            {
                "channel_id": "obligation:sqli",
                "category": "sqli",
                "url": "http://example.test/vulnerabilities/sqli/",
                "method": "GET",
            },
            {
                "channel_id": "obligation:auth",
                "category": "auth",
                "url": "http://example.test/login.php",
                "method": "POST",
            },
            {
                "channel_id": "obligation:xss",
                "category": "xss",
                "url": "http://example.test/search",
                "method": "GET",
            },
        ),
        metadata={
            "scope_objectives": (
                "Prove SQL injection. Authentication is only a prerequisite. "
                "Do not test XSS or other unrelated classes."
            )
        },
    )
    node = next(
        node for node in build_host_pentest_graph_spec().nodes
        if node.node_id == "web_access_validation"
    )

    envelope = _host_stage_agent_execution_envelope(
        node=node,
        state=state,
        objective="Validate access",
        task_metadata={},
    )

    assert {
        channel["category"]
        for channel in envelope.context_refs["attack_channels"]
    } == {"sqli", "auth"}


def test_general_web_surface_does_not_invent_unobserved_classes() -> None:
    state = _state(
        web_existence_refs=("web_existence:login",),
        attack_channels=(
            {
                "channel_id": "sqli",
                "title": "SQL injection",
                "category": "sqli",
                "validation_strategy": "sqlmap_safe_probe",
            },
        ),
        repair_actions=(),
    )

    missing = _host_stage_l2_category_coverage_missing(state)
    assert missing == ()
    assert _host_stage_node_requires_reopen("l2_hypothesis_generation", state) is False


def test_l2_reopen_budget_stops_after_two_durable_reopens() -> None:
    events = tuple(
        SimpleNamespace(
            event_type="agent_runtime.task_updated",
            engagement_id="eng-loop",
            run_id="host-loop",
            payload={
                "task_id": "task-id",
                "update": {
                    "status": "ready",
                    "metadata": {
                        "host_stage_node": "l2_hypothesis_generation",
                        "host_stage_reopen_reason": "l2_category_coverage_missing:xss",
                    },
                },
            },
        )
        for _ in range(2)
    )
    assert _host_stage_reopen_counts(events) == {"l2_hypothesis_generation": 2}

    state = _state(
        credential_accepted_refs=("credential:accepted",),
        authenticated_surface_refs=("authenticated:surface",),
        metadata={
            "host_stage_reopen_counts": {"l2_hypothesis_generation": 2},
            "scope_objectives": "Validate SQL injection and XSS only.",
        },
    )
    assert _host_stage_l2_category_coverage_missing(state)
    assert _host_stage_node_requires_reopen("l2_hypothesis_generation", state) is False


def test_node_context_budget_guard_is_node_scoped() -> None:
    metadata = {
        "host_stage_node_context_oversized": {
            "l2_hypothesis_generation": True,
        }
    }
    guard = _host_stage_node_budget_guard("l2_hypothesis_generation", metadata)
    assert guard is not None
    assert guard["loop_guard"] == "node_context_budget_exhausted"
    assert guard["node_context_oversized"] is True

    assert _host_stage_node_budget_guard("l3_safe_validation", metadata) is None
    assert _host_stage_node_budget_guard("host_report_recovery", metadata) is None


def test_automatic_continuation_does_not_resume_stale_checkpoint() -> None:
    kwargs = {
        "requested_start_node": "auto",
        "requested_resume_checkpoint_id": "",
        "approved_gate_ids": (),
        "host_resume_checkpoint_id": "checkpoint-stale",
    }
    assert _host_stage_effective_resume_checkpoint_id(**kwargs) == ""

    assert (
        _host_stage_effective_resume_checkpoint_id(
            **{
                **kwargs,
                "requested_start_node": "host_checkpoint_resume",
            }
        )
        == "checkpoint-stale"
    )
    assert (
        _host_stage_effective_resume_checkpoint_id(
            **{
                **kwargs,
                "approved_gate_ids": ("host_high_risk_gate",),
            }
        )
        == "checkpoint-stale"
    )
    assert (
        _host_stage_effective_resume_checkpoint_id(
            **{
                **kwargs,
                "requested_resume_checkpoint_id": "checkpoint-explicit",
            }
        )
        == "checkpoint-explicit"
    )


def test_ready_reopened_node_is_used_when_no_adjacent_successor_exists() -> None:
    state = _state()
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={
            "l1_service_recheck": "planned",
            "l2_hypothesis_generation": "ready",
            "command_primitive_verification": "ready",
        },
        reopen_nodes=("l2_hypothesis_generation",),
    )
    assert entry == "l2_hypothesis_generation"

    state = _state(
        poc_strategy_refs=("poc_strategy:sqli_safe",),
        command_primitive_refs=("command_primitive:sqli_readback",),
    )
    assert _host_stage_node_requires_reopen("command_primitive_verification", state) is False


def test_completed_web_existence_precedes_an_unrelated_reopened_l2() -> None:
    """The mandatory next edge wins over an older repair marker.

    A judge pass may reopen L2 while web existence is still the current fact.
    Starting L2 there skips web access validation and never inventories the
    authenticated surface.
    """

    state = _state(
        attack_channels=({"channel_id": "channel-1", "channel_type": "login_form"},),
        web_existence_refs=("web_existence:login",),
        metadata={
            "latest_host_stage_node": "web_existence_validation",
            "latest_host_stage_node_status": "completed",
        },
    )
    decision: dict = {}
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={
            "host_context_bootstrap": "completed",
            "web_attack_channel_review": "completed",
            "web_existence_validation": "completed",
            "web_access_validation": "planned",
            "l2_hypothesis_generation": "ready",
        },
        executed_nodes=(
            "host_context_bootstrap",
            "web_attack_channel_review",
            "web_existence_validation",
        ),
        reopen_nodes=("l2_hypothesis_generation",),
        decision=decision,
    )

    assert entry == "web_access_validation"
    assert decision["rule"] == "successor"


def test_completed_node_resumes_at_its_deterministic_successor() -> None:
    state = _state(
        work_order_refs=("wo-1",),
        metadata={
            "latest_host_stage_node": "web_attack_channel_review",
            "latest_host_stage_node_status": "completed",
        },
    )
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={"web_attack_channel_review": "completed"},
    )
    assert entry == "web_existence_validation"


def test_a_ready_worker_segment_resumes_the_same_node() -> None:
    state = _state(
        attack_channels=({"channel_id": "channel-1", "channel_type": "login_form"},),
        metadata={
            "latest_host_stage_node": "web_existence_validation",
            "latest_host_stage_node_status": "ready",
        },
    )
    decision: dict = {}
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={
            "web_existence_validation": "ready",
            "web_access_validation": "planned",
        },
        decision=decision,
    )

    assert entry == "web_existence_validation"
    assert decision["rule"] == "resume_latest_non_terminal"


def test_a_deferred_report_recovery_resumes_the_owed_validation_node() -> None:
    state = _state(
        attack_channels=({"channel_id": "channel-1", "category": "sqli"},),
        web_existence_refs=("web_existence:channel-1",),
        web_access_refs=("web_access:channel-1",),
        l3_candidate_refs=("candidate:channel-1",),
        metadata={
            "latest_host_stage_node": "host_report_recovery",
            "latest_host_stage_node_status": "deferred",
        },
    )
    decision: dict = {}
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={
            "web_existence_validation": "completed",
            "web_access_validation": "completed",
            "l3_safe_validation": "completed",
            "poc_strategy_selection": "planned",
            "host_report_recovery": "deferred",
        },
        decision=decision,
    )

    assert entry == "poc_strategy_selection"
    assert decision["rule"] == "owed_validation_node"


def test_pending_terminal_node_is_not_short_circuited_as_finished() -> None:
    """r11: host_report_recovery was 'planned' *and* the latest node.

    The resolver skipped it ("do not re-enter the latest node"), fell through to
    "entry point completed", and returned "" -- which let the caller mark the
    run succeeded with ``terminal_completed_short_circuit`` while report
    recovery had never executed.  A pending node must always win.
    """

    state = _state(
        metadata={
            "latest_host_stage_node": "host_report_recovery",
            "latest_host_stage_node_status": "planned",
        }
    )
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={
            "host_context_bootstrap": "completed",
            "web_attack_channel_review": "completed",
            "web_existence_validation": "completed",
            "web_access_validation": "completed",
            "host_report_recovery": "planned",
        },
    )
    assert entry == "host_report_recovery"


def test_run_is_finished_only_after_the_terminal_node_completed() -> None:
    graph = build_host_pentest_graph_spec()
    statuses = {
        "host_context_bootstrap": "completed",
        "web_attack_channel_review": "completed",
        "web_existence_validation": "completed",
        "web_access_validation": "completed",
    }
    # Terminal node still open -> the resolver must point forward (its
    # deterministic successor chain), never at "".
    state = _state(
        metadata={
            "latest_host_stage_node": "web_access_validation",
            "latest_host_stage_node_status": "completed",
        }
    )
    entry = _host_stage_run_entrypoint(
        graph, state, requested="auto", node_task_statuses=statuses
    )
    assert entry == "host_evidence_judge"
    assert entry != ""

    # Terminal node completed -> the run really is over.
    state_done = _state(
        metadata={
            "latest_host_stage_node": "host_report_recovery",
            "latest_host_stage_node_status": "completed",
        }
    )
    entry_done = _host_stage_run_entrypoint(
        graph,
        state_done,
        requested="auto",
        node_task_statuses={**statuses, "host_report_recovery": "completed"},
    )
    assert entry_done == ""


def test_successor_map_matches_the_graph_edges() -> None:
    assert host_stage_successor_node(
        "web_attack_channel_review", {"work_order_refs": ["x"], "status": "running"}
    ) == "web_existence_validation"
    assert host_stage_successor_node(
        "web_attack_channel_review", {"work_order_refs": [], "status": "running"}
    ) == "host_evidence_judge"
    assert host_stage_successor_node(
        "web_existence_validation", {"web_existence_refs": ["x"], "status": "running"}
    ) == "web_access_validation"
    assert host_stage_successor_node(
        "web_access_validation", {"web_access_refs": ["x"], "status": "running"}
    ) == "l3_safe_validation"


def test_contract_retry_keeps_worker_execution_pending() -> None:
    assert _host_stage_run_agent_pending_execution(SimpleNamespace(status="ready")) is True
    assert _host_stage_run_agent_pending_execution(SimpleNamespace(status="running")) is True
    assert _host_stage_run_agent_pending_execution(SimpleNamespace(status="completed")) is False
    assert _host_stage_run_agent_pending_execution(None) is False


def test_contract_retry_progress_is_not_a_final_worker_result() -> None:
    ready_retry = SimpleNamespace(
        event_type="agent_runtime.host_stage_tool_loop_progress",
        run_id="host-loop",
        payload={
            "host_stage_node": "l3_safe_validation",
            "task_id": "run-agent-1",
            "status": "ready",
        },
    )
    completed_previous = SimpleNamespace(
        event_type="agent_runtime.host_stage_tool_loop_progress",
        run_id="host-loop",
        payload={
            "host_stage_node": "l3_safe_validation",
            "task_id": "run-agent-1",
            "status": "completed",
        },
    )

    class Store:
        events = (completed_previous, ready_retry)

        @classmethod
        def list_events(cls, _engagement_id: str) -> tuple[SimpleNamespace, ...]:
            return cls.events

    selected = _latest_host_stage_tool_loop_progress_event(
        engagement_id="eng-loop",
        run_id="host-loop",
        node_id="l3_safe_validation",
        task_id="run-agent-1",
        final_only=True,
        production_only=False,
        active_store=Store,
    )
    assert selected is completed_previous

    Store.events = (ready_retry,)
    assert (
        _latest_host_stage_tool_loop_progress_event(
            engagement_id="eng-loop",
            run_id="host-loop",
            node_id="l3_safe_validation",
            task_id="run-agent-1",
            final_only=True,
            production_only=False,
            active_store=Store,
        )
        is None
    )


def test_host_input_evidence_keeps_handoff_and_adds_run_evidence() -> None:
    existing = ("evidence:handoff", "ev_tool_shared")
    recorded = ("ev_tool_new", "ev_tool_shared", "evidence:handoff")

    assert _merge_host_stage_input_evidence_ids(existing, recorded) == (
        "ev_tool_new",
        "ev_tool_shared",
        "evidence:handoff",
    )


def test_host_run_evidence_is_not_truncated_behind_handoff_evidence() -> None:
    existing = tuple(f"evidence:handoff:{index}" for index in range(64))
    recorded = ("ev_tool_sqli",)

    merged = _merge_host_stage_input_evidence_ids(existing, recorded)

    assert merged[0] == "ev_tool_sqli"
    assert "evidence:handoff:63" in merged


def test_visit_and_output_signature_helpers() -> None:
    events = (
        SimpleNamespace(
            event_type="agent_runtime.host_stage_node_executed",
            run_id="host-loop",
            payload={
                "node_id": "web_attack_channel_review",
                "status": "completed",
                "metadata": {"output_signature": [1, 2, 0, 0, 0, 0, 0, 3, 0, 0, 4]},
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.host_stage_node_executed",
            run_id="host-loop",
            payload={
                "node_id": "web_attack_channel_review",
                "status": "waiting_worker",
                "metadata": {"output_signature": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]},
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.host_stage_node_executed",
            run_id="other-run",
            payload={"node_id": "web_attack_channel_review", "status": "completed"},
        ),
    )
    # A ``waiting_worker`` pass is a re-arm, not an attempt: r19 burned the
    # Evidence Judge's whole budget on six of them while its worker was busy, so
    # the node closed unjudged.  Only real outcomes count as attempts.
    assert _host_stage_node_visit_count(
        events, run_id="host-loop", node_id="web_attack_channel_review"
    ) == 1
    assert _host_stage_node_waiting_pass_count(
        events, run_id="host-loop", node_id="web_attack_channel_review"
    ) == 1
    assert _host_stage_node_last_output_signature(
        events, run_id="host-loop", node_id="web_attack_channel_review"
    ) == (1, 2, 0, 0, 0, 0, 0, 3, 0, 0, 4)
    assert _host_stage_node_output_signature(
        _state(work_order_refs=("a",), evidence_refs=("e",))
    )[:2] == (1, 0)


def test_evidence_judge_reopens_only_when_real_proof_output_changed() -> None:
    state = _state(
        l3_candidate_refs=("candidate:sqli",),
        evidence_refs=("evidence:request-pair",),
    )
    stale_signature = (0,) * 11
    stale_judge = SimpleNamespace(
        event_type="agent_runtime.host_stage_node_executed",
        run_id="host-loop",
        payload={
            "node_id": "host_evidence_judge",
            "status": "completed",
            "metadata": {"output_signature": list(stale_signature)},
        },
    )

    assert _host_stage_node_requires_reopen(
        "host_evidence_judge",
        state,
        events=(stale_judge,),
    ) is True

    current_signature = _host_stage_node_output_signature(state)
    current_judge = SimpleNamespace(
        event_type="agent_runtime.host_stage_node_executed",
        run_id="host-loop",
        payload={
            "node_id": "host_evidence_judge",
            "status": "completed",
            "metadata": {"output_signature": list(current_signature)},
        },
    )
    assert _host_stage_node_requires_reopen(
        "host_evidence_judge",
        state,
        events=(stale_judge, current_judge),
    ) is False


def test_l3_ref_without_an_endpoint_does_not_create_a_proof_channel() -> None:
    assert (
        _host_stage_candidate_channel(
            {
                "id": "candidate:gitignore-config-path-disclosure",
                "class": "info_disclosure",
            },
            fallback_id="candidate:gitignore-config-path-disclosure",
        )
        is None
    )


def test_a_phase_name_is_not_a_node_execution() -> None:
    """r18 (2026-09-16): the proof-loop worker reported ``host_stage_node: host_pentest``.

    ``host_pentest`` is a *phase*.  Accepting it overwrote
    ``latest_host_stage_node`` for the rest of the run, so the entrypoint
    resolver lost the last real node and fell through to its terminal-node
    fallback -- the run jumped from channel review to report recovery and never
    executed existence/access/judge (``judged=0``, ``accepted=0``).
    """

    from types import SimpleNamespace

    from netsec_control_plane.app_helpers import _host_stage_latest_node_execution

    events = (
        SimpleNamespace(
            event_type="agent_runtime.worker_reported",
            payload={
                "status": "completed",
                "metadata": {"host_stage_node": "web_attack_channel_review"},
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.worker_reported",
            payload={
                "status": "completed",
                "metadata": {"host_stage_node": "host_pentest"},
            },
        ),
    )
    assert _host_stage_latest_node_execution(events) == (
        "web_attack_channel_review",
        "completed",
    )


def test_an_unvisited_node_is_never_replaced_by_the_terminal_fallback() -> None:
    """The safety net for a host run whose "latest node" is unusable.

    With no usable latest node, the entrypoint must still point at the first
    node the run has never executed -- anything else means the run reports
    finished without validating.
    """

    state = _state(work_order_refs=("wo-1",), metadata={})
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={"host_context_bootstrap": "completed"},
        executed_nodes=("host_context_bootstrap", "web_attack_channel_review"),
    )
    assert entry == "web_existence_validation"


def test_a_failed_run_resumes_from_the_route_frontier_not_the_terminal_node() -> None:
    """A run with only failed graph passes still has a completed node board.

    The historical execution list is built from successful graph-pass summaries,
    so a run that failed every pass has none.  The resolver must not therefore
    fall through to report recovery while validation/repair work is still open.
    """

    state = _state(
        attack_channels=({"channel_type": "login_form", "url": "http://example.test/login"},),
        work_order_refs=("wo-1",),
        web_existence_refs=("existence-1",),
        web_access_refs=("access-1",),
        l3_candidate_refs=("l3-1",),
        poc_strategy_refs=("poc-1",),
        command_primitive_refs=(),
        failure_attribution_refs=("failure-1",),
        blockers=("command_primitive_refs_missing",),
        metadata={
            "latest_host_stage_node": "close",
            "latest_host_stage_node_status": "completed",
        },
    )
    completed = {
        "host_context_bootstrap": "completed",
        "web_attack_channel_review": "completed",
        "web_existence_validation": "completed",
        "web_access_validation": "completed",
        "l2_hypothesis_generation": "completed",
        "l3_safe_validation": "completed",
        "poc_strategy_selection": "completed",
        "host_high_risk_gate": "completed",
        "command_primitive_verification": "planned",
        "host_evidence_judge": "completed",
        "host_repair_reflection": "interrupted",
        "l4_control_validation": "planned",
        "l5_impact_validation": "planned",
        "host_checkpoint_resume": "planned",
        "host_report_recovery": "planned",
    }

    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses=completed,
    )

    assert entry == "command_primitive_verification"


def test_history_walk_uses_the_route_functions_not_graph_order() -> None:
    """r18's decision time, exactly: the projection has no usable latest node.

    The board still knows which nodes ran (bootstrap, then channel review), so
    the frontier comes from the route functions along that history:
    ``web_attack_channel_review --work_orders_ready--> web_existence_validation``.
    Walking plain graph order instead would have picked ``l1_service_recheck``,
    which sits next to it in the node tuple but belongs to the other branch
    (``no_web_attack_channels``).
    """

    state = _state(work_order_refs=("wo-1",), metadata={})
    decision: dict = {}
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={"host_context_bootstrap": "completed"},
        executed_nodes=("host_context_bootstrap", "web_attack_channel_review"),
        decision=decision,
    )
    assert entry == "web_existence_validation"
    assert decision["rule"] == "successor_from_history"
    assert decision["from_node"] == "web_attack_channel_review"


def test_route_frontier_wins_over_graph_order_pending_tasks() -> None:
    """A Web handoff must not fall into the direct-Host branch by board order."""

    state = _state(
        attack_channels=({"channel_id": "channel-1", "channel_type": "sqli"},),
        metadata={
            "latest_host_stage_node": "host_context_bootstrap",
            "latest_host_stage_node_status": "completed",
        },
    )
    decision: dict = {}
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={
            "host_context_bootstrap": "completed",
            "l1_service_recheck": "planned",
            "web_attack_channel_review": "planned",
        },
        executed_nodes=("host_context_bootstrap",),
        decision=decision,
    )

    assert entry == "web_attack_channel_review"
    assert decision["rule"] == "successor"

    # A completed terminal node still ends the run: that is the B4 downgraded
    # finish, and it must stay available.
    finished = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        _state(
            work_order_refs=("wo-1",),
            metadata={
                "latest_host_stage_node": "host_report_recovery",
                "latest_host_stage_node_status": "completed",
            },
        ),
        requested="auto",
        node_task_statuses={"host_report_recovery": "completed"},
        executed_nodes=(
            "host_context_bootstrap",
            "web_attack_channel_review",
            "host_report_recovery",
        ),
    )
    assert finished == ""
    assert entry != "host_report_recovery"

    # ...and with a usable latest node the deterministic successor still wins.
    state_with_latest = _state(
        work_order_refs=("wo-1",),
        metadata={
            "latest_host_stage_node": "web_attack_channel_review",
            "latest_host_stage_node_status": "completed",
        },
    )
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state_with_latest,
        requested="auto",
        node_task_statuses={"host_context_bootstrap": "completed"},
        executed_nodes=("host_context_bootstrap", "web_attack_channel_review"),
    )
    assert entry == "web_existence_validation"


def test_the_entrypoint_records_why_it_chose_a_node() -> None:
    """A decision without a reason is a defect whether or not it is wrong (r18)."""

    decision: dict = {}
    state = _state(
        work_order_refs=("wo-1",),
        metadata={
            "latest_host_stage_node": "web_attack_channel_review",
            "latest_host_stage_node_status": "completed",
        },
    )
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={"host_context_bootstrap": "completed"},
        executed_nodes=("host_context_bootstrap", "web_attack_channel_review"),
        decision=decision,
    )
    assert decision["rule"] == "successor"
    assert decision["node_id"] == entry == "web_existence_validation"
    assert decision["from_node"] == "web_attack_channel_review"
