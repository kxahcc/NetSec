from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.legacy_host_stage_graph import HostPentestStageState  # noqa: E402
from netsec_control_plane.app import (  # noqa: E402
    _host_report_recovery_completion_gate,
    _host_stage_owed_validation_node,
    _host_stage_state_from_langgraph_state,
    _web_access_needs_authenticated_surface,
)


def test_checkpoint_state_cannot_lose_handed_off_channels() -> None:
    base = HostPentestStageState(
        engagement_id="eng-host-state",
        attack_channels=({"channel_id": "channel-1", "category": "sqli"},),
    )

    merged = _host_stage_state_from_langgraph_state(
        {"attack_channels": []},
        base=base,
    )

    assert [item["channel_id"] for item in merged.attack_channels] == ["channel-1"]


def test_login_success_without_authenticated_surface_is_not_complete() -> None:
    logged_in = HostPentestStageState(
        engagement_id="eng-auth-surface",
        credential_accepted_refs=("ev_tool_login",),
        web_access_refs=("ev_tool_login",),
    )
    inventoried = logged_in.model_copy(
        update={"authenticated_surface_refs": ("authenticated_surface:sqli",)}
    )

    assert _web_access_needs_authenticated_surface(
        "web_access_validation", logged_in
    )
    assert not _web_access_needs_authenticated_surface(
        "web_access_validation", inventoried
    )
    assert not _web_access_needs_authenticated_surface(
        "web_existence_validation", logged_in
    )


def test_report_recovery_cannot_downgrade_before_l3_runs() -> None:
    calls: list[dict] = []

    def emit(**kwargs):
        calls.append(kwargs)
        return {
            "status": kwargs.get("status"),
            "blockers": kwargs.get("blockers"),
            "metadata": kwargs.get("metadata"),
        }

    stage_state = SimpleNamespace(
        attack_channels=({"channel_id": "channel-1", "category": "sqli"},),
        web_existence_refs=("existence-1",),
        web_access_refs=("access-1",),
        l3_candidate_refs=(),
        poc_strategy_refs=(),
        evidence_refs=(),
        blockers=("coverage_downgraded",),
    )
    result = _host_report_recovery_completion_gate(
        engagement_id="eng-host-progression",
        run_id="run-host-progression",
        node_id="host_report_recovery",
        actor_id="operator",
        stage_state=stage_state,
        context_summary={},
        emit=emit,
        runtime=SimpleNamespace(
            active_store=SimpleNamespace(
                list_events=lambda engagement_id: (),
                append_event=lambda engagement_id, **payload: {},
            )
        ),
    )

    assert result is not None
    assert result["status"] == "deferred"
    assert "l3_safe_validation_not_executed" in result["blockers"]
    assert result["metadata"]["owed_validation_node"] == "l3_safe_validation"


def test_a_completed_l3_stage_may_close_with_no_candidate() -> None:
    stage_state = SimpleNamespace(
        attack_channels=({"channel_id": "channel-1", "category": "sqli"},),
        web_existence_refs=("existence-1",),
        web_access_refs=("access-1",),
        l3_candidate_refs=(),
        poc_strategy_refs=(),
    )

    assert (
        _host_stage_owed_validation_node(
            stage_state,
            completed_nodes={"l3_safe_validation"},
        )
        == ""
    )
