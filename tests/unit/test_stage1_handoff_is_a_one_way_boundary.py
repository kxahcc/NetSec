"""Stage 1 ends at Decide; proving belongs to the isolated Host session."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_agent_framework.obligation_graph_spec import route_obligation_graph  # noqa: E402
from netsec_agent_framework.service_handlers import AgentGraphServiceResult  # noqa: E402
from netsec_agent_framework.state import NetSecAgentGlobalState  # noqa: E402
from netsec_control_plane import agent_framework_bridge as bridge  # noqa: E402


class _Store:
    def list_events(self, engagement_id: str):  # noqa: ANN202, ARG002
        return []

    def list_host_runs(self, engagement_id: str):  # noqa: ANN202, ARG002
        return []


def _decide_caller(monkeypatch, *, risk_mode: str):
    called = {"handoff": 0, "model": 0}

    monkeypatch.setattr(
        bridge,
        "_stage1_completion",
        lambda _state: ("handoff_ready", "review_stage1_coverage"),
    )
    monkeypatch.setattr(
        bridge,
        "_stage2_eligible_selection",
        lambda *_args, **_kwargs: (("asset-a",), "stage2_ready"),
    )
    monkeypatch.setattr(
        bridge,
        "_append_stage1_summary_event",
        lambda *_args, **_kwargs: None,
    )

    def _caller(_call, _state):
        called["handoff"] += 1
        return AgentGraphServiceResult(
            node_id="decide",
            status="completed",
            state_patch={
                "selected_target_ids": ["asset-a"],
                "host_run_ids": ["host-run-a"],
            },
        )

    def _model_hook(_query):
        called["model"] += 1
        return {"selected": [], "decided_by": "fallback"}

    caller = bridge._with_obligation_roles(
        _caller,
        store=_Store(),
        engagement_id="eng-stage1",
        model_hook=_model_hook,
        actor="test",
    )
    state = NetSecAgentGlobalState(
        engagement_id="eng-stage1",
        approved_asset_ids=("asset-a",),
        web_assessment_id="assessment-a",
        metadata={"risk_mode": risk_mode},
    )
    call = SimpleNamespace(node_id="decide", graph_node_id="decide")
    return caller, call, state, called


def test_manual_review_waits_at_decide_without_proving_recon_obligations(monkeypatch) -> None:
    caller, call, state, called = _decide_caller(monkeypatch, risk_mode="manual_review")

    result = caller(call, state)

    assert result.status == "deferred"
    assert result.blockers == ("stage1_target_selection_required",)
    assert result.state_patch["metadata"]["stage1_recon_complete"] is True
    assert result.state_patch["metadata"]["stage1_handoff"]["requires_user_selection"] is True
    assert result.state_patch["next_action"] == "review_stage1_coverage"
    assert called == {"handoff": 0, "model": 0}


def test_open_mode_chooses_once_then_hands_off(monkeypatch) -> None:
    from netsec_control_plane import obligation_runtime

    caller, call, state, called = _decide_caller(monkeypatch, risk_mode="open_mode")
    monkeypatch.setattr(
        obligation_runtime,
        "decide_patch",
        lambda *_args, **_kwargs: {
            "metadata": {
                "obligation_batch": {
                    "selected": ["obligation-a"],
                    "decided_by": "model",
                }
            }
        },
    )

    result = caller(call, state)

    assert result.status == "completed"
    assert result.state_patch["host_run_ids"] == ["host-run-a"]
    assert result.state_patch["metadata"]["stage2_handoff"]["started"] is True
    assert result.state_patch["metadata"]["stage1_recon_complete"] is True
    assert called == {"handoff": 1, "model": 0}


def test_an_operator_recorded_selection_hands_off_without_asking_the_model_again(
    monkeypatch,
) -> None:
    caller, call, state, called = _decide_caller(monkeypatch, risk_mode="manual_review")
    selected_state = state.model_copy(update={"selected_target_ids": ("asset-a",)})

    result = caller(call, selected_state)

    assert result.status == "completed"
    assert result.state_patch["host_run_ids"] == ["host-run-a"]
    assert result.state_patch["metadata"]["stage2_handoff"]["started"] is True
    assert called == {"handoff": 1, "model": 0}


def test_open_mode_batch_with_no_eligible_target_does_not_fall_back_to_every_asset(
    monkeypatch,
) -> None:
    from netsec_control_plane import obligation_runtime

    caller, call, state, called = _decide_caller(monkeypatch, risk_mode="open_mode")

    def _selection(_store, _engagement_id, candidate_state):
        batch = (candidate_state.metadata or {}).get("obligation_batch")
        if isinstance(batch, dict):
            return (), "model_batch_no_eligible_target"
        return ("asset-a",), "stage2_ready"

    def _caller(_call, candidate_state):
        called["handoff"] += 1
        return AgentGraphServiceResult(
            node_id="decide",
            status="completed",
            state_patch={
                "selected_target_ids": [],
                "host_run_ids": [],
                "metadata": dict(candidate_state.metadata or {}),
            },
        )

    monkeypatch.setattr(bridge, "_stage2_eligible_selection", _selection)
    caller = bridge._with_obligation_roles(
        _caller,
        store=_Store(),
        engagement_id="eng-stage1",
        model_hook=lambda _query: {"selected": [], "decided_by": "model"},
        actor="test",
    )
    monkeypatch.setattr(
        obligation_runtime,
        "decide_patch",
        lambda *_args, **_kwargs: {
            "metadata": {
                "obligation_batch": {
                    "selected": ["off-target-obligation"],
                    "decided_by": "model",
                }
            }
        },
    )

    result = caller(call, state)

    assert result.status == "deferred"
    assert result.blockers == ("stage1_model_target_selection_unresolved",)
    assert result.state_patch.get("host_run_ids", []) == []
    assert called["handoff"] == 1


def test_graph_routes_stage1_completion_to_end_even_with_open_obligations() -> None:
    state = NetSecAgentGlobalState(
        metadata={
            "obligation_summary": {
                "obligation_total": 9,
                "open_obligation_count": 9,
            },
            "stage1_recon_complete": True,
        }
    )

    assert route_obligation_graph("decide", state) == "END"


def test_graph_routes_a_parked_stage1_session_to_end_before_any_proof() -> None:
    state = NetSecAgentGlobalState(
        metadata={
            "obligation_summary": {
                "obligation_total": 4,
                "open_obligation_count": 4,
            },
            "stage1_session_boundary_reached": True,
        }
    )

    assert route_obligation_graph("decide", state) == "END"


def test_a_blocked_stage1_without_assets_still_publishes_its_session_boundary(
    monkeypatch,
) -> None:
    caller, call, _state, called = _decide_caller(monkeypatch, risk_mode="open_mode")
    monkeypatch.setattr(
        bridge,
        "_stage1_completion",
        lambda _state: ("blocked", "No usable Stage-1 observation was produced."),
    )
    empty_state = NetSecAgentGlobalState(
        engagement_id="eng-stage1",
        metadata={"risk_mode": "open_mode"},
    )

    result = caller(call, empty_state)

    assert result.status == "blocked"
    assert result.state_patch["metadata"]["stage1_session_boundary_reached"] is True
    assert result.state_patch["metadata"]["stage1_recon_complete"] is False
    assert called == {"handoff": 0, "model": 0}
