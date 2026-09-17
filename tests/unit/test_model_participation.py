"""F15/F16: the model's routing participation is visible, and a rejection is fed back.

Every failure mode used to look the same from outside -- an empty patch.  That hid
a real defect: the only call site for the routing patch sat inside a node that is
not a decision point, so with routing enabled the model's proposal was never
applied and nothing said so.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.state import NetSecAgentGlobalState  # noqa: E402
from netsec_control_plane.agent_framework_bridge import resolve_global_model_route  # noqa: E402
from netsec_control_plane.model_participation import (  # noqa: E402
    collect_model_route_decisions,
    summarize_model_participation,
)


class _Event:
    def __init__(self, payload: dict) -> None:
        self.event_type = "agent_framework.service_handler_executed"
        self.payload = payload


def _state(*, metrics: dict | None = None, **metadata) -> NetSecAgentGlobalState:
    return NetSecAgentGlobalState(
        engagement_id="eng-1",
        metadata=dict(metadata),
        metrics=dict(metrics or {}),
    )


def _decision_event(node_id: str, outcome: str, **over) -> _Event:
    decision = {"node_id": node_id, "outcome": outcome, "proposed": "", "legal": [], "reason": ""}
    decision.update(over)
    return _Event({"node_id": node_id, "audit_payload": {"model_route_decision": decision}})


# --- the decision itself ------------------------------------------------------


def test_a_legal_proposal_at_a_decision_point_is_applied() -> None:
    patch, decision = resolve_global_model_route(
        "scope_confirmation",
        _state(model_routing_enabled=True),
        model_routing_enabled=True,
        legal_conditions=("web_asset_discovery", "target_selection"),
        proposal_fn=lambda _n, _p, _l: "target_selection",
    )
    assert patch == {"model_next_proposal": "target_selection"}
    assert decision["outcome"] == "present"


def test_a_non_decision_point_is_recorded_as_such_and_patched_never() -> None:
    patch, decision = resolve_global_model_route(
        # F77: `stage1_summary` is a decision point now (hand off to Stage 2 or
        # keep mapping).  Use a node that is genuinely not one: `asset_review`'s
        # only alternative is the operator's approval, which the run already
        # recorded.
        "asset_review",
        _state(model_routing_enabled=True),
        model_routing_enabled=True,
        legal_conditions=("web_asset_discovery",),
        proposal_fn=lambda _n, _p, _l: "web_asset_discovery",
    )
    assert patch == {}
    # This is the defect the reading exposed: the old call site sat here.
    assert decision["outcome"] == "not_a_decision_point"


def test_disabled_absent_illegal_and_error_are_told_apart() -> None:
    legal = ("web_asset_discovery", "target_selection")
    _patch, disabled = resolve_global_model_route(
        "scope_confirmation",
        _state(),
        model_routing_enabled=False,
        legal_conditions=legal,
        proposal_fn=lambda _n, _p, _l: "target_selection",
    )
    assert disabled["outcome"] == "routing_disabled"

    _patch, absent = resolve_global_model_route(
        "scope_confirmation",
        _state(model_routing_enabled=True),
        model_routing_enabled=True,
        legal_conditions=legal,
        proposal_fn=lambda _n, _p, _l: "",
    )
    assert absent["outcome"] == "absent"

    _patch, illegal = resolve_global_model_route(
        "scope_confirmation",
        _state(model_routing_enabled=True),
        model_routing_enabled=True,
        legal_conditions=legal,
        proposal_fn=lambda _n, _p, _l: "delete_everything",
    )
    assert illegal["outcome"] == "illegal"
    assert illegal["legal"] == list(legal)

    def _boom(_n, _p, _l):
        raise RuntimeError("router exploded")

    _patch, error = resolve_global_model_route(
        "scope_confirmation",
        _state(model_routing_enabled=True),
        model_routing_enabled=True,
        legal_conditions=legal,
        proposal_fn=_boom,
    )
    assert error["outcome"] == "error"
    assert "router exploded" in error["reason"]


def test_the_previous_rejection_is_shown_to_the_model() -> None:
    """F16: the next ask carries what the model got wrong, not just the legal set."""

    seen: dict = {}

    def _router(_node, payload, _legal):
        seen.update(payload)
        return "web_asset_discovery"

    state = _state(
        model_routing_enabled=True,
        model_route_last_rejection={
            "node_id": "scope_confirmation",
            "outcome": "illegal",
            "proposed": "delete_everything",
            "legal": ["web_asset_discovery", "target_selection"],
            "reason": "the proposal is not one of the legal transitions",
        },
    )
    resolve_global_model_route(
        "scope_confirmation",
        state,
        model_routing_enabled=True,
        legal_conditions=("web_asset_discovery", "target_selection"),
        proposal_fn=_router,
    )
    assert seen["previous_rejection"]["proposed"] == "delete_everything"
    assert "legal" in seen["previous_rejection"]


# --- the readings -------------------------------------------------------------


def test_the_readings_count_every_outcome_and_name_the_alarms() -> None:
    events = [
        _decision_event("stage1_summary", "not_a_decision_point"),
        _decision_event("scope_confirmation", "absent", reason="said nothing"),
        _decision_event("scope_confirmation", "present", proposed="web_asset_discovery"),
        _decision_event("scope_confirmation", "illegal", proposed="nonsense"),
        _decision_event("scope_confirmation", "present", proposed="web_asset_discovery"),
    ]
    summary = summarize_model_participation(events)
    assert summary["model_route_decision_count"] == 5
    assert summary["model_proposal_present_count"] == 2
    assert summary["model_proposal_absent_count"] == 1
    assert summary["model_proposal_illegal_count"] == 1
    # Two recoveries: the present after the absent, and the present after the illegal.
    assert summary["model_proposal_recovered_count"] == 2
    assert any("scope_confirmation" in alarm and "absent" in alarm for alarm in summary["model_route_alarms"])
    assert any("illegal" in alarm for alarm in summary["model_route_alarms"])
    # A non-decision-point visit is counted, never alarmed.
    assert not any("stage1_summary" in alarm for alarm in summary["model_route_alarms"])


def test_no_decisions_at_all_is_a_visible_zero_not_an_error() -> None:
    summary = summarize_model_participation([])
    assert summary["model_route_decision_count"] == 0
    assert summary["model_proposal_recovered_count"] == 0
    assert summary["model_route_alarms"] == []
    assert collect_model_route_decisions([]) == []
