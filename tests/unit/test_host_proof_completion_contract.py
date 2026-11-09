from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_target_loop import (  # noqa: E402
    HostTargetLoopState,
    settlement_reading,
    validate_agent_decision_turn,
)


def _state(**overrides):
    payload = {
        "engagement_id": "eng-proof-contract",
        "host_run_id": "run-proof-contract",
        "target": "http://target.test/",
        "risk_mode": "open_mode",
    }
    payload.update(overrides)
    return HostTargetLoopState(**payload)


def test_finish_rejects_an_unresolved_semantic_mechanism() -> None:
    state = _state(
        input_points=[
            {
                "endpoint": "http://target.test/item",
                "method": "GET",
                "location": "query",
                "name": "id",
            }
        ]
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {"decision": "finish"},
    )
    assert condition == ""
    assert updated.loop_condition != "finish"


def test_finish_rejects_an_open_blocked_surface_review() -> None:
    state = _state(
        discovered_endpoints=[
            {"endpoint": "http://target.test/admin", "method": "POST"}
        ],
        surface_review_records=[
            {
                "endpoint": "http://target.test/admin",
                "method": "POST",
                "disposition": "blocked",
                "basis": ["the form changes account state"],
                "evidence_refs": ["ev-form"],
                "reason": "No verified rollback was available before freeze.",
            }
        ],
    )

    updated, condition = validate_agent_decision_turn(
        state,
        {"decision": "finish"},
    )
    assert condition == ""
    assert updated.loop_condition != "finish"


def test_seen_endpoint_alone_does_not_make_the_frontier_complete() -> None:
    state = _state(
        discovered_endpoints=[
            {"endpoint": "http://target.test/item", "method": "GET"}
        ],
        visited_endpoints=["http://target.test/item"],
    )

    reading = settlement_reading(state)

    assert reading["complete"] is False
    assert reading["counts"]["unvisited_surface_endpoints"] == 1
