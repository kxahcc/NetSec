from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_agent_framework.host_target_loop import (  # noqa: E402
    AGENT_TURN,
    FINISH,
    HUMAN_GATE,
    INITIALIZE,
    TOOL_ACTIONS,
    VERIFY_CLAIMS,
    HostTargetLoopState,
    build_host_target_agent_loop_graph_spec,
    open_obligation_ids,
    validate_agent_decision_turn,
)


def _state(**updates) -> HostTargetLoopState:
    values = {
        "engagement_id": "eng-loop",
        "host_run_id": "host-loop",
        "target": "http://target.test/",
        "obligations": {
            "obligation:custom": {
                "id": "obligation:custom",
                "class": "target_specific_abuse",
                "status": "pending",
            }
        },
    }
    values.update(updates)
    return HostTargetLoopState(**values)


def test_host_loop_is_one_target_session_not_a_stage_pipeline() -> None:
    graph = build_host_target_agent_loop_graph_spec()

    assert [node.node_id for node in graph.nodes] == [
        INITIALIZE,
        AGENT_TURN,
        TOOL_ACTIONS,
        HUMAN_GATE,
        VERIFY_CLAIMS,
        FINISH,
    ]
    assert graph.entrypoint == INITIALIZE
    assert graph.terminal_nodes == (FINISH,)
    assert len(graph.edges) < 16
    assert graph.metadata["stage_boundary"] == "target_session_agent_loop"


def test_agent_turn_can_batch_independent_tools() -> None:
    state, condition = validate_agent_decision_turn(
        _state(),
        {
            "decision": "execute_tools",
            "phase_label": "validate",
            "tool_calls": [
                {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/a"}},
                {"tool_id": "browser_verify", "arguments": {"url": "http://target.test/b"}},
            ],
        },
    )

    assert condition == "execute_tools"
    assert len(state.pending_tool_calls) == 2
    assert state.phase_label == "validate"


def test_claim_submission_goes_to_independent_judge() -> None:
    state, condition = validate_agent_decision_turn(
        _state(),
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:custom",
                    "evidence_ref": "ev_target",
                    "claim": "custom effect reproduced",
                }
            ],
        },
    )

    assert condition == "submit_claims"
    assert state.claim_submissions[0]["evidence_ref"] == "ev_target"


def test_finish_is_blocked_while_required_obligations_are_open() -> None:
    state = _state()

    assert open_obligation_ids(state) == ("obligation:custom",)
    try:
        validate_agent_decision_turn(state, {"decision": "finish"})
    except ValueError as exc:
        assert "forbidden" in str(exc)
    else:  # pragma: no cover - assertion guard
        raise AssertionError("an open target obligation must block finish")


def test_finish_is_allowed_after_terminal_obligations() -> None:
    state = _state(
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "accepted",
                "retry_open": False,
            }
        }
    )

    finished, condition = validate_agent_decision_turn(
        state,
        {"decision": "finish"},
    )

    assert condition == "finish"
    assert finished.turn_index == 1
