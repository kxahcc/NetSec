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
    HostTargetLoopRunner,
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
    assert all(call["call_id"] for call in state.pending_tool_calls)
    assistant = next(row for row in state.transcript if row.get("role") == "assistant")
    assert [row["id"] for row in assistant["tool_calls"]] == [
        call["call_id"] for call in state.pending_tool_calls
    ]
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


def test_model_cannot_mark_an_obligation_terminal_without_the_judge() -> None:
    try:
        validate_agent_decision_turn(
            _state(),
            {
                "decision": "finish",
                "obligation_updates": [
                    {
                        "id": "obligation:custom",
                        "status": "accepted",
                    }
                ],
            },
        )
    except ValueError as exc:
        assert "judge" in str(exc)
    else:  # pragma: no cover - assertion guard
        raise AssertionError("a proving Agent must not author its own terminal verdict")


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


def test_shadow_runner_completes_tool_claim_verify_loop() -> None:
    turns = iter(
        (
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/item"},
                    }
                ],
            },
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:custom",
                        "evidence_ref": "ev_tool",
                    }
                ],
            },
            {"decision": "finish"},
        )
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(turns),
        execute_tools=lambda calls, _state: (
            {
                "tool_id": calls[0]["tool_id"],
                "status": "completed",
                "evidence_refs": ["ev_tool"],
            },
        ),
        verify_claims=lambda claims, _state: (
            {
                "obligation_id": claims[0]["obligation_id"],
                "status": "accepted",
                "evidence_ref": claims[0]["evidence_ref"],
                "reason": "target effect reproduced",
            },
        ),
        max_turns=8,
    )

    result = runner.run(_state())

    assert result.status == "finished"
    assert result.state.turn_index == 3
    assert result.state.evidence_refs == ["ev_tool"]
    assert result.state.obligations["obligation:custom"]["status"] == "accepted"


def test_shadow_runner_returns_waiting_gate_without_losing_state() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "request_gate",
            "phase_label": "exploit",
            "pending_gate": {
                "gate_type": "high_risk_action",
                "reason": "bounded exploit execution requires approval",
            },
        },
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )

    result = runner.run(_state())

    assert result.status == "waiting_gate"
    assert result.state.pending_gate["gate_type"] == "high_risk_action"
    assert result.state.phase_label == "exploit"


def test_shadow_runner_fails_closed_on_invalid_judge_verdict() -> None:
    turns = iter(
        (
            {
                "decision": "submit_claims",
                "claim_submissions": [{"obligation_id": "obligation:custom"}],
            },
        )
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(turns),
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: ({"status": "accepted"},),
    )

    result = runner.run(_state())

    assert result.status == "failed"
    assert result.reason == "claim_judge_contract_invalid"


def test_shadow_runner_has_a_turn_budget() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "execute_tools",
            "tool_calls": [{"tool_id": "curl_http_probe", "arguments": {}}],
        },
        execute_tools=lambda _calls, _state: ({"status": "completed"},),
        verify_claims=lambda _claims, _state: (),
        max_turns=1,
    )

    result = runner.run(_state())

    assert result.status == "budget_exhausted"
    assert result.reason == "max_turns_exhausted"
