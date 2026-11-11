from __future__ import annotations

from agent.core.context import _slim_v2_agent_context_for_delta, _stable_v2_agent_context
from agent.core.v2_context import compose_v2_system_context, summarize_v2_agent_context


def test_v2_context_bridge_reads_the_target_session_state() -> None:
    payload = {
        "schema_version": "netsec.agent_context/1",
        "engagement_id": "eng-target-context-1",
        "agent_role": "host_pentest",
        "current_phase": "validate",
        "host_run": {"run_id": "host-run-1", "status": "running"},
        "host_target_framework": {
            "schema_version": "netsec.host_target_framework_context/1",
            "engagement_id": "eng-target-context-1",
            "run_id": "host-run-1",
            "agent_context_fingerprint": "ctx-target-1",
            "materialized_task_ids": ["host_target.eng-target-context-1.host-run-1.run_agent"],
            "state": {
                "target": "http://dvwa.local",
                "phase_label": "validate",
                "loop_condition": "execute_tools",
                "terminal_status": "",
                "risk_mode": "open",
                "obligations": {
                    "obligation-open": {"status": "testing"},
                    "obligation-accepted": {"status": "accepted"},
                },
                "hypotheses": [{"id": "hypothesis-1"}],
                "evidence_refs": ["ev-1", "ev-2"],
                "coverage_gaps": {"unreviewed_unit_count": 2},
                "pending_gate": {"gate_id": "gate-1"},
                "last_decision": {"decision": "execute_tools"},
            },
        },
    }

    summary = summarize_v2_agent_context(payload)

    assert summary is not None
    assert "host_stage_framework" not in summary
    target = summary["host_target_framework"]
    assert target["target"] == "http://dvwa.local"
    assert target["phase_label"] == "validate"
    assert target["obligation_count"] == 2
    assert target["open_obligation_count"] == 1
    assert target["accepted_obligation_count"] == 1
    assert target["coverage_debt_count"] == 2

    prompt = compose_v2_system_context(summary)
    assert "host_target_framework target=http://dvwa.local phase=validate" in prompt
    assert "host_target_work obligations=2 open=1 accepted=1" in prompt
    assert "host_stage_framework" not in prompt

    stable = _stable_v2_agent_context(summary)
    delta = _slim_v2_agent_context_for_delta(summary)
    assert stable["host_target_framework"]["run_id"] == "host-run-1"
    assert "phase_label" not in stable["host_target_framework"]
    assert delta["host_target_framework"]["phase_label"] == "validate"
    assert delta["host_target_framework"]["open_obligation_count"] == 1
