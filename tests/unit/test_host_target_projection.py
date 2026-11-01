from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_target_loop import HostTargetLoopState  # noqa: E402
from netsec_control_plane.host_target_projection import (  # noqa: E402
    build_host_target_session_projection,
)


RUN_ID = "host-run-1"


def _host_run():
    return SimpleNamespace(
        run_id=RUN_ID,
        status=SimpleNamespace(value="running"),
        handoff=SimpleNamespace(
            risk_mode=SimpleNamespace(value="open_mode"),
            target=SimpleNamespace(
                url="http://target.test/login.php",
                host="target.test",
                ip="127.0.0.1",
            ),
            scope_snapshot=SimpleNamespace(snapshot_id="scope-1"),
        ),
    )


def _events() -> tuple[dict, ...]:
    turn = {
        "event_id": "evt_turn",
        "event_type": "agent_runtime.tool_loop_turn_recorded",
        "created_at": "2026-11-02T10:00:00Z",
        "payload": {
            "task_id": f"host_stage.{RUN_ID}.run_agent",
            "host_run_id": RUN_ID,
            "status": "running",
            "summary": "tested the SQL injection hypothesis",
            "tool_calls": [{"tool_id": "sqlmap_safe_probe"}],
            "evidence_ref_ids": ["ev_sqli"],
            "evidence_judgements": [
                {
                    "claim": "SQL injection in the id parameter",
                    "class": "sqli",
                    "target": "http://target.test/item?id=1",
                    "evidence_ref": "ev_sqli",
                    "status": "confirmed",
                    "evidence_shape": "differential",
                }
            ],
            "tool_result_envelopes": [
                {
                    "envelope_id": "toolenv_sqli",
                    "tool_id": "sqlmap_safe_probe",
                    "target_binding": {"url": "http://target.test/item?id=1"},
                    "evidence_refs": [
                        {
                            "evidence_id": "ev_sqli",
                            "artifact_uri": "artifacts/ev_sqli.json",
                            "artifact_hash": "sha256:abc",
                            "observed_at": "2026-11-02T10:00:00Z",
                            "target_binding": {"url": "http://target.test/item?id=1"},
                        }
                    ],
                }
            ],
            "metadata": {
                "host_stage_node": "l3_safe_validation",
                "hypotheses": [
                    {
                        "id": "hyp-sqli",
                        "class": "sqli",
                        "claim": "id is injectable",
                        "status": "testing",
                        "evidence_refs": ["ev_sqli"],
                    }
                ],
            },
        },
    }
    model_call = {
        "event_id": "evt_model",
        "event_type": "agent_runtime.model_call_completed",
        "payload": {
            "task_id": f"host_stage.{RUN_ID}.run_agent",
            "usage": {
                "prompt_tokens": 10_000,
                "cached_prompt_tokens": 8_000,
                "uncached_prompt_tokens": 2_000,
                "completion_tokens": 500,
                "cost_usd": 0.01,
            },
        },
    }
    child = {
        "event_id": "evt_child",
        "event_type": "agent_runtime.task_created",
        "payload": {
            "task": {
                "task_id": "task.child",
                "title": "SQLi verifier",
                "objective": "verify id injection",
                "status": "ready",
                "parent_task_id": f"host_stage.{RUN_ID}.run_agent",
                "metadata": {
                    "source": "agent_spawn",
                    "agent_graph_agent_id": "subagent_1",
                    "obligation_id": "obligation:sqli",
                },
            }
        },
    }
    return turn, model_call, child


def test_target_session_uses_one_bounded_projection() -> None:
    projection = build_host_target_session_projection(
        "eng-projection",
        _host_run(),
        _events(),
    )

    assert projection.target == "http://target.test/login.php"
    assert projection.phase == "l3_safe_validation"
    assert projection.status == "running"
    assert projection.registered_obligation_count >= 1
    assert projection.accepted_finding_count == 1
    assert projection.hypotheses[0].hypothesis_id == "hyp-sqli"
    assert projection.evidence[0].evidence_id == "ev_sqli"
    assert projection.evidence[0].artifact_uri == "artifacts/ev_sqli.json"
    assert projection.experiments[0].tool_call_count == 1
    assert projection.subagents[0].agent_id == "subagent_1"
    assert projection.subagents[0].obligation_id == "obligation:sqli"
    assert projection.budget.model_calls == 1
    assert projection.budget.cache_hit_rate == 0.8
    assert projection.budget.cost_usd == 0.01


def test_target_session_filters_records_from_other_host_runs() -> None:
    unrelated = {
        "event_id": "evt_other",
        "event_type": "agent_runtime.model_call_completed",
        "payload": {
            "task_id": "host_stage.host-run-other.run_agent",
            "usage": {"prompt_tokens": 99_999},
        },
    }

    projection = build_host_target_session_projection(
        "eng-projection",
        _host_run(),
        (*_events(), unrelated),
    )

    assert projection.budget.prompt_tokens == 10_000


def test_terminal_event_does_not_rewind_the_target_phase() -> None:
    projection = build_host_target_session_projection(
        "eng-projection",
        _host_run(),
        (
            *_events(),
            {
                "event_id": "evt_checkpoint",
                "event_type": "host.resume_prepared",
                "payload": {
                    "host_run_id": RUN_ID,
                    "current_phase": "host_checkpoint_resume",
                },
            },
        ),
    )

    assert projection.phase == "host_checkpoint_resume"


def test_target_loop_checkpoint_is_the_authoritative_workboard() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-projection",
        mission_id="mission-1",
        host_run_id=RUN_ID,
        target="http://target.test/login.php",
        phase_label="validate",
        model_usage={
            "calls": 3,
            "prompt_tokens": 3000,
            "cached_prompt_tokens": 2400,
            "uncached_prompt_tokens": 600,
            "completion_tokens": 300,
            "cost_usd": 0.02,
        },
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "claim_class": "custom_business_logic",
                "claim_kind": "hypothesis",
                "target": "http://target.test/checkout",
                "status": "needs_evidence",
                "missing": ["counterexample"],
                "evidence_refs": [],
            }
        },
    )
    projection = build_host_target_session_projection(
        "eng-projection",
        _host_run(),
        (
            *_events(),
            {
                "event_id": "evt_target_turn",
                "event_type": "host.agent_turn.completed",
                "engagement_id": "eng-projection",
                "run_id": RUN_ID,
                "payload": {"state": state.model_dump(mode="json")},
            },
        ),
    )

    assert projection.phase == "validate"
    assert projection.open_obligation_count == 1
    assert projection.obligations[0].claim_class == "custom_business_logic"
    assert projection.obligations[0].missing == ("counterexample",)
    assert projection.budget.model_calls == 3
    assert projection.budget.cache_hit_rate == 0.8
    assert projection.budget.cost_usd == 0.02
