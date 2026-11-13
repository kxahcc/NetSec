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
                "target_phase": "l3_safe_validation",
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
    assert projection.evidence_count == 1
    assert projection.evidence[0].artifact_uri == "artifacts/ev_sqli.json"
    assert projection.experiments[0].tool_call_count == 1
    assert projection.subagents[0].agent_id == "subagent_1"
    assert projection.subagents[0].obligation_id == "obligation:sqli"
    assert projection.budget.model_calls == 1
    assert projection.budget.cache_hit_rate == 0.8
    assert projection.budget.cost_usd == 0.01


def test_target_session_projects_loaded_equipment_without_transcript() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-projection",
        host_run_id=RUN_ID,
        target="http://target.test/login.php",
        loaded_skills={
            "file-upload-validation": {
                "name": "file-upload-validation",
                "path": "/skills/file-upload-validation/SKILL.md",
                "summary": "Validate uploads with benign markers.",
                "guidance": "long guidance not needed by the UI",
                "loaded_at_turn": 3,
            }
        },
    )

    projection = build_host_target_session_projection(
        "eng-projection",
        _host_run(),
        _events(),
        target_loop_state=state,
    )

    assert len(projection.loaded_skills) == 1
    assert projection.loaded_skill_count == 1
    assert projection.loaded_skills[0].name == "file-upload-validation"
    assert projection.loaded_skills[0].loaded_at_turn == 3
    assert "long guidance" not in projection.model_dump_json()


def test_target_session_projects_live_surface_coverage() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-projection",
        host_run_id=RUN_ID,
        target="http://target.test/",
        input_points=[
            {
                "endpoint": "http://target.test/item",
                "method": "GET",
                "location": "query",
                "name": "id",
            }
        ],
        discovered_endpoints=[
            {"endpoint": "http://target.test/item", "method": "GET"},
            {"endpoint": "http://target.test/admin", "method": "GET"},
        ],
        visited_endpoints=["http://target.test/item"],
        coverage_gaps={
            "input_point_count": 1,
            "unreviewed_unit_count": 1,
            "discovered_endpoint_count": 2,
            "visited_endpoint_count": 1,
            "unvisited_endpoint_count": 1,
        },
    )

    projection = build_host_target_session_projection(
        "eng-projection",
        _host_run(),
        _events(),
        target_loop_state=state,
    )

    assert projection.input_point_count == 1
    assert projection.unreviewed_input_unit_count == 1
    assert projection.discovered_endpoint_count == 3
    assert projection.visited_endpoint_count == 1
    assert projection.unvisited_endpoint_count == 2
    # The unreviewed input, the visited-but-unreviewed input endpoint, the
    # unvisited endpoint and the observed `id` query semantics are four distinct
    # obligations. Visited is discovery; it is not a completed surface review.
    assert projection.settlement_debt_count == 4
    # The id query shape creates one concrete SQLi review question. The model
    # may test it or explicitly narrow it, but the projection may not hide it.
    assert projection.unresolved_coverage_requirement_count == 1
    assert projection.settlement_complete is False
    assert projection.settlement_debt_count >= 2


def test_projection_exposes_unresolved_durable_mutation_debt() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-projection",
        host_run_id=RUN_ID,
        target="http://target.test/",
        durable_mutations=[
            {
                "mutation_id": "m1",
                "tool_id": "kali_bash_exec",
                "endpoints": ["http://target.test/upload"],
                "cleanup_status": "unresolved",
            }
        ],
    )

    projection = build_host_target_session_projection(
        "eng-projection",
        _host_run(),
        _events(),
        target_loop_state=state,
    )

    assert projection.unresolved_durable_mutation_count == 1
    assert projection.settlement_complete is False
    assert projection.settlement_debt_count == 1


def test_projection_counts_are_canonical_findings_evidence_and_uncovered_inputs() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-projection",
        host_run_id=RUN_ID,
        target="http://target.test/",
        target_state={
            "candidate_surfaces": [
                {
                    "target": "http://target.test/item",
                    "method": "GET",
                    "parameter": "id",
                    "claim_class": "sqli",
                },
                {
                    "target": "http://target.test/search",
                    "method": "GET",
                    "parameter": "q",
                    "claim_class": "xss",
                }
            ]
        },
        evidence_refs=["ev-1"],
        evidence_index={
            "ev-1": {
                "tool_id": "curl_http_probe",
                "target_binding": {"url": "http://target.test/item?id=1"},
            }
        },
        obligations={
            "obligation-with-finding": {
                "status": "accepted",
                "claim_kind": "finding",
                "claim_class": "sqli",
                "target": "http://target.test/item?id=1",
                "method": "GET",
                "parameter": "id",
                "evidence_refs": ["ev-1"],
                "report_fields": {
                    "title": "SQL injection",
                    "description": "The id parameter is injectable.",
                },
            },
            "obligation-missing-report-fields": {
                "status": "accepted",
                "claim_kind": "finding",
                "claim_class": "xss",
                "target": "http://target.test/item?id=1",
                "method": "GET",
                "parameter": "id",
                "evidence_refs": ["ev-1"],
            },
        },
    )

    projection = build_host_target_session_projection(
        "eng-projection",
        _host_run(),
        _events(),
        target_loop_state=state,
    )

    assert projection.accepted_finding_count == 1
    assert projection.evidence_count == 1
    assert projection.uncovered_candidate_input_count == 1
    assert projection.settlement_debt_count >= 1


def test_target_session_reprojects_stale_context_and_tool_paths() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-projection",
        host_run_id=RUN_ID,
        target="http://target.test/",
        input_points=[
            {
                "endpoint": "http://target.test/login.php",
                "method": "POST",
                "location": "body_form",
                "name": "user_token",
                "declared_type": "hidden",
            },
            {
                "endpoint": "http://target.test/item",
                "method": "GET",
                "location": "query",
                "name": "id",
            },
        ],
        discovered_endpoints=[
            {"endpoint": "http://target.test/admin", "method": "GET"},
            {"endpoint": "http://target.test/home/kali/netsec", "method": "GET"},
            {"endpoint": "http://target.test/*", "method": "GET"},
        ],
        visited_endpoints=["http://target.test/item"],
        coverage_gaps={
            "unreviewed_unit_count": 2,
            "unvisited_endpoint_count": 3,
        },
    )

    projection = build_host_target_session_projection(
        "eng-projection",
        _host_run(),
        _events(),
        target_loop_state=state,
    )

    assert projection.unreviewed_input_unit_count == 1
    assert projection.discovered_endpoint_count == 3
    assert projection.visited_endpoint_count == 1
    assert projection.unvisited_endpoint_count == 2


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


def test_same_target_from_an_older_run_cannot_seed_the_new_session() -> None:
    turn, _model_call, _child = _events()
    older = {
        **turn,
        "event_id": "evt_older_run",
        "payload": {
            **turn["payload"],
            "task_id": "host_stage.host-run-older.run_agent",
            "host_run_id": "host-run-older",
        },
    }

    projection = build_host_target_session_projection(
        "eng-projection",
        _host_run(),
        (older,),
    )

    assert projection.accepted_finding_count == 0
    assert projection.obligations == ()
    assert projection.hypotheses == ()
    assert projection.evidence == ()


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


def test_target_loop_keeps_priced_usage_when_checkpoint_omits_cost() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-projection",
        mission_id="mission-1",
        host_run_id=RUN_ID,
        target="http://target.test/login.php",
        model_usage={
            "calls": 1,
            "prompt_tokens": 1000,
            "cached_prompt_tokens": 800,
            "uncached_prompt_tokens": 200,
            "completion_tokens": 100,
        },
    )
    projection = build_host_target_session_projection(
        "eng-projection",
        _host_run(),
        (
            {
                "event_id": "evt_priced_model",
                "event_type": "agent_runtime.model_call_completed",
                "payload": {
                    "task_id": f"host_stage.{RUN_ID}.run_agent",
                    "usage": {
                        "prompt_tokens": 1000,
                        "cached_prompt_tokens": 800,
                        "uncached_prompt_tokens": 200,
                        "completion_tokens": 100,
                        "cost_usd": 0.004,
                    },
                },
            },
        ),
        target_loop_state=state,
    )

    assert projection.budget.cost_usd == 0.004


def test_target_loop_tool_batches_do_not_recount_recent_results() -> None:
    first_batch = {
        "event_id": "evt_batch_1",
        "event_type": "host.tool_batch.completed",
        "engagement_id": "eng-projection",
        "run_id": RUN_ID,
        "payload": {
            "turn_index": 3,
            "recent_results": [
                {
                    "call_id": "call-1",
                    "turn_index": 3,
                    "tool_id": "curl_http_probe",
                    "status": "success",
                },
                {
                    "call_id": "call-0",
                    "turn_index": 2,
                    "tool_id": "web_login_form",
                    "status": "success",
                },
            ],
        },
    }
    second_batch = {
        "event_id": "evt_batch_2",
        "event_type": "host.tool_batch.completed",
        "engagement_id": "eng-projection",
        "run_id": RUN_ID,
        "payload": {
            "turn_index": 4,
            "recent_results": [
                {
                    "call_id": "call-2",
                    "turn_index": 4,
                    "tool_id": "curl_http_probe",
                    "status": "success",
                },
                {
                    "call_id": "call-1",
                    "turn_index": 3,
                    "tool_id": "curl_http_probe",
                    "status": "success",
                },
            ],
        },
    }

    projection = build_host_target_session_projection(
        "eng-projection",
        _host_run(),
        (*_events(), first_batch, second_batch),
    )

    host_batch_calls = [
        item.task_id
        for item in projection.experiments
        if item.task_id.startswith("call-")
    ]
    assert host_batch_calls == ["call-2", "call-1"]
    assert projection.budget.tool_calls == 3


def test_target_state_table_is_authoritative_without_state_in_events() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-projection",
        mission_id="mission-1",
        host_run_id=RUN_ID,
        target="http://target.test/login.php",
        phase_label="validate",
        model_usage={
            "calls": 2,
            "prompt_tokens": 2000,
            "cached_prompt_tokens": 1800,
            "uncached_prompt_tokens": 200,
            "completion_tokens": 100,
            "cost_usd": 0.01,
        },
        budget={"tool_calls_used": 57},
        target_state={
            "candidate_surfaces": [
                {
                    "surface_id": "surface-login",
                    "claim_class": "login_interface",
                    "claim": "Login interface discovered",
                    "evidence_refs": ["ev-login"],
                }
            ]
        },
        obligations={
            "obligation:table": {
                "id": "obligation:table",
                "claim_class": "business_logic",
                "claim_kind": "hypothesis",
                "target": "http://target.test/checkout",
                "status": "needs_evidence",
                "missing": ["differential_pair"],
            },
            "obligation:review": {
                "id": "obligation:review",
                "claim_class": "target_review",
                "claim_kind": "coverage",
                "target": "http://target.test/login.php",
                "status": "accepted",
                "evidence_refs": ["ev-review"],
            },
        },
    )

    projection = build_host_target_session_projection(
        "eng-projection",
        _host_run(),
        (
            {
                "event_id": "evt_checkpoint",
                "event_type": "host.agent_turn.completed",
                "engagement_id": "eng-projection",
                "run_id": RUN_ID,
                "payload": {
                    "host_run_id": RUN_ID,
                    "transition": "agent_turn",
                    "turn_index": 2,
                },
            },
        ),
        target_loop_state=state,
    )

    assert projection.phase == "validate"
    assert projection.open_obligation_count == 1
    assert {item.claim_id for item in projection.obligations} == {
        "obligation:table",
        "obligation:review",
    }
    assert projection.accepted_finding_count == 0
    assert projection.budget.model_calls == 2
    assert projection.budget.tool_calls == 57
    assert projection.hypotheses[0].hypothesis_id == "surface-login"
    assert projection.hypotheses[0].status == "context_only"
