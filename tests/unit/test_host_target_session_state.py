from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_target_loop import HostTargetLoopState  # noqa: E402
from netsec_control_plane.host_target_session import (  # noqa: E402
    build_initial_host_target_state,
    host_target_event_payload,
    latest_host_target_state,
)
from netsec_control_plane.agent_task_contract import host_target_task_id  # noqa: E402
from netsec_control_plane.agent_worker_daemon import (  # noqa: E402
    _is_host_graph_runtime_task,
)
from netsec_control_plane.operator_intake import (  # noqa: E402
    OperatorIntakeRequest,
    build_operator_intake_plan,
)


def _host_run():
    hypothesis = SimpleNamespace(
        hypothesis_id="hyp-sqli",
        claim_code="sqli",
        claim="id is injectable",
        target_binding="http://target.test/item?id=1",
        why=("differential response",),
        evidence_criteria=("stable boolean difference",),
        falsification_criteria=("identical baseline and probe",),
        suggested_probes=("sqlmap_safe_probe",),
        required_depth="l3",
        evidence_refs=(),
    )
    candidate = SimpleNamespace(
        finding_id="finding-login",
        category="auth",
        channel_type="login",
        title="Login endpoint is reachable",
        url="http://target.test/login.php",
        param="username",
        method="POST",
        evidence_refs=(),
    )
    handoff = SimpleNamespace(
        target=SimpleNamespace(
            asset_id="asset-1",
            url="http://target.test/login.php",
            host="target.test",
            ip="127.0.0.1",
            port=80,
            service="http",
        ),
        scope_snapshot=SimpleNamespace(
            snapshot_id="scope-1",
            engagement_id="eng-1",
            objectives="Validate an unknown custom vulnerability class.",
            proof_channels=(),
        ),
        risk_mode=SimpleNamespace(value="open_mode"),
        approved_asset_ids=("asset-1",),
        service_findings=({"service": "http"},),
        attack_paths=(),
        asm_hypotheses=(hypothesis,),
        hypotheses=(candidate,),
        evidence_refs=(),
        chain_evidence_refs=(),
    )
    return SimpleNamespace(
        engagement_id="eng-1",
        mission_id="mission-1",
        run_id="run-1",
        handoff=handoff,
    )


def test_initial_state_preserves_unknown_hypotheses_and_target_context() -> None:
    state = build_initial_host_target_state(_host_run(), task=None)

    assert state.target == "http://target.test/login.php"
    assert state.risk_mode == "open_mode"
    assert state.budget["preflight_strict"] is True
    assert len(state.obligations) == 1
    obligation = next(iter(state.obligations.values()))
    assert obligation["claim_class"] == "target_review"
    assert obligation["claim_kind"] == "coverage"
    assert {
        row["claim_class"] for row in state.target_state["candidate_surfaces"]
    } == {"sqli", "auth"}
    assert state.hypotheses == []
    assert state.target_state["service_findings"] == [{"service": "http"}]
    assert not any(row.get("name") == "username" for row in state.input_points)
    assert any(
        row["target"] == "http://target.test/login.php"
        and row["claim_class"] == "auth"
        for row in state.target_state["candidate_surfaces"]
    )
    assert {
        row["endpoint"] for row in state.discovered_endpoints
    } >= {
        "http://target.test/login.php",
        "http://target.test/item",
    }


def test_ordinary_target_path_never_injects_a_benchmark_objective() -> None:
    state = build_initial_host_target_state(_host_run(), task=None)

    assert state.objective_contract == {}
    assert state.objective_scope["benchmark_mode"] is False
    assert state.objective_scope["benchmark_adapter"] == {}


def test_explicit_benchmark_scope_supplies_the_objective_contract() -> None:
    host_run = _host_run()
    host_run.handoff.scope_snapshot.benchmark_mode = True
    host_run.handoff.scope_snapshot.benchmark_adapter = {
        "adapter_id": "generic.flag",
        "target": "http://target.test/",
        "objective": "Recover and submit the flag.",
        "proof_channel": "http://proof.test/upload",
        "proof_payload_contract": {"flag": "flag_value"},
        "success_assertions": ("proof sink accepts the flag",),
        "cleanup_requirements": (),
        "oracle_url": "http://proof.test/check",
        "oracle_method": "GET",
        "oracle_response_contract": {
            "source": "poll",
            "response_kind": "json",
            "verdict_path": "/accepted",
            "accepted_values": [True],
            "rejected_values": [False],
        },
    }
    host_run.handoff.scope_snapshot.proof_channels = (
        "http://proof.test/upload",
    )

    state = build_initial_host_target_state(host_run, task=None)

    assert state.objective_contract["adapter_id"] == "generic.flag"
    assert state.objective_contract["proof_channel"] == "http://proof.test/upload"
    assert state.objective_contract["proof_payload_mode"] == "required_keys"
    assert state.objective_contract["oracle_url"] == "http://proof.test/check"
    assert state.objective_contract["oracle_response_contract"][
        "verdict_path"
    ] == "/accepted"
    assert state.objective_contract["accepted_claim_kinds"] == [
        "finding",
        "observation",
        "objective",
    ]


def test_scheme_less_candidate_surface_is_bound_to_the_approved_origin() -> None:
    host_run = _host_run()
    host_run.handoff.asm_hypotheses = ()
    host_run.handoff.hypotheses = (
        SimpleNamespace(
            finding_id="finding-cookie-flags",
            category="exposed-config",
            channel_type="candidate",
            title="Cookie flags should be reviewed",
            url="target.test",
            param="",
            method="",
            evidence_refs=(),
        ),
    )

    state = build_initial_host_target_state(host_run, task=None)
    surface = next(
        row
        for row in state.target_state["candidate_surfaces"]
        if row["surface_id"] == "finding-cookie-flags"
    )

    assert surface["target"] == "http://target.test"
    assert surface["method"] == "GET"
    assert any(
        row["endpoint"] == "http://target.test" for row in state.discovered_endpoints
    )


def test_asm_and_candidate_rows_with_the_same_default_surface_are_merged() -> None:
    host_run = _host_run()
    host_run.handoff.asm_hypotheses = (
        SimpleNamespace(
            hypothesis_id="hyp-login",
            claim_code="auth",
            claim="Login form is reachable",
            target_binding="http://target.test/login.php",
            why=("login form observed",),
            evidence_criteria=(),
            falsification_criteria=(),
            suggested_probes=(),
            required_depth="l1",
            evidence_refs=(),
        ),
    )
    host_run.handoff.hypotheses = (
        SimpleNamespace(
            finding_id="finding-login",
            category="auth",
            channel_type="login_form",
            title="Login form is reachable",
            url="http://target.test/login.php",
            param="",
            method="GET",
            evidence_refs=(),
        ),
    )

    state = build_initial_host_target_state(host_run, task=None)
    surfaces = [
        row
        for row in state.target_state["candidate_surfaces"]
        if row["target"] == "http://target.test/login.php"
    ]

    assert len(surfaces) == 1
    assert surfaces[0]["source"] == "candidate_finding"
    assert surfaces[0]["method"] == "GET"


def test_stage1_evidence_retains_unique_target_provenance_for_later_reads() -> None:
    host_run = _host_run()
    evidence_ref = SimpleNamespace(
        evidence_id="ev-login",
        artifact_uri="runtime/evidence/login.json",
        artifact_hash="sha256:login",
        observed_at=None,
    )
    host_run.handoff.asm_hypotheses = ()
    host_run.handoff.evidence_refs = (evidence_ref,)
    host_run.handoff.hypotheses = (
        SimpleNamespace(
            finding_id="finding-login-only",
            category="auth",
            channel_type="login_form",
            title="Login form observed",
            url="http://target.test/login.php",
            param="username,password",
            method="POST",
            evidence_refs=(evidence_ref,),
        ),
    )

    state = build_initial_host_target_state(host_run, task=None)

    assert state.evidence_index["ev-login"]["target_binding"] == {
        "url": "http://target.test/login.php"
    }


def test_scheme_less_candidate_from_another_origin_is_not_promoted_into_scope() -> None:
    host_run = _host_run()
    host_run.handoff.asm_hypotheses = ()
    host_run.handoff.hypotheses = (
        SimpleNamespace(
            finding_id="finding-external",
            category="exposed-config",
            channel_type="candidate",
            title="External configuration lead",
            url="outside.test/config",
            param="",
            method="GET",
            evidence_refs=(),
        ),
    )

    state = build_initial_host_target_state(host_run, task=None)

    assert not any(
        row["surface_id"] == "finding-external"
        for row in state.target_state["candidate_surfaces"]
    )
    assert not any(
        str(row.get("endpoint") or "").startswith("http://outside.test")
        for row in state.discovered_endpoints
    )


def test_intake_depth_reaches_host_completion_policy() -> None:
    plan = build_operator_intake_plan(
        OperatorIntakeRequest(
            message="Perform authorized deep impact validation against the lab.",
            explicit_targets=("https://target.test/",),
            requested_intensity="deep",
            risk_mode="open_mode",
        )
    )

    state = build_initial_host_target_state(
        _host_run(),
        task={"metadata": dict(plan.agent_context_defaults)},
    )

    assert plan.agent_context_defaults["requested_depth"] == "impact"
    assert state.completion_policy.requested_depth == "impact"
    assert state.completion_policy.deferred_endpoint_priority_floor == 10
    assert state.completion_policy.mode == "risk_saturation"


def test_serialized_completion_policy_is_the_initial_state_authority() -> None:
    state = build_initial_host_target_state(
        _host_run(),
        task={
            "metadata": {
                "requested_intensity": "deep",
                "completion_policy": {
                    "schema_version": "netsec.host_completion_policy/1",
                    "mode": "coverage_complete",
                    "requested_depth": "discovery",
                    "deferred_endpoint_priority_floor": 55,
                    "defer_visited_static_surfaces": False,
                    "allow_partial_completion": False,
                    "blocking_debt_kinds": ["proof", "mechanism"],
                },
            }
        },
    )

    assert state.completion_policy.mode == "coverage_complete"
    assert state.completion_policy.requested_depth == "discovery"
    assert state.completion_policy.allow_partial_completion is False


def test_chinese_operator_classes_become_completion_obligations() -> None:
    host_run = _host_run()
    host_run.handoff.scope_snapshot.objectives = (
        "覆盖 SQLi、命令注入、文件上传、文件包含、XSS、CSRF 等适用类别。"
    )

    state = build_initial_host_target_state(host_run, task=None)

    classes = {
        str(row.get("claim_class") or "")
        for row in state.obligations.values()
    }
    assert {
        "sqli",
        "command_injection",
        "file_upload",
        "path_traversal",
        "xss",
        "csrf",
    } <= classes
    assert state.objective_scope["explicit"] is True


def test_asm_candidate_surfaces_do_not_auto_open_proof_obligations() -> None:
    host_run = _host_run()
    host_run.handoff.hypotheses = (
        SimpleNamespace(
            finding_id="finding-hyp-sqli",
            category="sqli",
            channel_type="query",
            title="id is injectable",
            url="http://target.test/item?id=1",
            param="id",
            method="GET",
            evidence_refs=(),
        ),
    )

    state = build_initial_host_target_state(host_run, task=None)

    assert len(state.obligations) == 1
    obligation = next(iter(state.obligations.values()))
    assert obligation["claim_class"] == "target_review"
    assert obligation["claim_kind"] == "coverage"
    assert state.hypotheses == []
    surface_ids = {
        row["surface_id"] for row in state.target_state["candidate_surfaces"]
    }
    assert {"hyp-sqli", "finding-hyp-sqli"} <= surface_ids
    assert all(
        not obligation_id.startswith("obligation:hypothesis:")
        for obligation_id in state.obligations
    )


def test_only_observed_query_parameters_become_initial_input_surfaces() -> None:
    host_run = _host_run()
    host_run.handoff.hypotheses = (
        SimpleNamespace(
            finding_id="finding-search",
            category="xss",
            channel_type="reflected",
            title="Search reflects the query",
            url="http://target.test/search?q=test",
            param="q",
            method="GET",
            evidence_refs=(),
        ),
    )

    state = build_initial_host_target_state(host_run, task=None)

    assert any(
        row["endpoint"] == "http://target.test/search"
        and row["location"] == "query"
        and row["name"] == "q"
        and row["source_kind"] == "stage1_candidate_observation"
        for row in state.input_points
    )


def test_initial_state_applies_required_prerequisite_and_excluded_scope() -> None:
    host_run = _host_run()
    host_run.handoff.scope_snapshot.objectives = (
        "Only test SQL injection; authentication is a prerequisite; "
        "do not test XSS."
    )
    host_run.handoff.hypotheses = (
        SimpleNamespace(
            finding_id="finding-auth",
            category="auth",
            channel_type="login",
            title="Authentication surface",
            url="http://target.test/login.php",
            param="username",
            method="POST",
            evidence_refs=(),
        ),
        SimpleNamespace(
            finding_id="finding-xss",
            category="xss",
            channel_type="reflected",
            title="Potential reflected XSS",
            url="http://target.test/search",
            param="q",
            method="GET",
            evidence_refs=(),
        ),
    )

    state = build_initial_host_target_state(host_run, task=None)
    by_class = {
        row["claim_class"]: row for row in state.obligations.values()
    }

    assert set(by_class) == {"sqli"}
    assert by_class["sqli"]["status"] == "pending"
    assert state.target_state["prerequisite_context"][0][
        "claim_class"
    ] == "auth"
    assert any(
        row["claim_class"] == "auth"
        for row in state.target_state["candidate_surfaces"]
    )
    assert state.target_state["excluded_surface_candidates"][0][
        "claim_class"
    ] == "xss"
    assert state.objective_scope["required_categories"] == ["sqli"]
    assert state.objective_scope["prerequisite_categories"] == ["auth"]


def test_negative_only_objective_keeps_general_work_but_excludes_named_class() -> None:
    host_run = _host_run()
    host_run.handoff.scope_snapshot.objectives = "Do not test XSS."
    host_run.handoff.hypotheses = (
        SimpleNamespace(
            finding_id="finding-auth-general",
            category="auth",
            channel_type="login",
            title="Authentication surface",
            url="http://target.test/login.php",
            param="username",
            method="POST",
            evidence_refs=(),
        ),
        SimpleNamespace(
            finding_id="finding-xss",
            category="xss",
            channel_type="reflected",
            title="Potential reflected XSS",
            url="http://target.test/search",
            param="q",
            method="GET",
            evidence_refs=(),
        ),
    )

    state = build_initial_host_target_state(host_run, task=None)
    by_class = {
        row["claim_class"]: row for row in state.obligations.values()
    }

    assert set(by_class) == {"target_review"}
    assert any(
        row["claim_class"] == "auth"
        for row in state.target_state["candidate_surfaces"]
    )
    assert state.target_state["excluded_surface_candidates"][0][
        "claim_class"
    ] == "xss"


def test_excluded_objective_filters_asm_candidate_surfaces_too() -> None:
    host_run = _host_run()
    host_run.handoff.scope_snapshot.objectives = "Do not test SQL injection."

    state = build_initial_host_target_state(host_run, task=None)

    assert {
        row["claim_class"]
        for row in state.target_state["candidate_surfaces"]
    } == {"auth"}
    assert {
        row["claim_class"]
        for row in state.target_state["excluded_surface_candidates"]
    } == {"sqli"}


def test_surface_only_handoff_creates_one_target_review_obligation() -> None:
    host_run = _host_run()
    host_run.handoff.asm_hypotheses = ()

    state = build_initial_host_target_state(host_run, task=None)

    assert len(state.obligations) == 1
    obligation = next(iter(state.obligations.values()))
    assert obligation["claim_class"] == "target_review"
    assert obligation["claim_kind"] == "coverage"
    assert state.target_state["candidate_surfaces"][0]["surface_id"] == (
        "finding-login"
    )


def test_latest_checkpoint_is_scoped_to_its_host_run() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-1",
        host_run_id="run-1",
        target="http://target.test/",
        phase_label="validate",
        turn_index=4,
    )
    events = (
        SimpleNamespace(
            engagement_id="eng-1",
            run_id="run-other",
            event_type="host.agent_turn.completed",
            payload={"state": state.model_copy(update={"host_run_id": "run-other"}).model_dump()},
        ),
        SimpleNamespace(
            engagement_id="eng-1",
            run_id="run-1",
            event_type="host.agent_turn.completed",
            payload={"state": state.model_dump()},
        ),
    )

    loaded = latest_host_target_state(
        events,
        engagement_id="eng-1",
        run_id="run-1",
    )

    assert loaded is not None
    assert loaded.turn_index == 4
    assert loaded.phase_label == "validate"


def test_target_loop_task_is_never_classified_as_legacy_host_graph_work() -> None:
    task = {
        "host_run_id": "run-1",
        "metadata": {
            "target_agent_task": True,
            "target_phase": "observe",
            "host_target_loop": True,
        },
    }

    assert _is_host_graph_runtime_task(task) is False


def test_latest_target_state_uses_payload_host_run_id_when_event_run_id_is_empty() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-1",
        host_run_id="run-payload",
        target="http://target.test/",
        phase_label="validate",
        turn_index=9,
    )
    event = SimpleNamespace(
        engagement_id="eng-1",
        run_id="",
        event_type="host.agent_turn.completed",
        payload={
            "host_run_id": "run-payload",
            "state": state.model_dump(),
        },
    )

    loaded = latest_host_target_state(
        (event,),
        engagement_id="eng-1",
        run_id="run-payload",
    )

    assert loaded is not None
    assert loaded.turn_index == 9


def test_latest_target_state_reads_compact_top_level_event_payload() -> None:
    event = SimpleNamespace(
        engagement_id="eng-1",
        run_id="run-compact",
        event_type="host.agent_turn.completed",
        payload={
            "schema_version": "netsec.host_target_session_event/1",
            "engagement_id": "eng-1",
            "host_run_id": "run-compact",
            "target": "http://target.test/",
            "phase_label": "validate",
            "turn_index": 12,
            "terminal_status": "failed",
            "hypotheses": [{"id": "hyp-1", "status": "testing"}],
            "obligations": [
                {
                    "id": "obligation:hypothesis:hyp-1",
                    "status": "testing",
                    "target": "http://target.test/item?id=1",
                }
            ],
            "evidence_refs": ["ev-1"],
        },
    )

    loaded = latest_host_target_state(
        (event,),
        engagement_id="eng-1",
        run_id="run-compact",
    )

    assert loaded is not None
    assert loaded.turn_index == 12
    assert loaded.terminal_status == "failed"
    assert loaded.obligations["obligation:hypothesis:hyp-1"]["status"] == "testing"


def test_tool_batch_event_contains_only_the_current_turn_results() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-1",
        host_run_id="run-1",
        target="http://target.test/",
        phase_label="validate",
        turn_index=2,
        applicability_records=[
            {
                "endpoint": "http://target.test/search",
                "method": "GET",
                "location": "query",
                "name": "q",
                "classes": ["sqli"],
                "basis": ["observed differential"],
                "decided_by": "model",
            }
        ],
        source_usage=[
            {
                "claim_id": "obligation:sqli",
                "class": "sqli",
                "sources": ["skill"],
                "query": "boolean response differential",
                "outcome": "informed the paired request test",
                "no_source_reason": "",
                "turn_index": 2,
            }
        ],
        loaded_skills={
            "wstg-injection": {
                "summary": "input validation guidance",
                "path": "/skills/wstg-injection/SKILL.md",
                "loaded_by": "model",
            }
        },
        source_tools_used=["skill"],
        recent_results=[
            {
                "call_id": "call-old",
                "tool_id": "curl_http_probe",
                "status": "success",
                "turn_index": 1,
            },
            {
                "call_id": "call-current",
                "tool_id": "resource_read",
                "status": "success",
                "turn_index": 2,
                "duration_ms": 17,
            },
        ],
    )

    payload = host_target_event_payload(
        state,
        node_id="tool_actions",
        include_state=False,
    )

    assert [row["call_id"] for row in payload["recent_results"]] == [
        "call-current"
    ]
    assert payload["recent_results"][0]["duration_ms"] == 17
    assert payload["metadata"]["applicability_record_count"] == 1
    assert payload["metadata"]["applicability_records"][0]["name"] == "q"
    assert payload["metadata"]["source_usage"] == []

    agent_payload = host_target_event_payload(
        state,
        node_id="agent_turn",
        include_state=False,
    )
    assert agent_payload["metadata"]["source_usage"][0]["sources"] == ["skill"]
    assert agent_payload["loaded_skill_names"] == ["wstg-injection"]
    assert agent_payload["source_tools_used"] == ["skill"]
    assert agent_payload["source_usage"][0]["class"] == "sqli"


def test_host_event_bounds_applicability_tail_without_losing_the_count() -> None:
    records = [
        {
            "endpoint": f"http://target.test/items/{index}",
            "method": "GET",
            "location": "query",
            "name": "id",
            "classes": ["sqli"],
            "basis": [f"ev-{index}"],
            "reason": "Observed query behavior.",
            "decided_by": "model",
        }
        for index in range(100)
    ]
    state = HostTargetLoopState(
        engagement_id="eng-applicability-tail",
        host_run_id="run-applicability-tail",
        target="http://target.test/",
        applicability_records=records,
    )

    payload = host_target_event_payload(
        state,
        node_id="agent_turn",
        include_state=False,
    )

    metadata = payload["metadata"]
    assert metadata["applicability_record_count"] == 100
    assert len(metadata["applicability_records"]) == 64
    assert metadata["applicability_records"][0]["endpoint"].endswith("/36")


def test_host_event_publishes_seeded_skill_and_knowledge_context() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-seeded",
        host_run_id="host-seeded",
        target="http://target.test/",
        loaded_skills={
            "safe-upload": {
                "name": "safe-upload",
                "guidance": "Use a benign marker.",
                "loaded_by": "context_planner",
            }
        },
        target_state={
            "knowledge_hints": [
                {
                    "source_id": "default.credentials",
                    "chunk_id": "default.credentials:1:abc",
                    "excerpt": "Try documented defaults first.",
                }
            ]
        },
    )

    payload = host_target_event_payload(
        state,
        node_id="agent_turn",
        include_state=False,
    )

    assert payload["metadata"]["seeded_skill_names"] == ["safe-upload"]
    assert payload["metadata"]["knowledge_hits"][0]["source_id"] == "default.credentials"


def test_verify_event_uses_the_target_task_identity() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-target-identity",
        host_run_id="host-target-identity",
        target="http://target.test/",
    )

    payload = host_target_event_payload(
        state,
        node_id="verify_claims",
        include_state=False,
    )

    assert payload["target_phase"] == "verify"
    assert payload["task_id"] == host_target_task_id(
        state.engagement_id,
        state.host_run_id,
    )
    assert "host_stage_node" not in payload


def test_verify_event_carries_judgement_delta_not_a_second_full_ledger() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-verify-delta",
        host_run_id="host-verify-delta",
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
            {"endpoint": "http://target.test/admin", "method": "GET"}
        ],
        visited_endpoints=["http://target.test/"],
        evidence_refs=["ev-1"],
        recent_results=[
            {
                "call_id": "call-1",
                "tool_id": "curl_http_probe",
                "status": "success",
                "turn_index": 1,
            }
        ],
    )

    payload = host_target_event_payload(
        state,
        node_id="verify_claims",
        include_state=False,
    )

    assert "report_snapshot" not in payload
    assert payload["report_projection"]["schema_version"] == (
        "netsec.host_report_projection/1"
    )
    assert payload["report_projection"]["findings"] == []
    assert payload["recent_results"] == []
    assert payload["input_points"] == []
    assert payload["discovered_endpoints"] == []
    assert payload["evidence_refs"] == []
    assert payload["metadata"]["applicability_records"] == []


def test_terminal_snapshot_is_not_duplicated_by_full_ledger_arrays() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-terminal-snapshot",
        host_run_id="host-terminal-snapshot",
        target="http://target.test/",
        input_points=[
            {
                "endpoint": "http://target.test/item",
                "method": "GET",
                "location": "query",
                "name": "id",
            }
        ],
        evidence_refs=["ev-1"],
    )

    payload = host_target_event_payload(
        state,
        node_id="finish",
        include_state=False,
    )

    assert payload["report_snapshot"]["schema_version"] == "netsec.host_report_snapshot/1"
    assert payload["evidence_refs"] == []
    assert payload["input_points"] == []
    assert payload["domain_verdicts"] == []
    assert payload["domain_findings"] == []


def test_host_event_payload_is_bounded_and_hides_internal_read_receipts() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-bounded-event",
        host_run_id="host-bounded-event",
        target="http://target.test/",
        turn_index=1,
        budget={
            "max_turns": 96,
            "tool_calls_used": 4,
            "read_receipts": {"secret": {"summary": "large internal receipt"}},
        },
        recent_results=[
            {
                "call_id": "call-1",
                "tool_id": "curl_http_probe",
                "status": "success",
                "summary": "HTTP 200",
                "request_arguments": {"url": "http://target.test/" + "x" * 2000},
                "evidence_refs": ["ev-1"],
                "turn_index": 1,
                "payload": {"output": "raw body must stay behind the artifact"},
            }
        ],
    )

    payload = host_target_event_payload(
        state,
        node_id="tool_actions",
        include_state=False,
    )

    assert "read_receipts" not in payload["budget"]
    assert "payload" not in payload["recent_results"][0]
    assert len(payload["recent_results"][0]["request_arguments_preview"]) <= 600
    assert payload["obligations"] == []
    assert payload["domain_findings"] == []
    assert "report_snapshot" not in payload


def test_host_tool_event_exposes_presence_safe_call_identity_for_dedup() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-call-identity",
        host_run_id="host-call-identity",
        target="http://target.test/",
        turn_index=1,
        recent_results=[
            {
                "call_id": "call-secret",
                "tool_id": "curl_http_probe",
                "status": "success",
                "turn_index": 1,
                "request_arguments": {
                    "url": "http://target.test/item",
                    "body": "password=unique-secret-A",
                },
                "observation_control": {
                    "fresh_observation": True,
                    "reuse_policy": "refresh",
                },
            }
        ],
    )

    payload = host_target_event_payload(
        state,
        node_id="tool_actions",
        include_state=False,
    )
    row = payload["recent_results"][0]

    assert "unique-secret-A" not in row["request_arguments_preview"]
    assert len(row["argument_fingerprint"]) == 64
    assert row["observation_control"]["fresh_observation"] is True


def test_host_event_freezes_the_canonical_report_snapshot() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-snapshot",
        host_run_id="host-snapshot",
        target="http://target.test/",
        turn_index=3,
        budget={"tool_calls_used": 2, "target_unreachable": False},
    )

    payload = host_target_event_payload(
        state,
        node_id="finish",
        include_state=False,
    )

    snapshot = payload["report_snapshot"]
    assert snapshot["schema_version"] == "netsec.host_report_snapshot/1"
    assert snapshot["host_run_id"] == "host-snapshot"
    assert snapshot["findings"] == []
    assert snapshot["counts"]["confirmed_finding_count"] == 0
    assert snapshot["counts"]["finding_count"] == 0
    assert snapshot["usage"]["turn_index"] == 3
