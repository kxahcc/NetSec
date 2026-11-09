from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.legacy_host_stage_graph import (  # noqa: E402
    HostPentestStageState,
    build_host_pentest_graph_spec,
    compile_host_pentest_langgraph,
    host_stage_state_to_langgraph_state,
)
from netsec_agent_framework.legacy_host_stage_graph import (  # noqa: E402
    _route_after_host_evidence,
)


def _state() -> HostPentestStageState:
    return HostPentestStageState(
        engagement_id="eng-golden-host",
        mission_id="mission-golden-host",
        conversation_id="session-golden-host",
        graph_run_id="graph-golden-host",
        host_run_id="host-golden-run",
        handoff_id="handoff-golden",
        target_asset_id="asset-web-1",
        target="http://example.test/login.php",
        phase="host_context_bootstrap",
        status="running",
        risk_mode="open_mode",
        autonomy_mode="lab_expansive",
        attack_channels=(
            {
                "finding_id": "candidate:sqli",
                "channel_type": "sqli",
                "url": "http://example.test/login.php",
                "param": "username",
                "method": "POST",
            },
        ),
        service_finding_refs=(),
        hypothesis_refs=(),
        work_order_refs=(),
        web_existence_refs=(),
        web_access_refs=(),
        l3_candidate_refs=(),
        poc_strategy_refs=(),
        command_primitive_refs=(),
        l4_control_refs=(),
        l5_impact_refs=(),
        evidence_refs=(),
        pending_gate_ids=(),
        blockers=(),
    )


def _completed(node_id: str, **refs):
    patch: dict[str, object] = {
        "phase": node_id,
        "status": "completed",
        "blockers": [],
        "next_action": f"completed {node_id}",
        "metadata": {
            "latest_host_stage_node": node_id,
            "latest_host_stage_node_status": "completed",
        },
    }
    patch.update(refs)
    return patch


def _handlers():
    return {
        "host_context_bootstrap": lambda state: _completed("host_context_bootstrap"),
        "web_attack_channel_review": lambda state: _completed("web_attack_channel_review", work_order_refs=["wo:sqli"]),
        "web_existence_validation": lambda state: _completed("web_existence_validation", web_existence_refs=["we:sqli"]),
        "web_access_validation": lambda state: _completed("web_access_validation", web_access_refs=["wa:sqli"]),
        "l1_service_recheck": lambda state: _completed("l1_service_recheck", service_finding_refs=["svc:http"]),
        "l2_hypothesis_generation": lambda state: _completed("l2_hypothesis_generation", hypothesis_refs=["hyp:sqli"]),
        "l3_safe_validation": lambda state: _completed("l3_safe_validation", l3_candidate_refs=["l3:sqli"]),
        "poc_strategy_selection": lambda state: _completed("poc_strategy_selection", poc_strategy_refs=["poc:sqli"]),
        "host_high_risk_gate": lambda state: _completed("host_high_risk_gate"),
        "command_primitive_verification": lambda state: _completed("command_primitive_verification", command_primitive_refs=["cmd:sqli"]),
        "l4_control_validation": lambda state: _completed("l4_control_validation", l4_control_refs=["l4:sqli"]),
        "l5_impact_validation": lambda state: _completed("l5_impact_validation", l5_impact_refs=["l5:sqli"]),
        "host_evidence_judge": lambda state: _completed("host_evidence_judge", evidence_refs=["ev:sqli"]),
        "host_repair_reflection": lambda state: _completed("host_repair_reflection", repair_actions=["none"]),
        "host_checkpoint_resume": lambda state: _completed("host_checkpoint_resume", checkpoint_refs=["ckpt:1"], resume_plan_refs=["resume:1"]),
        "host_report_recovery": lambda state: _completed("host_report_recovery"),
    }


def test_host_stage_golden_path_reaches_report() -> None:
    try:
        compiled = compile_host_pentest_langgraph(node_handlers=_handlers())
    except Exception as exc:
        if "LangGraph is not installed" in str(exc):
            return
        raise

    spec = build_host_pentest_graph_spec()
    expected = {
        "host_context_bootstrap",
        "web_attack_channel_review",
        "web_existence_validation",
        "web_access_validation",
        "l1_service_recheck",
        "l2_hypothesis_generation",
        "l3_safe_validation",
        "poc_strategy_selection",
        "host_high_risk_gate",
        "command_primitive_verification",
        "l4_control_validation",
        "l5_impact_validation",
        "host_evidence_judge",
        "host_report_recovery",
    }
    assert expected <= {node.node_id for node in spec.nodes}
    candidate_edge = next(
        edge
        for edge in spec.edges
        if edge.source == "web_access_validation" and edge.condition == "candidate_validated"
    )
    assert candidate_edge.target == "l3_safe_validation"

    visited: list[str] = []
    initial = host_stage_state_to_langgraph_state(_state())
    for event in compiled.stream(initial, config={"recursion_limit": 120}):
        if isinstance(event, dict):
            visited.extend(event.keys())
    assert "host_context_bootstrap" in visited
    assert "web_attack_channel_review" in visited
    assert "host_report_recovery" in visited


def test_judge_owes_an_unvalidated_channel_before_report_recovery() -> None:
    lg = host_stage_state_to_langgraph_state(_state())
    lg["status"] = "running"
    # A handed-off channel with no existence proof is owed work: routing this
    # straight to report/recovery is how the r12 acceptance run reported
    # "succeeded" with seven channels no validation node had ever touched.
    assert not lg.get("web_existence_refs")
    assert _route_after_host_evidence(lg) == "repair_web_existence"

    lg["web_existence_refs"] = ["existence-1"]
    assert _route_after_host_evidence(lg) == "repair_web_access"

    # Once existence/access proofs exist, a handed-off channel still owes L3
    # unless that validation stage has already run. This is the missing edge
    # that let PoC downgrade, the judge accept, and report recovery repeatedly
    # defer because L3 had never executed.
    lg["web_access_refs"] = ["access-1"]
    assert _route_after_host_evidence(lg) == "repair_validation"
    lg["metadata"] = {**lg.get("metadata", {}), "host_stage_visited_nodes": ["l3_safe_validation"]}
    assert _route_after_host_evidence(lg) == "evidence_accepted_or_blocked"
    no_channels = {**lg, "attack_channels": (), "work_order_refs": ()}
    assert _route_after_host_evidence(no_channels) == "evidence_accepted_or_blocked"

    # A budget cannot skip a required stage that has never run.  It may only
    # terminate a run after that stage has executed and failed to produce its
    # refs; otherwise report/recovery and its own gate form an infinite loop.
    budget = {**lg, "attack_channels": _state().attack_channels, "web_existence_refs": (), "blockers": ("repair_budget_exhausted",)}
    assert _route_after_host_evidence(budget) == "repair_web_existence"

    visited_failed_stage = {
        **budget,
        "web_access_refs": (),
        "metadata": {
            **budget.get("metadata", {}),
            "host_stage_visited_nodes": ["web_existence_validation"],
        },
    }
    assert _route_after_host_evidence(visited_failed_stage) == "repair_web_access"
