import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "agent-framework"))

from netsec_agent_framework.graph_consistency import (
    validate_graph_spec,
    validate_state_contract,
)
from netsec_agent_framework.graph_spec import build_netsec_v2_graph_spec
from netsec_agent_framework.host_stage_graph import build_host_pentest_graph_spec


def test_global_graph_spec_is_internally_coherent():
    spec = build_netsec_v2_graph_spec()
    assert validate_graph_spec(spec) == ()


def test_host_graph_spec_is_internally_coherent():
    spec = build_host_pentest_graph_spec()
    assert validate_graph_spec(spec) == ()


# --- AS-11: the cross-layer state contract -----------------------------------


def test_both_graphs_declare_every_state_they_read_but_do_not_write():
    """Measured 2026-09-17: eleven names were read by nodes and written by nobody.

    They are legitimate inputs from outside the node graph (the handoff record, the
    mission's risk mode, the operator's selection, the tool manifest), but the spec
    could not tell them apart from a node waiting for a fact nobody produces.
    Declaring the source closes that hole; this test keeps it closed.
    """

    for spec in (build_netsec_v2_graph_spec(), build_host_pentest_graph_spec()):
        assert validate_state_contract(spec) == (), spec.graph_id


def test_an_undeclared_read_is_reported():
    """Non-vacuity: the check has to fail on a node that waits for nothing."""

    spec = build_host_pentest_graph_spec()
    node = spec.nodes[0]
    broken = spec.model_copy(
        update={
            "nodes": (
                node.model_copy(update={"state_reads": (*node.state_reads, "a_fact_nobody_sends")}),
                *spec.nodes[1:],
            )
        }
    )
    issues = validate_state_contract(broken)
    assert any("a_fact_nobody_sends" in issue for issue in issues), issues


def test_a_dead_declaration_and_an_unknown_source_kind_are_reported():
    spec = build_host_pentest_graph_spec()
    external = dict(spec.metadata["external_state_inputs"])
    external["never_read_by_anyone"] = "runtime"
    external["handoff_id"] = "telepathy"
    broken = spec.model_copy(update={"metadata": {**spec.metadata, "external_state_inputs": external}})
    issues = validate_state_contract(broken)
    assert any("never_read_by_anyone" in issue for issue in issues), issues
    assert any("telepathy" in issue for issue in issues), issues

def test_global_spec_matches_compiled_graph():
    from netsec_agent_framework.graph_consistency import compare_spec_to_compiled
    from netsec_agent_framework.langgraph_backend import compile_netsec_v2_langgraph, build_netsec_dry_run_node_handlers
    try:
        compiled = compile_netsec_v2_langgraph(node_handlers=build_netsec_dry_run_node_handlers())
    except Exception as exc:
        if "LangGraph is not installed" in str(exc):
            return
        raise
    spec = build_netsec_v2_graph_spec()
    assert compare_spec_to_compiled(spec, compiled) == ()


def test_host_spec_matches_compiled_graph():
    from netsec_agent_framework.graph_consistency import compare_spec_to_compiled
    from netsec_agent_framework.host_stage_graph import compile_host_pentest_langgraph
    try:
        compiled = compile_host_pentest_langgraph()
    except Exception as exc:
        if "LangGraph is not installed" in str(exc):
            return
        raise
    spec = build_host_pentest_graph_spec()
    assert compare_spec_to_compiled(spec, compiled) == ()


def test_top_level_legal_transitions_derived_from_spec():
    from netsec_agent_framework.graph_semantics import legal_next_node_ids, legal_transition_map

    spec = build_netsec_v2_graph_spec()
    assert legal_next_node_ids(spec, "operator_intake") == ("scope_confirmation",)
    assert legal_next_node_ids(spec, "scope_confirmation") == (
        "web_asset_discovery",
        "target_selection",
        "report_recovery",
    )
    assert legal_next_node_ids(spec, "evidence_judge") == (
        "host_pentest",
        "skill_distiller",
        "report_recovery",
    )
    assert legal_next_node_ids(spec, "report_recovery") == ()

    node_ids = {str(node.node_id or "").strip() for node in spec.nodes if str(node.node_id or "").strip()}
    transitions = legal_transition_map(spec)
    assert set(transitions) == node_ids
    assert all(isinstance(value, tuple) for value in transitions.values())


def _minimal_fanout_spec():
    from netsec_agent_framework.models import AgentGraphEdge, AgentGraphNode, AgentGraphSpec

    nodes = (
        AgentGraphNode(node_id="a", title="A", kind="supervisor", agent_role="supervisor"),
        AgentGraphNode(node_id="b", title="B", kind="web_asset_worker", agent_role="web_asset_intelligence"),
        AgentGraphNode(node_id="c", title="C", kind="evidence_worker", agent_role="evidence_judge"),
    )
    edges = (
        AgentGraphEdge(source="a", target="b", framework_target="langgraph_send", fanout_targets=("b", "c"), evidence_predicate="approved_asset_ids non-empty"),
        AgentGraphEdge(source="b", target="END"),
        AgentGraphEdge(source="c", target="END"),
    )
    return AgentGraphSpec(
        graph_id="netsec-fanout-test",
        title="Minimal fan-out test graph",
        entrypoint="a",
        terminal_nodes=(),
        nodes=nodes,
        edges=edges,
    )


def test_graph_spec_accepts_and_validates_send_edges():
    from netsec_agent_framework.graph_consistency import validate_graph_spec
    from netsec_agent_framework.models import AgentGraphEdge

    assert validate_graph_spec(_minimal_fanout_spec()) == ()

    bad = _minimal_fanout_spec()
    bad.edges = (*bad.edges[:1], AgentGraphEdge(source="a", target="b", framework_target="langgraph_send", fanout_targets=()))
    assert any("fanout_targets" in issue for issue in validate_graph_spec(bad))


def test_minimal_true_fanout_executes_both_targets():
    from netsec_agent_framework.langgraph_backend import compile_netsec_v2_langgraph

    executed: list[str] = []

    def make_handler(node_id: str):
        def handler(state):
            executed.append(node_id)
            return {"current_node": node_id}
        return handler

    spec = _minimal_fanout_spec()
    compiled = compile_netsec_v2_langgraph(
        spec=spec,
        node_handlers={"a": make_handler("a"), "b": make_handler("b"), "c": make_handler("c")},
        entrypoint="a",
    )
    compiled.invoke({"current_node": ""})
    assert "b" in executed and "c" in executed


def test_route_predicate_evidence_grounds_conditions():
    from netsec_agent_framework.host_stage_graph import route_predicate_evidence

    matched, evidence = route_predicate_evidence(
        {"l3_candidate_refs": ["candidate:sqli"], "poc_strategy_refs": ["poc:1"]},
        "l3_candidate_ready",
    )
    assert matched is True
    assert evidence == ("candidate:sqli",)

    matched, evidence = route_predicate_evidence(
        {"evidence_refs": ["ev:1"], "web_access_refs": ["access:1"]},
        "candidate_validated",
    )
    assert matched is True
    assert evidence == ("access:1",)

    matched, evidence = route_predicate_evidence(
        {"evidence_refs": ["ev:1"], "web_access_refs": []},
        "candidate_validated",
    )
    assert matched is False
    assert evidence == ()

    matched, evidence = route_predicate_evidence({}, "web_attack_channels_present")
    assert matched is False
    assert evidence == ()

    matched, evidence = route_predicate_evidence({}, "unknown_condition")
    assert matched is False
    assert evidence == ()


def test_model_routing_gate_accepts_legal_and_falls_back_illegal():
    from netsec_agent_framework.host_stage_graph import _route_after_high_risk_gate

    # Switch off (default): deterministic route unchanged.
    assert _route_after_high_risk_gate({}) == "operator_approved"
    assert _route_after_high_risk_gate({"pending_gate_ids": ["host_high_risk_action"]}) == "operator_rejected_or_paused"

    # Switch on + legal proposal: accepted over the deterministic result while
    # the gate is not already decided.
    assert _route_after_high_risk_gate(
        {"model_routing_enabled": True, "model_next_proposal": "operator_rejected_or_paused"}
    ) == "operator_rejected_or_paused"

    # A model proposal can never promote the transition past a recorded gate or
    # operator rejection: that decision belongs to the operator, not the model.
    assert _route_after_high_risk_gate(
        {
            "model_routing_enabled": True,
            "model_next_proposal": "operator_approved",
            "pending_gate_ids": ["host_high_risk_action"],
        }
    ) == "operator_rejected_or_paused"

    # Switch on + illegal proposal: fall back to the deterministic result.
    assert _route_after_high_risk_gate(
        {"model_routing_enabled": True, "model_next_proposal": "bogus"}
    ) == "operator_approved"


def test_top_level_model_routing_gate():
    from netsec_agent_framework.langgraph_backend import _route_after_scope, _route_after_evidence_judge

    # Default off: deterministic.
    assert _route_after_scope({"scope_snapshot_id": "s"}) == "scope_confirmed"

    # On + legal proposal: accepted.
    assert _route_after_scope(
        {"scope_snapshot_id": "s", "model_routing_enabled": True, "model_next_proposal": "supervisor_direct_host"}
    ) == "supervisor_direct_host"

    # On + illegal proposal: fall back to deterministic.
    assert _route_after_scope(
        {"scope_snapshot_id": "s", "model_routing_enabled": True, "model_next_proposal": "bogus"}
    ) == "scope_confirmed"

    assert _route_after_evidence_judge(
        {"model_routing_enabled": True, "model_next_proposal": "evidence_accepted"}
    ) == "evidence_accepted"


def test_global_langgraph_state_reads_and_writes_model_routing_fields():
    from netsec_agent_framework.langgraph_backend import (
        global_state_to_langgraph_state,
        langgraph_state_to_global_state,
    )
    from netsec_agent_framework.state import NetSecAgentGlobalState

    source = NetSecAgentGlobalState(metadata={"model_routing_enabled": True, "model_next_proposal": "supervisor_direct_host"})
    graph_state = global_state_to_langgraph_state(source)
    assert graph_state["model_routing_enabled"] is True
    assert graph_state["model_next_proposal"] == "supervisor_direct_host"

    round_tripped = langgraph_state_to_global_state(
        graph_state,
        base_state=NetSecAgentGlobalState(),
    )
    assert round_tripped.metadata["model_routing_enabled"] is True
    assert round_tripped.metadata["model_next_proposal"] == "supervisor_direct_host"


def test_host_routes_do_not_advance_waiting_worker_or_deferred():
    from netsec_agent_framework.host_stage_graph import (
        _route_after_bootstrap,
        _route_after_web_channel_review,
        _route_after_host_evidence,
        _route_after_high_risk_gate,
    )

    for status in ("deferred", "waiting_worker"):
        assert _route_after_bootstrap({"status": status}) == "waiting_for_host_state"
        assert _route_after_web_channel_review({"status": status}) == "waiting_for_host_state"
        assert _route_after_host_evidence({"status": status}) == "waiting_for_host_state"

    # A terminal marker remains a real route signal for the evidence judge.
    assert _route_after_host_evidence(
        {"status": "deferred", "terminal_markers": ["repair_budget_exhausted"]}
    ) == "evidence_accepted_or_blocked"
    # Evidence judge does not own repair_actions; a deferred judge still waits.
    assert _route_after_host_evidence(
        {"status": "deferred", "repair_actions": ["repair_l4_control"]}
    ) == "waiting_for_host_state"

    # waiting_user is not routed to the waiting sink; high-risk gate semantics stay.
    assert _route_after_high_risk_gate(
        {"status": "waiting_user", "pending_gate_ids": ["host_high_risk_action"]}
    ) == "operator_rejected_or_paused"

    # completed still routes normally.
    assert _route_after_bootstrap({"status": "completed", "attack_channels": [{"channel_type": "web"}]}) == "web_attack_channels_present"


def test_top_level_model_route_accepts_every_legal_next():
    from netsec_control_plane.agent_framework_bridge import _top_level_model_route_conditions
    from netsec_agent_framework.langgraph_backend import _route_after_scope, _route_after_evidence_judge

    scope_conditions = _top_level_model_route_conditions()["scope_confirmation"]
    for condition in scope_conditions:
        assert _route_after_scope(
            {"scope_snapshot_id": "s", "model_routing_enabled": True, "model_next_proposal": condition}
        ) == condition

    evidence_conditions = _top_level_model_route_conditions()["evidence_judge"]
    for condition in evidence_conditions:
        assert _route_after_evidence_judge(
            {"model_routing_enabled": True, "model_next_proposal": condition}
        ) == condition


def test_web_channel_review_requires_model_work_orders():
    from netsec_agent_framework.host_stage_graph import _route_after_web_channel_review

    assert _route_after_web_channel_review({"work_order_refs": ["wo:1"]}) == "work_orders_ready"
    assert _route_after_web_channel_review({"attack_channels": [{"channel_type": "sqli"}]}) == "no_work_orders"


def test_l2_route_uses_repair_edge_when_hypotheses_missing():
    from netsec_agent_framework.host_stage_graph import _route_after_l2

    assert _route_after_l2({"blockers": ["host_l2_hypothesis_refs_missing"]}) == "l2_repair_needed"
    assert _route_after_l2({"hypothesis_refs": ["hypothesis:1"]}) == "hypotheses_ready"
    assert _route_after_l2({}) == "blocked_no_hypotheses"


def test_l3_route_requires_l3_candidate_refs_not_cumulative_evidence():
    from netsec_agent_framework.host_stage_graph import _route_after_l3

    # Cumulative evidence from an earlier Web access node must not satisfy L3.
    assert _route_after_l3({"evidence_refs": ["ev:web-access"]}) == "no_l3_candidate_or_repair_needed"
    assert _route_after_l3({"l3_candidate_refs": ["l3:1"]}) == "l3_candidate_ready"
    assert _route_after_l3({"l3_candidate_refs": ["l3:1"], "evidence_refs": ["ev:web-access"]}) == "l3_candidate_ready"


def test_l1_and_l5_do_not_use_unconditional_pass_through_edges():
    from netsec_agent_framework.host_stage_graph import _route_after_l1, _route_after_l5, _route_after_poc

    assert _route_after_l1({"service_finding_refs": ["svc:1"]}) == "service_findings_ready"
    assert _route_after_l1({}) == "service_findings_missing"
    assert _route_after_l1({"status": "deferred"}) == "waiting_for_host_state"

    assert _route_after_l5({"l5_impact_refs": ["l5:1"]}) == "l5_terminal"
    assert _route_after_l5({"status": "waiting_worker"}) == "waiting_for_host_state"
    assert _route_after_poc({"poc_strategy_refs": ["poc:1"]}) == "poc_strategy_ready"
    assert _route_after_poc({}) == "poc_strategy_missing"
    assert _route_after_poc({"status": "deferred"}) == "waiting_for_host_state"


def test_bootstrap_without_channels_takes_the_host_led_path_instead_of_parking():
    from netsec_agent_framework.host_stage_graph import _route_after_bootstrap

    assert _route_after_bootstrap({"attack_channels": [{"channel_type": "sqli"}]}) == "web_attack_channels_present"
    # Parking here could never be resolved: no node is released while the graph
    # ends at bootstrap, so the run agent stayed claimable and the Agent Worker
    # replayed the same node forever, and the repair path is only reachable
    # after the graph walks forward.  An empty hand-off is a coverage fact, not
    # a stall.
    assert _route_after_bootstrap({"metadata": {"requires_web_channel_review": True}}) == "no_web_attack_channels"
    assert _route_after_bootstrap({"metadata": {"requires_web_channel_review": False}}) == "no_web_attack_channels"
    # A non-terminal worker state still parks the graph instead of advancing.
    assert _route_after_bootstrap({"status": "waiting_worker"}) == "waiting_for_host_state"


def test_model_route_options_match_the_declared_host_condition_edges():
    from netsec_agent_framework.host_stage_graph import (
        build_host_pentest_graph_spec,
        model_route_non_overridable,
        model_route_options,
    )

    spec = build_host_pentest_graph_spec()
    edge_conditions: dict[str, set[str]] = {}
    for edge in spec.edges:
        if edge.framework_target != "langgraph_conditional_edge":
            continue
        edge_conditions.setdefault(edge.source, set()).add(edge.condition)

    routable = {
        node_id: model_route_options(node_id)
        for node_id, options in (
            ("host_high_risk_gate", model_route_options("host_high_risk_gate")),
            ("host_evidence_judge", model_route_options("host_evidence_judge")),
            ("host_repair_reflection", model_route_options("host_repair_reflection")),
        )
        if options
    }
    assert set(routable) == {"host_high_risk_gate", "host_evidence_judge", "host_repair_reflection"}

    for node_id, options in routable.items():
        declared = edge_conditions.get(node_id, set())
        assert set(options) <= declared, f"{node_id} proposes a transition it cannot route"
        assert "waiting_for_host_state" not in options
        assert set(model_route_non_overridable(node_id)) <= set(options)

    # Nodes without a declared judgement point never offer a routing proposal.
    for node_id in (
        "host_context_bootstrap",
        "l1_service_recheck",
        "l2_hypothesis_generation",
        "l3_safe_validation",
        "web_existence_validation",
        "host_checkpoint_resume",
    ):
        assert model_route_options(node_id) == ()


def test_model_routing_cannot_waive_a_required_repair_or_an_operator_decision():
    from netsec_agent_framework.host_stage_graph import (
        _route_after_high_risk_gate,
        _route_after_host_evidence,
    )

    # A required repair may be redirected, never waived.
    blocked = {
        "model_routing_enabled": True,
        "model_next_proposal": "evidence_accepted_or_blocked",
        "blockers": ["repair_l3"],
    }
    assert _route_after_host_evidence(blocked) == "repair_validation"
    redirected = {**blocked, "model_next_proposal": "repair_discovery"}
    assert _route_after_host_evidence(redirected) == "repair_discovery"
    # Without a pending repair the judge may accept evidence through the model.
    accepted = {
        "model_routing_enabled": True,
        "model_next_proposal": "evidence_accepted_or_blocked",
    }
    assert _route_after_host_evidence(accepted) == "evidence_accepted_or_blocked"

    # A recorded operator rejection cannot be promoted to approval by the model.
    rejected = {
        "model_routing_enabled": True,
        "model_next_proposal": "operator_approved",
        "pending_gate_ids": ["host_high_risk_action"],
    }
    assert _route_after_high_risk_gate(rejected) == "operator_rejected_or_paused"
    # The model may still add caution when the deterministic route approves.
    cautious = {
        "model_routing_enabled": True,
        "model_next_proposal": "operator_rejected_or_paused",
    }
    assert _route_after_high_risk_gate(cautious) == "operator_rejected_or_paused"


def test_host_graph_metadata_projects_only_routing_facts():
    from netsec_agent_framework.host_stage_graph import _host_graph_metadata

    assert _host_graph_metadata(
        {
            "requires_web_channel_review": True,
            "resume_prepared": False,
            "approved_gate_consumed": True,
            "context_cache_key": "should-not-enter-graph-state",
            "agent_context": {"huge": "payload"},
        }
    ) == {
        "requires_web_channel_review": True,
        "resume_prepared": False,
        "approved_gate_consumed": True,
    }


def test_host_model_route_accepts_every_legal_next():
    from netsec_agent_framework.host_stage_graph import (
        _EVIDENCE_LEGAL_NEXT,
        _REPAIR_REFLECTION_LEGAL_NEXT,
        _route_after_high_risk_gate,
        _route_after_host_evidence,
        _route_after_repair_reflection,
    )

    for condition in ("operator_rejected_or_paused", "operator_approved"):
        assert _route_after_high_risk_gate(
            {"model_routing_enabled": True, "model_next_proposal": condition}
        ) == condition
    for condition in _EVIDENCE_LEGAL_NEXT:
        assert _route_after_host_evidence(
            {"model_routing_enabled": True, "model_next_proposal": condition}
        ) == condition
    for condition in _REPAIR_REFLECTION_LEGAL_NEXT:
        assert _route_after_repair_reflection(
            {"model_routing_enabled": True, "model_next_proposal": condition}
        ) == condition


def test_global_model_route_conditions_derived_from_spec():
    from netsec_control_plane.agent_framework_bridge import _top_level_model_route_conditions

    conditions = _top_level_model_route_conditions()
    assert conditions["scope_confirmation"] == (
        "scope_confirmed",
        "supervisor_direct_host",
        "blocked_or_no_scope",
    )
    assert conditions["evidence_judge"] == (
        "evidence_insufficient_and_repairable",
        "evidence_accepted",
        "evidence_terminal_no_skill",
    )
    # These nodes are deterministic only and must not accept a model proposal.
    assert "operator_intake" not in conditions
    assert "host_pentest" not in conditions


def test_global_model_route_patch_only_affects_declared_branch_points():
    from netsec_agent_framework.state import NetSecAgentGlobalState
    from netsec_control_plane.agent_framework_bridge import _global_model_route_patch

    state = NetSecAgentGlobalState(metadata={"model_routing_enabled": True})

    def fake_route(node_id, context, legal_next):
        assert node_id in {"scope_confirmation", "evidence_judge"}
        return legal_next[1] if len(legal_next) > 1 else legal_next[0]

    # Legal proposal is accepted for a routable node.
    patch = _global_model_route_patch("scope_confirmation", state, fake_route)
    assert patch == {"model_next_proposal": "supervisor_direct_host"}

    # Deterministic conditional nodes are never model-routed.
    assert _global_model_route_patch("web_asset_discovery", state, fake_route) == {}
    assert _global_model_route_patch("target_selection", state, fake_route) == {}

    # Illegal proposal is dropped; deterministic fallback remains untouched.
    def illegal_route(node_id, context, legal_next):
        return "not_a_legal_next"

    assert _global_model_route_patch("evidence_judge", state, illegal_route) == {}

    # Disabled routing never calls the model.
    disabled = NetSecAgentGlobalState(metadata={"model_routing_enabled": False})
    called = []

    def never_route(node_id, context, legal_next):
        called.append(node_id)
        return legal_next[0]

    assert _global_model_route_patch("scope_confirmation", disabled, never_route) == {}
    assert called == []


def test_target_selection_routes_on_selected_targets_not_host_runs():
    from netsec_agent_framework.langgraph_backend import _route_after_target_selection

    # Targets selected but host_handoff not yet created the Host run: must
    # still route to Stage 2 (host_pentest defers while host_run_ids is empty),
    # not fall through to report_recovery.
    assert _route_after_target_selection({"selected_target_ids": ["asset:1"]}) == "targets_selected_and_handoffs_prepared"
    assert _route_after_target_selection({"host_run_ids": ["run:1"]}) == "targets_selected_and_handoffs_prepared"
    assert _route_after_target_selection({}) == "targets_not_selected"


def test_evidence_judge_routes_terminal_on_repair_budget_exhausted():
    from netsec_agent_framework.host_stage_graph import _route_after_host_evidence

    # Terminal markers are carried separately from transient blockers.
    state = {"blockers": ["repair_l4_control"], "terminal_markers": ["repair_budget_exhausted"]}
    assert _route_after_host_evidence(state) == "evidence_accepted_or_blocked"

    # coverage_downgraded marker also forces terminal.
    assert _route_after_host_evidence({"blockers": ["l4_control_evidence_missing"], "terminal_markers": ["coverage_downgraded"]}) == "evidence_accepted_or_blocked"

    # Without the marker, blockers still route to repair.
    assert _route_after_host_evidence({"blockers": ["repair_l4_control"]}) == "repair_l4_control"

    # Generic missing Host proof must go to reflection/repair, not report.
    assert _route_after_host_evidence({"blockers": ["host_evidence_missing"]}) == "reflection_or_repair_plan_required"

    # Judge repair-budget escape remains terminal even without a terminal marker.
    assert _route_after_host_evidence({"blockers": ["repair_budget_exhausted"]}) == "evidence_accepted_or_blocked"
