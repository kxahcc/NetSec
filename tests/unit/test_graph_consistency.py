import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "agent-framework"))

from netsec_agent_framework.graph_consistency import validate_graph_spec
from netsec_agent_framework.graph_spec import build_netsec_v2_graph_spec
from netsec_agent_framework.host_stage_graph import build_host_pentest_graph_spec


def test_global_graph_spec_is_internally_coherent():
    spec = build_netsec_v2_graph_spec()
    assert validate_graph_spec(spec) == ()


def test_host_graph_spec_is_internally_coherent():
    spec = build_host_pentest_graph_spec()
    assert validate_graph_spec(spec) == ()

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
    from netsec_agent_framework.models import AgentGraphEdge, AgentGraphSpec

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
    assert evidence == ("candidate:sqli", "poc:1")

    matched, evidence = route_predicate_evidence(
        {"evidence_refs": ["ev:1"], "web_access_refs": []},
        "candidate_validated",
    )
    assert matched is True
    assert evidence == ("ev:1",)

    matched, evidence = route_predicate_evidence({}, "web_attack_channels_present")
    assert matched is False
    assert evidence == ()

    matched, evidence = route_predicate_evidence({}, "unknown_condition")
    assert matched is False
    assert evidence == ()
