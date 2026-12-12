import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "agent-framework"))

from netsec_agent_framework.graph_consistency import (
    validate_graph_spec,
    validate_state_contract,
)
from netsec_agent_framework.graph_spec import canonical_graph_spec
from netsec_legacy_v2_runtime.host_target_loop import (
    AGENT_TURN,
    FINISH,
    HUMAN_GATE,
    INITIALIZE,
    TOOL_ACTIONS,
    VERIFY_CLAIMS,
    build_host_target_agent_loop_graph_spec,
)


def test_global_graph_spec_is_internally_coherent():
    assert validate_graph_spec(canonical_graph_spec()) == ()


def test_host_target_graph_spec_is_internally_coherent():
    assert validate_graph_spec(build_host_target_agent_loop_graph_spec()) == ()


# --- AS-11: the cross-layer state contract -----------------------------------


def test_live_graphs_declare_every_state_they_read_but_do_not_write():
    for spec in (canonical_graph_spec(), build_host_target_agent_loop_graph_spec()):
        assert validate_state_contract(spec) == (), spec.graph_id


def test_an_undeclared_read_is_reported():
    spec = build_host_target_agent_loop_graph_spec()
    node = spec.nodes[0]
    broken = spec.model_copy(
        update={
            "nodes": (
                node.model_copy(
                    update={"state_reads": (*node.state_reads, "a_fact_nobody_sends")}
                ),
                *spec.nodes[1:],
            )
        }
    )
    issues = validate_state_contract(broken)
    assert any("a_fact_nobody_sends" in issue for issue in issues), issues


def test_global_spec_matches_compiled_graph():
    from netsec_agent_framework.graph_consistency import compare_spec_to_compiled
    from netsec_agent_framework.langgraph_backend import (
        build_netsec_dry_run_node_handlers,
        compile_netsec_v2_langgraph,
    )

    try:
        compiled = compile_netsec_v2_langgraph(
            node_handlers=build_netsec_dry_run_node_handlers()
        )
    except Exception as exc:
        if "LangGraph is not installed" in str(exc):
            return
        raise
    spec = canonical_graph_spec()
    assert compare_spec_to_compiled(spec, compiled) == ()

    from netsec_agent_framework.models import AgentGraphSpec

    branch = next(
        edge
        for edge in spec.edges
        if edge.source == "decide" and edge.target == "close"
    )
    trimmed = AgentGraphSpec(
        **{
            **spec.model_dump(mode="python"),
            "edges": tuple(edge for edge in spec.edges if edge is not branch),
        }
    )
    issues = compare_spec_to_compiled(trimmed, compiled)
    assert any("conditional transition mismatch" in issue for issue in issues), issues


def test_top_level_legal_transitions_derived_from_spec():
    from netsec_agent_framework.graph_semantics import (
        legal_next_node_ids,
        legal_transition_map,
    )

    spec = canonical_graph_spec()
    assert legal_next_node_ids(spec, "enumerate") == ("decide",)
    assert legal_next_node_ids(spec, "decide") == ("prove", "close", "enumerate")
    assert legal_next_node_ids(spec, "prove") == ("verify",)
    assert legal_next_node_ids(spec, "verify") == ("decide", "close")
    assert legal_next_node_ids(spec, "close") == ("decide", "enumerate")
    assert any(edge.source == "close" and edge.target == "END" for edge in spec.edges)

    node_ids = {
        str(node.node_id or "").strip()
        for node in spec.nodes
        if str(node.node_id or "").strip()
    }
    transitions = legal_transition_map(spec)
    assert set(transitions) == node_ids
    assert all(isinstance(value, tuple) for value in transitions.values())


def test_host_target_graph_publishes_one_persistent_agent_loop():
    spec = build_host_target_agent_loop_graph_spec()
    assert spec.graph_id == "netsec-v2-host-target-agent-loop"
    assert spec.entrypoint == INITIALIZE
    assert spec.terminal_nodes == (FINISH,)
    assert tuple(node.node_id for node in spec.nodes) == (
        INITIALIZE,
        AGENT_TURN,
        TOOL_ACTIONS,
        HUMAN_GATE,
        VERIFY_CLAIMS,
        FINISH,
    )

    edges = {(edge.source, edge.target, edge.condition) for edge in spec.edges}
    assert (INITIALIZE, AGENT_TURN, "") in edges
    assert (AGENT_TURN, TOOL_ACTIONS, "execute_tools") in edges
    assert (AGENT_TURN, AGENT_TURN, "contract_repair") in edges
    assert (AGENT_TURN, HUMAN_GATE, "request_gate") in edges
    assert (AGENT_TURN, VERIFY_CLAIMS, "submit_claims") in edges
    assert (AGENT_TURN, FINISH, "finish") in edges
    assert (TOOL_ACTIONS, AGENT_TURN, "") in edges
    assert (VERIFY_CLAIMS, AGENT_TURN, "evidence_needs_work") in edges
    assert (VERIFY_CLAIMS, FINISH, "claims_terminal") in edges


def _minimal_fanout_spec():
    from netsec_agent_framework.models import (
        AgentGraphEdge,
        AgentGraphNode,
        AgentGraphSpec,
    )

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
    from netsec_agent_framework.models import AgentGraphEdge

    assert validate_graph_spec(_minimal_fanout_spec()) == ()

    bad = _minimal_fanout_spec()
    bad.edges = (
        *bad.edges[:1],
        AgentGraphEdge(
            source="a",
            target="b",
            framework_target="langgraph_send",
            fanout_targets=(),
        ),
    )
    assert any("fanout_targets" in issue for issue in validate_graph_spec(bad))


def test_minimal_true_fanout_executes_both_targets():
    from netsec_agent_framework.langgraph_backend import compile_netsec_v2_langgraph

    executed: list[str] = []

    def make_handler(node_id: str):
        def handler(state):  # noqa: ANN001, ARG001
            executed.append(node_id)
            return {"current_node": node_id}

        return handler

    compiled = compile_netsec_v2_langgraph(
        spec=_minimal_fanout_spec(),
        node_handlers={
            "a": make_handler("a"),
            "b": make_handler("b"),
            "c": make_handler("c"),
        },
        entrypoint="a",
    )
    compiled.invoke({"current_node": ""})
    assert "b" in executed and "c" in executed
