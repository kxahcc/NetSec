"""S2: the obligation graph spec -- five roles, their edges, validated.

This is the first step of replacing the methodology pipeline: the spec exists and
is validated on its own, while the pipeline still runs.  The switch and the
deletion of the old graph follow in separate steps, each verifiable.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_agent_framework.graph_consistency import validate_graph_spec  # noqa: E402
from netsec_agent_framework.obligation_graph_spec import (  # noqa: E402
    OBLIGATION_GRAPH_NODES,
    build_obligation_graph_spec,
)


def test_the_spec_is_valid_and_has_five_roles_in_order() -> None:
    spec = build_obligation_graph_spec()

    assert validate_graph_spec(spec) == ()
    assert tuple(node.node_id for node in spec.nodes) == OBLIGATION_GRAPH_NODES
    assert spec.entrypoint == "enumerate"
    assert spec.terminal_nodes == ("close",)


def test_the_edges_are_the_ones_the_design_calls_for() -> None:
    spec = build_obligation_graph_spec()
    edges = {(edge.source, edge.target, edge.framework_target) for edge in spec.edges}

    assert edges == {
        ("enumerate", "decide", "langgraph_edge"),
        ("decide", "END", "langgraph_conditional_edge"),
        ("decide", "prove", "langgraph_send"),
        ("decide", "close", "langgraph_conditional_edge"),
        ("decide", "enumerate", "langgraph_conditional_edge"),
        ("prove", "verify", "langgraph_edge"),
        ("verify", "decide", "langgraph_conditional_edge"),
        ("verify", "close", "langgraph_conditional_edge"),
        # ``close`` is terminal but not an unconditional end: nothing enumerated yet
        # means there is no ledger to close, so the graph goes back for the work.
        ("close", "enumerate", "langgraph_conditional_edge"),
        ("close", "decide", "langgraph_conditional_edge"),
        ("close", "END", "langgraph_conditional_edge"),
    }
    assert len(spec.edges) == 12


def test_the_supervisor_owns_the_order_and_the_proof_node_owns_the_tools() -> None:
    spec = build_obligation_graph_spec()
    by_id = {node.node_id: node for node in spec.nodes}

    # The model owns the order: only `decide` selects work.
    assert "selected_obligation_ids" in by_id["decide"].state_writes
    assert by_id["decide"].kind == "supervisor"
    # Proof is where tools and the model/tool loop live.
    assert by_id["prove"].owns_tools is True
    # The judge writes verdicts and gaps, never findings text.
    assert "obligation_missing" in by_id["verify"].state_writes
    assert by_id["verify"].kind == "evidence_worker"
    # Nothing but `close` is terminal.
    assert [node.node_id for node in spec.nodes if node.node_id in spec.terminal_nodes] == ["close"]


def test_the_graph_state_is_the_ledger_not_a_stage_checklist() -> None:
    spec = build_obligation_graph_spec()

    assert "obligation_ledger" in spec.state_contract
    joined = " ".join(spec.invariants)
    assert "terminal state" in joined
    # No stage vocabulary leaked back in as a state lane.
    assert not any("stage" in key for key in spec.state_contract)


def test_the_described_shape_matches_the_declared_one() -> None:
    """C71 (2026-09-18): the title said "seven edges" beside ten declared ones.

    A description that states a different number than the structure next to it is a
    reading somebody will later trust -- and ``/agent-framework`` published both in the
    same response, so a reader had no way to tell which was current.  The seven-edge core
    loop is real.  The three ledger guards keep an empty or unfinished ledger from
    looking closed.  The additional session exits keep Stage 1 from entering Host proof
    after a parked or blocked decision.  The title states the complete shape.
    """

    spec = build_obligation_graph_spec()
    declared = len(spec.edges)

    assert declared == 12, "the shape changed; make the title and the docstring say the new number"
    assert "seven-edge core" in spec.title, (
        f"the title does not describe the shape next to it: {spec.title!r}"
    )
    # The three guards are the ones the title is talking about: each of them exists to keep
    # "nothing enumerated / not finished" from being read as "closed".
    guards = {
        (edge.source, edge.target)
        for edge in spec.edges
        if (edge.source, edge.target)
        in {("decide", "enumerate"), ("close", "decide"), ("close", "enumerate")}
    }
    assert len(guards) == 3
    assert {
        edge.condition
        for edge in spec.edges
        if edge.source == "decide" and edge.target == "END"
    } == {
        "stage2_handoff_started",
        "stage1_session_boundary_reached",
    }
