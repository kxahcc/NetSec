"""A run starts at a node of the graph that is actually running.

The persisted state carries a node cursor so a parked run resumes where it
stopped.  While two orchestrations coexist -- the two-stage methodology graph and
the obligation graph -- the projection can write a cursor in one graph's naming
while the other graph is the one being built.  If the runtime takes that name at
face value, the run dies on its first step (``unknown_graph_node``) and no
obligation is ever worked; the switch to the new orchestration then looks like it
was never made.

These tests pin the two halves of the contract: the runtime only enters a node of
the graph it built, and the projection only names a node of the active graph.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for candidate in (ROOT / "services" / "api", ROOT / "services" / "agent-framework"):
    if str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

import pytest  # noqa: E402

from netsec_agent_framework import AgentGraphRunRequest, NetSecAgentGlobalState  # noqa: E402
from netsec_agent_framework.graph_spec import (  # noqa: E402
    build_netsec_v2_graph_spec,
    canonical_graph_spec,
)
from netsec_agent_framework.graph_semantics import GraphRoutingError, next_node  # noqa: E402
from netsec_agent_framework.langgraph_backend import compile_netsec_v2_langgraph  # noqa: E402
from netsec_agent_framework.obligation_graph_spec import build_obligation_graph_spec  # noqa: E402
from netsec_agent_framework.runtime import _entrypoint_for_active_graph, _run_spec_dry  # noqa: E402


def test_a_cursor_of_another_graph_starts_at_the_entrypoint() -> None:
    obligation = build_obligation_graph_spec()

    node_id, notes = _entrypoint_for_active_graph("host_pentest", obligation)

    assert obligation.entrypoint == "enumerate"
    assert node_id == "enumerate"
    assert notes and "host_pentest" in notes[0]
    assert "obligation" in notes[0]


def test_a_cursor_the_graph_owns_is_honoured() -> None:
    # The methodology graph keeps resuming exactly where it parked: an empty or
    # own-naming cursor is not a substitution, so no note is recorded.
    legacy = build_netsec_v2_graph_spec()
    assert _entrypoint_for_active_graph("host_pentest", legacy) == ("host_pentest", ())
    assert _entrypoint_for_active_graph("", legacy) == ("operator_intake", ())

    obligation = build_obligation_graph_spec()
    assert _entrypoint_for_active_graph("prove", obligation) == ("prove", ())
    assert _entrypoint_for_active_graph("", obligation) == ("enumerate", ())


def test_the_cursor_of_another_graph_is_replaced_and_recorded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NETSEC_AGENT_GRAPH", "obligation")

    response = _run_spec_dry(
        AgentGraphRunRequest(
            initial_state=NetSecAgentGlobalState(
                engagement_id="eng-cursor-1",
                operator_intent="cursor written by the other orchestration",
                current_node="host_pentest",
                current_phase="host_pentest_running",
            ),
            max_nodes=6,
        )
    )

    # The run enters the obligation graph's own entrypoint, and the substitution
    # is named.  (That the walk then completes is the next slice: see below.)
    assert response.node_runs, "the run entered no node at all"
    assert response.node_runs[0].node_id == "enumerate"
    assert any("host_pentest" in note for note in response.notes)


@pytest.mark.xfail(
    reason=(
        "the obligation graph is not drivable yet: the deterministic walk still routes "
        "from the methodology graph's node names, and nothing supplies the obligation "
        "ledger its conditions read. Both are the next slice; until then the graph run "
        "fails right after its entrypoint."
    ),
    strict=False,
)
def test_the_obligation_graph_walks_to_a_terminal_state(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETSEC_AGENT_GRAPH", "obligation")

    response = _run_spec_dry(
        AgentGraphRunRequest(
            initial_state=NetSecAgentGlobalState(
                engagement_id="eng-cursor-2",
                operator_intent="walk the obligation graph",
                current_node="host_pentest",
                current_phase="host_pentest_running",
            ),
            max_nodes=6,
        )
    )

    assert response.status != "failed"
    assert {run.node_id for run in response.node_runs} <= {
        "enumerate",
        "decide",
        "prove",
        "verify",
        "close",
    }


def test_the_projection_only_names_a_node_of_the_active_graph(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from netsec_control_plane.app_helpers import _agent_framework_node_for_phase

    monkeypatch.delenv("NETSEC_AGENT_GRAPH", raising=False)
    assert _agent_framework_node_for_phase("host_pentest_running") == "host_pentest"
    assert _agent_framework_node_for_phase("asset_discovery") == "web_asset_discovery"

    monkeypatch.setenv("NETSEC_AGENT_GRAPH", "obligation")
    node_ids = {node.node_id for node in canonical_graph_spec().nodes}
    for phase in (
        "asset_discovery",
        "web_surface_assessment",
        "stage2_handoff",
        "host_pentest_running",
        "evidence_judge",
        "report",
        "a_phase_the_table_never_heard_of",
    ):
        assert _agent_framework_node_for_phase(phase) in node_ids


def test_routing_never_leaves_the_active_graph(monkeypatch: pytest.MonkeyPatch) -> None:
    state = NetSecAgentGlobalState(engagement_id="eng-route-1", scope_snapshot_id="scope-1")

    # The methodology graph: its own nodes route to its own nodes, unchanged.
    monkeypatch.delenv("NETSEC_AGENT_GRAPH", raising=False)
    assert next_node("host_pentest", state) == "evidence_judge"

    # The obligation graph: a routing table that does not know these nodes must say
    # so, instead of inventing a node that belongs to the other orchestration.
    monkeypatch.setenv("NETSEC_AGENT_GRAPH", "obligation")
    with pytest.raises(GraphRoutingError) as excinfo:
        next_node("enumerate", state)
    assert "obligation" in str(excinfo.value)


def test_the_compiler_refuses_a_spec_with_an_unroutable_condition(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NETSEC_AGENT_GRAPH", "obligation")

    # The obligation graph declares conditional edges on ``decide``/``verify`` and
    # the compiler has no route function for those roles yet, so building it must
    # stop with a named reason rather than silently dropping the edges.
    with pytest.raises(GraphRoutingError) as excinfo:
        compile_netsec_v2_langgraph(spec=canonical_graph_spec())
    message = str(excinfo.value)
    assert "decide" in message and "verify" in message
