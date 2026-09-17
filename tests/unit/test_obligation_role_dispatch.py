"""S2 step 2: a role node is served by the legacy node that implements it.

The bridge dispatches by ``node_id``; swapping the graph in one move would leave
every branch dead and the five roles unserved.  This seam makes the switch
incremental: the role presents the legacy node id to the bridge, so the existing
(tested) branches serve the obligation graph.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_agent_framework.graph_spec import build_netsec_v2_graph_spec  # noqa: E402
from netsec_agent_framework.obligation_graph_spec import (  # noqa: E402
    OBLIGATION_GRAPH_NODES,
)
from netsec_agent_framework.obligation_role_dispatch import (  # noqa: E402
    LEGACY_NODE_FOR_ROLE,
    dispatch_target,
    is_obligation_role,
)


def test_every_role_has_a_legacy_node_and_that_node_exists() -> None:
    legacy_nodes = {node.node_id for node in build_netsec_v2_graph_spec().nodes}

    assert set(LEGACY_NODE_FOR_ROLE) == set(OBLIGATION_GRAPH_NODES), (
        "the mapping is a total function over the graph's roles"
    )
    missing = {role: node for role, node in LEGACY_NODE_FOR_ROLE.items() if node not in legacy_nodes}
    assert missing == {}, f"roles mapped to nodes the legacy graph does not have: {missing}"


def test_a_role_dispatches_to_its_legacy_node_and_service() -> None:
    node_id, service = dispatch_target("prove", "")
    assert (node_id, service) == ("host_pentest", "agent.core.orchestrator")

    # A legacy node passes through untouched -- the seam must not rewrite the
    # graph that is still running.
    assert dispatch_target("web_surface_assessment", "netsec_web_intel_agent.web_surface") == (
        "web_surface_assessment",
        "netsec_web_intel_agent.web_surface",
    )


def test_the_seam_is_explicit_about_what_is_a_role() -> None:
    for role in OBLIGATION_GRAPH_NODES:
        assert is_obligation_role(role) is True
    assert is_obligation_role("host_pentest") is False
    assert is_obligation_role("") is False


def test_the_service_handlers_send_the_legacy_node_for_a_role() -> None:
    """The wiring, not just the table: a built handler must present the legacy id."""

    from netsec_agent_framework.obligation_graph_spec import build_obligation_graph_spec
    from netsec_agent_framework.service_handlers import build_service_node_handlers

    seen: list[tuple[str, str]] = []

    def _caller(call, global_state):  # noqa: ANN001 - test double
        seen.append((call.node_id, call.netsec_service))
        return _result(call)

    handlers = build_service_node_handlers(
        _caller, dry_run=True, spec=build_obligation_graph_spec()
    )
    assert {"enumerate", "decide", "prove", "verify", "close"} <= set(handlers)
    handlers["prove"]({})
    assert seen[-1] == ("host_pentest", "agent.core.orchestrator")


def _result(call):  # noqa: ANN001 - test helper
    from netsec_agent_framework.service_handlers import AgentGraphServiceResult

    return AgentGraphServiceResult(node_id=call.node_id, status="completed", summary="ok")
