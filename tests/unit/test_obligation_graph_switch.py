"""The obligation graph is the product graph.

The switch this file used to test is gone (C32-C34, 2026-09-18): the methodology graph
and the environment variable that chose between the two were deleted, because a second
compilable graph makes "which product is live?" an environment fact.  What remains worth
pinning is that the one graph is coherent -- every read a node declares has a writer or a
declared outside source -- and that its vocabulary is the five roles.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_agent_framework.graph_consistency import (  # noqa: E402
    validate_graph_spec,
    validate_state_contract,
)
from netsec_agent_framework.graph_spec import canonical_graph_spec  # noqa: E402
from netsec_agent_framework.obligation_graph_spec import (  # noqa: E402
    build_obligation_graph_spec,
)


def test_the_product_graph_is_the_obligation_graph() -> None:
    spec = canonical_graph_spec()
    assert spec.graph_id == "netsec-v2-obligation-graph"
    assert validate_graph_spec(spec) == ()
    assert tuple(node.node_id for node in spec.nodes) == (
        "enumerate",
        "decide",
        "prove",
        "verify",
        "close",
    )


def test_the_graph_satisfies_the_state_contract() -> None:
    """Every read a node declares must have a writer or a declared outside source."""

    spec = canonical_graph_spec()
    assert validate_graph_spec(spec) == (), spec.graph_id
    assert validate_state_contract(spec) == (), spec.graph_id
    # The builder and the canonical spec are the same graph: one source, so a reader
    # cannot look at a graph the runtime would not build.
    built = build_obligation_graph_spec()
    assert built.graph_id == spec.graph_id
    assert built.model_dump(mode="json") == spec.model_dump(mode="json")
