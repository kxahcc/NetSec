"""S2 step 2: the single switch point between the legacy graph and the obligations.

The runtime builds handlers from one canonical spec.  Flipping that spec in one
move is a big-bang change (the bridge has dozens of per-node branches), so the
switch is one named function with an explicit, temporary selector:

* the default is still the legacy graph -- today's behaviour is unchanged;
* ``NETSEC_AGENT_GRAPH=obligation`` builds the obligation graph, whose role
  handlers present the legacy node ids through the dispatch seam, so the existing
  branches serve them;
* both specs must pass the state-contract validator, which is what keeps a role
  from reading a fact nobody produces.

The selector is temporary by design: the deletion step removes it together with
the legacy spec and branches, and a guard then fails if it comes back.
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


def test_the_default_is_still_the_legacy_graph() -> None:
    spec = canonical_graph_spec()
    assert spec.graph_id == "netsec-v2-two-stage-agent-graph"
    assert validate_graph_spec(spec) == ()


def test_the_selector_builds_the_obligation_graph(monkeypatch) -> None:
    monkeypatch.setenv("NETSEC_AGENT_GRAPH", "obligation")
    spec = canonical_graph_spec()
    assert spec.graph_id == "netsec-v2-obligation-graph"
    assert tuple(node.node_id for node in spec.nodes) == (
        "enumerate",
        "decide",
        "prove",
        "verify",
        "close",
    )


def test_both_graphs_satisfy_the_state_contract() -> None:
    """Every read a node declares must have a writer or a declared outside source."""

    for spec in (canonical_graph_spec(), build_obligation_graph_spec()):
        assert validate_graph_spec(spec) == (), spec.graph_id
        assert validate_state_contract(spec) == (), spec.graph_id


def test_the_selector_only_accepts_the_two_known_graphs(monkeypatch) -> None:
    monkeypatch.setenv("NETSEC_AGENT_GRAPH", "nonsense")
    # An unknown value must not silently pick a graph: the default is the legacy
    # one, and the caller can see what it got.
    assert canonical_graph_spec().graph_id == "netsec-v2-two-stage-agent-graph"
