"""The live orchestration contract has no hidden per-node model router."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BRIDGE = ROOT / "services" / "control_plane" / "netsec_control_plane" / "agent_framework_bridge.py"
GLOBAL_GRAPH = ROOT / "services" / "control_plane" / "netsec_agent_framework" / "langgraph_backend.py"
LEGACY_HOST_GRAPH = (
    ROOT
    / "services"
    / "control_plane"
    / "netsec_agent_framework"
    / "legacy_host_stage_graph.py"
)


def test_the_global_compiler_has_no_routing_table() -> None:
    from netsec_agent_framework.graph_spec import canonical_graph_spec

    assert "conditional_routes" not in GLOBAL_GRAPH.read_text(encoding="utf-8-sig")

    live_nodes = {node.node_id for node in canonical_graph_spec().nodes}
    assert live_nodes == {"enumerate", "decide", "prove", "verify", "close"}


def test_the_bridge_has_no_model_route_wiring() -> None:
    bridge = BRIDGE.read_text(encoding="utf-8-sig")

    for name in (
        "_top_level_model_route_conditions",
        "_GLOBAL_MODEL_ROUTABLE_NODES",
        "resolve_global_model_route",
        "_global_model_route_patch",
        "model_route_decision",
    ):
        assert name not in bridge, f"the node-level model route came back: {name}"
    assert not re.search(r"model_route_fn", bridge)


def test_the_legacy_host_stage_graph_is_physically_absent() -> None:
    assert not LEGACY_HOST_GRAPH.exists()
