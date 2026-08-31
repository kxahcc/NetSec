"""Graph-spec consistency helpers for V2-C-6a.

These functions are read-only validators. They do not execute LangGraph and do
not replace the compiled graph; they expose when ``graph_spec.py`` and the
backend/route definitions drift apart.
"""

from __future__ import annotations

from .models import AgentGraphSpec


def spec_node_ids(spec: AgentGraphSpec) -> frozenset[str]:
    return frozenset(node.node_id for node in spec.nodes)


def spec_edge_keys(spec: AgentGraphSpec) -> frozenset[tuple[str, str, str]]:
    return frozenset((edge.source, edge.target, edge.condition) for edge in spec.edges)


def validate_graph_spec(spec: AgentGraphSpec) -> tuple[str, ...]:
    """Return human-readable issues; an empty tuple means the spec is coherent."""
    issues: list[str] = []
    nodes = spec_node_ids(spec)
    if spec.entrypoint not in nodes:
        issues.append(f"entrypoint {spec.entrypoint!r} is not a declared node")
    for terminal in spec.terminal_nodes:
        if terminal not in nodes:
            issues.append(f"terminal node {terminal!r} is not a declared node")
    seen: set[tuple[str, str, str]] = set()
    for edge in spec.edges:
        if edge.source not in nodes:
            issues.append(f"edge source {edge.source!r} is not a declared node")
        if edge.target not in nodes and edge.target != "END":
            issues.append(f"edge target {edge.target!r} is not a declared node or END")
        if edge.framework_target == "langgraph_conditional_edge" and not edge.condition:
            issues.append(f"conditional edge {edge.source!r} -> {edge.target!r} has no condition")
        key = (edge.source, edge.target, edge.condition)
        if key in seen:
            issues.append(f"duplicate edge {key!r}")
        seen.add(key)
    for node_id in nodes:
        if node_id != spec.entrypoint and node_id not in spec.terminal_nodes:
            if not any(edge.target == node_id for edge in spec.edges):
                issues.append(f"node {node_id!r} is unreachable")
    return tuple(issues)
