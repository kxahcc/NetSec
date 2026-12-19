"""Graph-spec consistency helpers for V2-C-6a.

These functions are read-only validators. They do not execute LangGraph and do
not replace the compiled graph; they expose when ``graph_spec.py`` and the
backend/route definitions drift apart.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .models import AgentGraphSpec


def spec_node_ids(spec: AgentGraphSpec) -> frozenset[str]:
    return frozenset(node.node_id for node in spec.nodes)


def spec_edge_keys(spec: AgentGraphSpec) -> frozenset[tuple[str, str, str]]:
    return frozenset((edge.source, edge.target, edge.condition) for edge in spec.edges)


def compiled_graph_outline(compiled: Any) -> tuple[frozenset[str], frozenset[tuple[str, str]], frozenset[tuple[str, str, str]]]:
    """Extract a normalized LangGraph outline for comparison with a spec."""
    graph = compiled.get_graph()
    nodes = frozenset(node for node in graph.nodes if node not in {"__start__", "__end__"})
    plain: set[tuple[str, str]] = set()
    conditional: set[tuple[str, str, str]] = set()
    for edge in graph.edges:
        source = edge.source
        target = edge.target
        if source == "__start__":
            continue
        target = "__end__" if target == "END" else target
        if edge.conditional:
            conditional.add((source, target, str(edge.data or "")))
        else:
            plain.add((source, target))
    return nodes, frozenset(plain), frozenset(conditional)


def spec_graph_outline(spec: AgentGraphSpec) -> tuple[frozenset[str], frozenset[tuple[str, str]], frozenset[tuple[str, str, str]]]:
    nodes = frozenset(node.node_id for node in spec.nodes)
    plain = frozenset(
        (edge.source, "__end__" if edge.target == "END" else edge.target)
        for edge in spec.edges
        if edge.framework_target == "langgraph_edge"
    )
    conditional = frozenset(
        (edge.source, "__end__" if edge.target == "END" else edge.target, edge.condition)
        for edge in spec.edges
        if edge.framework_target == "langgraph_conditional_edge"
    )
    return nodes, plain, conditional


def compare_spec_to_compiled(spec: AgentGraphSpec, compiled: Any) -> tuple[str, ...]:
    spec_nodes, spec_plain, spec_conditional = spec_graph_outline(spec)
    compiled_nodes, compiled_plain, compiled_conditional = compiled_graph_outline(compiled)
    issues: list[str] = []
    if spec_nodes != compiled_nodes:
        issues.append(f"node set mismatch: spec-only={sorted(spec_nodes - compiled_nodes)} compiled-only={sorted(compiled_nodes - spec_nodes)}")
    if spec_plain != compiled_plain:
        issues.append(f"plain edge mismatch: spec-only={sorted(spec_plain - compiled_plain)} compiled-only={sorted(compiled_plain - spec_plain)}")
    from .graph_semantics import graph_router_for  # noqa: PLC0415 - graph_semantics imports this module

    if graph_router_for(spec) is None:
        # This graph is compiled from its condition names.  Compare the concrete
        # source->target transitions first: LangGraph may collapse several
        # condition labels that share one target into a single rendered edge.
        # Single-condition transitions still compare their condition name exactly.
        spec_transitions = {(source, target) for source, target, _ in spec_conditional}
        compiled_transitions = {(source, target) for source, target, _ in compiled_conditional}
        if spec_transitions != compiled_transitions:
            issues.append(
                "conditional transition mismatch: spec-only="
                f"{sorted(spec_transitions - compiled_transitions)} "
                "compiled-only="
                f"{sorted(compiled_transitions - spec_transitions)}"
            )
        spec_conditions: dict[tuple[str, str], set[str]] = {}
        for source, target, condition in spec_conditional:
            spec_conditions.setdefault((source, target), set()).add(condition)
        compiled_conditions: dict[tuple[str, str], set[str]] = {}
        for source, target, condition in compiled_conditional:
            compiled_conditions.setdefault((source, target), set()).add(condition)
        for transition in sorted(spec_transitions & compiled_transitions):
            expected = spec_conditions.get(transition, set())
            observed = compiled_conditions.get(transition, set())
            if len(expected) == 1 and observed and observed != expected:
                issues.append(
                    f"conditional edge mismatch at {transition!r}: "
                    f"spec={sorted(expected)} compiled={sorted(observed)}"
                )
            elif len(expected) > 1 and observed and not observed.issubset(expected):
                issues.append(
                    f"conditional edge mismatch at {transition!r}: "
                    f"compiled labels {sorted(observed)} are not a subset of "
                    f"spec labels {sorted(expected)}"
                )
        return tuple(issues)

    # A router-driven graph the compiler reaches through one route function.  LangGraph
    # then records its branches as (source, target) pairs without the spec's condition
    # names, and a ``Send`` fan-out arrives as a conditional edge as well -- so comparing
    # *names* here would report every branch as missing, and a comparison loosened to
    # ignore them would pass a graph whose branches were replaced.  What is compared is
    # the transitions the graph can actually make.
    expected = {(source, target) for source, target, _ in spec_conditional} | {
        (edge.source, "__end__" if target == "END" else target)
        for edge in spec.edges
        if edge.framework_target == "langgraph_send"
        for target in (tuple(edge.fanout_targets) or (edge.target,))
    }
    actual = {(source, target) for source, target, _ in compiled_conditional}
    if expected != actual:
        issues.append(
            "conditional transition mismatch: spec-only="
            f"{sorted(expected - actual)} compiled-only={sorted(actual - expected)}"
        )
    return tuple(issues)


def ensure_graph_spec_valid(spec: AgentGraphSpec) -> AgentGraphSpec:
    issues = validate_graph_spec(spec)
    if issues:
        raise ValueError("invalid AgentGraphSpec: " + " | ".join(issues))
    return spec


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
        if edge.framework_target == "langgraph_send" and not edge.fanout_targets:
            issues.append(f"send edge {edge.source!r} has no fanout_targets")
        for fanout_target in edge.fanout_targets:
            if fanout_target not in nodes and fanout_target != "END":
                issues.append(
                    f"send edge {edge.source!r} fanout target {fanout_target!r} is not a declared node or END"
                )
        key = (edge.source, edge.target, edge.condition)
        if key in seen:
            issues.append(f"duplicate edge {key!r}")
        seen.add(key)
    for node_id in nodes:
        if node_id != spec.entrypoint and node_id not in spec.terminal_nodes:
            if not any(
                edge.target == node_id or node_id in edge.fanout_targets
                for edge in spec.edges
            ):
                issues.append(f"node {node_id!r} is unreachable")
    return tuple(issues)


#: Where a state name may come from, when no node in this graph writes it.
#: Declared rather than guessed: ``runtime`` is the control plane (records, stores,
#: configuration), ``operator`` is a human decision, ``handoff`` is the previous
#: stage's record, ``stage1`` is the Stage-1 lane.
EXTERNAL_STATE_SOURCE_KINDS: tuple[str, ...] = (
    "runtime",
    "operator",
    "handoff",
    "stage1",
)


def validate_state_contract(spec: AgentGraphSpec) -> tuple[str, ...]:
    """Check the cross-layer state contract (AS-11).

    A node declaring ``state_reads=("handoff_id",)`` is stating "I need this fact to
    arrive from somewhere".  Nothing checked that it *does* arrive: measured
    2026-09-17, nine names were read by nodes and written by no node in either the
    global or the host spec.  Some of them are perfectly legitimate inputs from
    outside the node graph (the handoff record, the mission's risk mode, the
    operator's target selection), but the spec could not tell those apart from a
    node waiting for a fact nobody produces -- which is the "parked with no driver"
    failure in its most basic form.

    ``spec.metadata["external_state_inputs"]`` declares the legitimate ones
    (``{name: source_kind}``).  This function reports:

    * a read that no node writes and no external input declares;
    * a declaration nobody reads (a dead contract entry);
    * a declaration with an unknown source kind.
    """

    written = {
        str(name)
        for node in spec.nodes
        for name in (node.state_writes or ())
    }
    declared = spec.metadata.get("external_state_inputs") if isinstance(spec.metadata, Mapping) else None
    external: dict[str, str] = dict(declared) if isinstance(declared, Mapping) else {}
    read_by: dict[str, list[str]] = {}
    for node in spec.nodes:
        for name in node.state_reads or ():
            read_by.setdefault(str(name), []).append(str(node.node_id))
    issues: list[str] = []
    for name, readers in sorted(read_by.items()):
        if name in written or name in external:
            continue
        issues.append(
            f"state {name!r} is read by {', '.join(readers[:3])} but written by no node "
            "and declared by no external input"
        )
    for name, kind in sorted(external.items()):
        if str(kind) not in EXTERNAL_STATE_SOURCE_KINDS:
            issues.append(
                f"external input {name!r} declares unknown source kind {kind!r} "
                f"(allowed: {', '.join(EXTERNAL_STATE_SOURCE_KINDS)})"
            )
        if name not in read_by:
            issues.append(f"external input {name!r} is declared but no node reads it")
    return tuple(issues)
