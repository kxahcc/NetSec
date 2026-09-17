"""The orchestration contract: which transitions may consult a model.

The design is a deterministic spine with a small number of genuine judgment
points. That split has to be discoverable from the code, because the previous
shape was not: a dead helper ``_route_with_waiting`` read as
``_waiting_route(state) or _maybe_model_route(...)``, i.e. as though *every*
transition consulted a model, while the real composition was that only three
route functions call ``_maybe_model_route``. Reading the dead helper led to a
wrong conclusion during review.

These tests pin the real allow-list so it cannot drift silently.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOST_GRAPH = ROOT / "services" / "agent-framework" / "netsec_agent_framework" / "host_stage_graph.py"
BRIDGE = ROOT / "services" / "api" / "netsec_control_plane" / "agent_framework_bridge.py"
SEMANTICS = ROOT / "services" / "agent-framework" / "netsec_agent_framework" / "graph_semantics.py"
GLOBAL_GRAPH = ROOT / "services" / "agent-framework" / "netsec_agent_framework" / "langgraph_backend.py"

# The only Host transitions allowed to consult a model, and the only top-level
# nodes allowed to route semi-autonomously.
EXPECTED_HOST_MODEL_ROUTES = frozenset(
    {"_route_after_high_risk_gate", "_route_after_host_evidence", "_route_after_repair_reflection"}
)
EXPECTED_GLOBAL_MODEL_ROUTABLE_NODES = frozenset({"scope_confirmation", "evidence_judge"})
# The single guarded wrapper every model-routable Host transition goes through.
GUARDED_MODEL_ROUTE_HELPER = "_maybe_model_route_guarded"


def _calls_in_functions(path: Path, callee: str) -> set[str]:
    """Names of top-level functions in ``path`` that call ``callee``."""

    tree = ast.parse(path.read_text(encoding="utf-8-sig"))
    found: set[str] = set()
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                target = child.func
                name = target.id if isinstance(target, ast.Name) else getattr(target, "attr", "")
                if name == callee:
                    found.add(node.name)
                    break
    return found


def test_only_the_declared_host_transitions_consult_a_model() -> None:
    direct = _calls_in_functions(HOST_GRAPH, "_maybe_model_route") - {GUARDED_MODEL_ROUTE_HELPER}
    guarded = _calls_in_functions(HOST_GRAPH, GUARDED_MODEL_ROUTE_HELPER)
    routes = direct | guarded

    assert routes == set(EXPECTED_HOST_MODEL_ROUTES), (
        "Host model-routable transitions drifted: "
        f"unexpected={sorted(routes - EXPECTED_HOST_MODEL_ROUTES)} "
        f"missing={sorted(EXPECTED_HOST_MODEL_ROUTES - routes)}"
    )
    # A transition either uses the guarded wrapper or the plain router, never both.
    assert not (direct & guarded), f"double-routed transitions: {sorted(direct & guarded)}"


def test_the_guarded_router_is_only_reached_from_the_declared_transitions() -> None:
    """The one-way safety guard must not become a generic back door: the model
    may redirect work at the declared judgment points and nowhere else."""

    callers = _calls_in_functions(HOST_GRAPH, GUARDED_MODEL_ROUTE_HELPER)

    assert callers <= set(EXPECTED_HOST_MODEL_ROUTES), (
        "guarded model routing leaked outside the declared transitions: "
        f"unexpected={sorted(callers - EXPECTED_HOST_MODEL_ROUTES)}"
    )


def test_the_dead_route_helper_stays_deleted() -> None:
    """It had no callers and its body misrepresented the real composition."""

    assert "_route_with_waiting" not in HOST_GRAPH.read_text(encoding="utf-8-sig")


def test_every_host_route_parks_before_it_decides() -> None:
    """Waiting is the first question at every Host transition: a run that is
    waiting on an external handler must park rather than be routed onward."""

    source = HOST_GRAPH.read_text(encoding="utf-8-sig")
    tree = ast.parse(source)
    route_functions = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name.startswith("_route_after")
    ]
    assert route_functions, "no Host route functions found"
    without_guard: list[str] = []
    for node in route_functions:
        body_source = ast.get_source_segment(source, node) or ""
        if "_waiting_route(" not in body_source:
            without_guard.append(node.name)

    assert not without_guard, f"Host routes that do not check the waiting state first: {without_guard}"


def test_the_global_routing_table_names_exactly_the_nodes_that_ask_a_model() -> None:
    """F61 (AS-1): who asks the model is pinned by the routing table itself.

    The Host side has this guard (only the three declared transitions call the
    guarded router); the global side only pinned the *allow-list contents*, so a
    router could start consulting the model -- or the list could grow a node
    nobody asks -- without a test noticing.  The source of truth for "which node
    uses which router" is the ``conditional_routes`` table in the backend, and the
    answer must be exactly ``MODEL_ROUTABLE_NODES``.
    """

    from netsec_agent_framework.graph_semantics import MODEL_ROUTABLE_NODES

    tree = ast.parse(GLOBAL_GRAPH.read_text(encoding="utf-8-sig"))
    routes: dict[str, str] = {}
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        for child in ast.walk(node):
            if not isinstance(child, ast.Assign) or not isinstance(child.value, ast.Dict):
                continue
            if not any(
                isinstance(target, ast.Name) and target.id == "conditional_routes"
                for target in child.targets
            ):
                continue
            for key, value in zip(child.value.keys, child.value.values):
                if isinstance(key, ast.Constant) and isinstance(value, ast.Name):
                    routes[str(key.value)] = value.id
    assert routes, "the routing table is gone"

    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}

    def _asks_the_model(function_name: str) -> bool:
        node = functions.get(function_name)
        assert node is not None, f"router {function_name} is declared but not defined"
        return any(
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Name)
            and call.func.id == "_maybe_model_route"
            for call in ast.walk(node)
        )

    asking = {node_id for node_id, router in routes.items() if _asks_the_model(router)}
    assert asking == set(MODEL_ROUTABLE_NODES), (
        f"routers that ask the model: {sorted(asking)}; declared: {sorted(MODEL_ROUTABLE_NODES)}"
    )
    # Every other declared router is deterministic: say so explicitly so a new one
    # cannot slip in without a decision.
    deterministic = sorted(node_id for node_id in routes if node_id not in asking)
    assert deterministic == [
        "asm_depth_assessment",
        "asset_review",
        "host_pentest",
        # F77: `target_selection` stays deterministic because its alternatives
        # follow from a recorded fact (`selected_target_ids`); asking the model
        # there would let it contradict the record.
        "target_selection",
        "web_surface_assessment",
    ], deterministic


def test_the_global_allow_list_names_only_true_branch_points() -> None:
    """The top-level graph curates its branch points; the Host graph does the
    same by only calling the router from three transitions. Both allow-lists are
    pinned here so neither can widen silently."""

    # The list now lives in the framework's graph semantics -- one home for the
    # router and for every reader of it (the participation reading imports the
    # same name).  This test used to regex a literal in the *bridge*; when the
    # list moved it went red rather than guarding, so it now pins the shape that
    # actually matters: the framework owns the set, and the bridge aliases it
    # instead of keeping a second copy that can drift.
    # F77 (2026-09-17): the allow-list is now *derived* from the graph spec --
    # a decision point is a conditional node with at least two legal
    # continuations.  The old literal ({"scope_confirmation", "evidence_judge"})
    # had drifted from the live path: every node that actually branched reported
    # `not_a_decision_point`, so the model was consulted sixteen times in one run
    # and never once had a choice to make.  Pinning a literal again would let the
    # same drift return; this asserts the derivation instead.
    from netsec_agent_framework.graph_spec import build_netsec_v2_graph_spec
    from netsec_agent_framework.graph_semantics import (
        FACT_DECIDED_BRANCHES,
        MODEL_ROUTABLE_NODES,
    )

    spec = build_netsec_v2_graph_spec()
    conditions: dict[str, set[str]] = {}
    for edge in spec.edges:
        if str(getattr(edge, "framework_target", "") or "") != "langgraph_conditional_edge":
            continue
        source = str(getattr(edge, "source", "") or "").strip()
        condition = str(getattr(edge, "condition", "") or "").strip()
        if not source or not condition or condition in {"service_handler_pending", "host_pentest_terminal"}:
            continue
        conditions.setdefault(source, set()).add(condition)
    expected = {node for node, legal in conditions.items() if len(legal) >= 2} - set(
        FACT_DECIDED_BRANCHES
    )

    assert set(MODEL_ROUTABLE_NODES) == expected, (
        f"global model-routable nodes drifted: {sorted(MODEL_ROUTABLE_NODES)} != {sorted(expected)}"
    )

    bridge = BRIDGE.read_text(encoding="utf-8-sig")
    assert re.search(
        r"_GLOBAL_MODEL_ROUTABLE_NODES\s*=\s*MODEL_ROUTABLE_NODES\b", bridge
    ), "the bridge must alias the framework's allow-list rather than restate it"
    assert not re.search(r"_GLOBAL_MODEL_ROUTABLE_NODES\s*=\s*frozenset", bridge), (
        "a second literal copy of the allow-list is how the two drift apart"
    )
