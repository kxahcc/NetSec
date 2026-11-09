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
HOST_GRAPH = ROOT / "services" / "agent-framework" / "netsec_agent_framework" / "legacy_host_stage_graph.py"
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


def test_the_global_compiler_has_no_routing_table() -> None:
    """C63 (2026-09-18): the compiler's routing table and its routers are deleted.

    They belonged to the 16-node methodology graph and were reachable only for a spec
    that brings no router -- which the product graph always does -- so they compiled
    nothing the product ran.  A graph's routes are its edges, evaluated by the graph's own
    router -- and the node-level model routing that asked the model to *choose* one of
    those edges is gone with it (the reading of who decides is now per role; see
    ``test_model_participation_reading``).
    """

    from netsec_agent_framework.graph_spec import canonical_graph_spec

    assert "conditional_routes" not in GLOBAL_GRAPH.read_text(encoding="utf-8-sig")

    live_nodes = {node.node_id for node in canonical_graph_spec().nodes}
    assert live_nodes == {"enumerate", "decide", "prove", "verify", "close"}, (
        "the live graph's vocabulary changed; this file's assumptions are stale"
    )



def test_the_bridge_has_no_model_route_wiring() -> None:
    """C63 (2026-09-18): the node-level model route is deleted, not merely unused.

    The bridge used to ask the model to choose the next node at every visit and record
    the outcome in the service result's audit payload; the reading that counted those
    outcomes named "decision points" derived from the *shape* of the graph's branches.
    With one graph whose branches belong to the ledger, that wiring never fires -- so the
    reading was describing a mechanism nobody ran.
    """

    bridge = BRIDGE.read_text(encoding="utf-8-sig")

    for name in (
        "_top_level_model_route_conditions",
        "_GLOBAL_MODEL_ROUTABLE_NODES",
        "resolve_global_model_route",
        "_global_model_route_patch",
        "model_route_decision",
    ):
        assert name not in bridge, f"the node-level model route came back: {name}"
    assert not re.search(r"model_route_fn", bridge), (
        "the proposer chain came back; the model's decisions live in the roles now"
    )
