from __future__ import annotations

from typing import Any

from .models import AgentGraphNode, AgentGraphSpec
from .state import AgentFrameworkHumanInterrupt, NetSecAgentGlobalState, default_human_interrupts

#: Every outcome a decision point can produce, with the reading name it maps to.
MODEL_ROUTE_OUTCOMES: tuple[str, ...] = (
    "present",           # a legal proposal was applied
    "absent",            # the model was asked and proposed nothing
    "illegal",           # the model proposed something outside the legal set
    "error",             # asking the model raised
    "routing_disabled",  # the feature is off, so nobody was asked
    "not_a_decision_point",  # this node is not one of the declared branch points
)


def legal_next_node_ids(spec: AgentGraphSpec, node_id: str) -> tuple[str, ...]:
    """Legal successor node ids for a top-level node (V2-D A3).

    Derived from the graph spec edges, which are the single source of truth for
    the product graph contract (C-6a). ``END`` is the terminal target, not a
    node, so it is excluded. Preserves edge declaration order.
    """
    source = str(node_id or "").strip()
    out: list[str] = []
    for edge in spec.edges:
        if str(edge.source or "").strip() != source:
            continue
        target = str(edge.target or "").strip()
        if target and target != "END" and target not in out:
            out.append(target)
    return tuple(out)


def legal_transition_map(spec: AgentGraphSpec) -> dict[str, tuple[str, ...]]:
    """Top-level node -> legal successor nodes map (V2-D A3).

    Every non-terminal node declares its legal transitions; terminal nodes map
    to an empty tuple. Used to validate model-proposed next steps before they
    are applied (A1/A2).
    """
    return {
        str(node.node_id or "").strip(): legal_next_node_ids(spec, str(node.node_id or "").strip())
        for node in spec.nodes
        if str(node.node_id or "").strip()
    }


def validate_model_next(
    proposed: str,
    *,
    legal_next: tuple[str, ...],
    fallback: str,
) -> tuple[str, str]:
    """Validate a model-proposed next step against the legal transition set.

    Returns ``(accepted, reason)``. Only legal transitions are accepted; an
    empty or illegal proposal falls back to the deterministic route. The reason
    is a stable audit code so the routing decision is evidence-able (V2-D E).
    """
    proposed = str(proposed or "").strip()
    fallback = str(fallback or "").strip()
    if proposed and proposed in legal_next:
        return proposed, "legal_transition_accepted"
    if not proposed:
        return fallback, "empty_proposal_fallback"
    return fallback, "illegal_transition_rejected"


def resolve_model_route(
    *,
    model_routing_enabled: bool,
    deterministic_next: str,
    legal_next: tuple[str, ...],
    model_proposal: str = "",
) -> tuple[str, str]:
    """Resolve a routing decision for semi-autonomous routing (V2-D A1).

    When model routing is disabled (the default), the deterministic route is
    returned unchanged. When enabled, a non-empty model proposal is validated
    against the legal transitions and accepted only if legal; otherwise the
    deterministic route is the fallback. Returns ``(next, reason)``.
    """
    if not model_routing_enabled:
        return deterministic_next, "deterministic_routing"
    return validate_model_next(
        model_proposal,
        legal_next=legal_next,
        fallback=deterministic_next,
    )


def build_node_patch(node: AgentGraphNode, state: NetSecAgentGlobalState) -> dict[str, Any]:
    """Return the canonical safe transition patch for one framework node.

    Production handlers can replace the dry-run service action behind a node,
    but they should preserve these state lanes and routing semantics. Keeping
    this logic shared prevents the deterministic spec runner and the LangGraph
    backend from drifting apart while V2 migrates more Host/Web behavior into
    framework-native nodes.

    ``next_action`` is a *code* the console phrases, not a sentence.  It used to carry an
    English sentence here *and* in the control-plane bridge's own table, with a substring table
    in the console translating them back -- one fact, three implementations (ledger C.150).
    The vocabulary is `product/flow-messages.ts`, and
    `tests/guard/test_the_flow_next_action_codes_are_named.py` fails when a code either
    producer can emit has no phrase there.
    """

    node_actions = {
        "operator_intake": "run_passive_discovery_or_ingest_candidates",
        "scope_confirmation": "route_from_confirmed_scope",
        "web_asset_discovery": "normalize_discovered_assets",
        "asset_review": "review_candidate_assets",
        "web_surface_assessment": "probe_unmeasured_assets",
        "asm_depth_assessment": "advance_asm_depth_lanes",
        "stage1_summary": "review_stage1_coverage",
        "target_selection": "preview_handoff_and_prepare_host_runs",
        "host_pentest": "run_host_pentest_stage",
        "evidence_judge": "review_evidence_and_next_steps",
        "skill_distiller": "draft_skill_from_evidence",
    }
    patch: dict[str, Any] = {
        "current_node": node.node_id,
        "current_phase": _NODE_PHASES.get(node.node_id, "reporting"),
        "next_action": node_actions.get(node.node_id, "review_report_and_conformance"),
    }
    if node.node_id in _WORKER_NODES:
        patch["active_worker_ids"] = append_unique(state.active_worker_ids, node.node_id)
    if node.node_id in _BLOCKER_READING_NODES:
        patch["blockers"] = state.blockers
    return patch


#: The phase each node's patch reports, in the same shape the old branches returned.
_NODE_PHASES: dict[str, str] = {
    "enumerate": "web_surface_assessment",
    "decide": "target_selection",
    "prove": "host_pentest",
    "verify": "evidence_judge",
    "close": "reporting",
    "operator_intake": "intake",
    "scope_confirmation": "scope_confirmed",
    "web_asset_discovery": "asset_discovery",
    "asset_review": "asset_review",
    "web_surface_assessment": "web_surface_assessment",
    "asm_depth_assessment": "asm_depth_assessment",
    "stage1_summary": "stage1_summary",
    "target_selection": "target_selection",
    "host_pentest": "host_pentest",
    "evidence_judge": "evidence_judge",
    "skill_distiller": "skill_distillation",
}

#: Nodes whose patch also stamps the worker it activated.
_WORKER_NODES: frozenset[str] = frozenset(
    {"web_asset_discovery", "web_surface_assessment", "asm_depth_assessment", "host_pentest"}
)

#: Nodes whose patch carries the state's blockers through.
_BLOCKER_READING_NODES: frozenset[str] = frozenset(
    {"web_surface_assessment", "asm_depth_assessment"}
)




class GraphRoutingError(RuntimeError):
    """Raised when a route would leave the graph that is actually running.

    Two ways this happens: the walker is asked about a node the active graph does
    not have, or the routing table sends it to a node the active graph does not
    have.  Both used to be answered with a legacy default (``report_recovery``),
    which turns a naming mismatch into a silent detour -- the run either dies on
    the next step or wanders into a node that belongs to another orchestration.
    """


def next_node(node_id: str, state: NetSecAgentGlobalState) -> str:
    """The node that follows ``node_id``, always inside the active graph."""

    from .graph_spec import canonical_graph_spec

    spec = canonical_graph_spec()
    router = graph_router_for(spec)
    if router is None:
        # One graph, and its routes are the edges it declares.  The methodology table that
        # used to answer here was deleted with the methodology graph (2026-09-18): a
        # fallback router is a second source of routes, and the graph that needed it is
        # gone.
        raise GraphRoutingError(
            f"graph {spec.graph_id!r} declares no router, so its routes cannot be "
            "evaluated; declare one in graph_router_for"
        )
    return router(node_id, state)


def graph_router_for(spec: AgentGraphSpec) -> Any | None:
    """The edge semantics a graph brings.

    A graph's routes are the edges it declares; evaluating their conditions needs
    the graph's own vocabulary (what "all obligations are terminal" means is not a
    platform question).  The graph module therefore owns a router, and both the
    compiled graph and the deterministic walk go through it -- one implementation,
    so a spec cannot describe a branch that nobody takes.
    """

    if spec.graph_id != "netsec-v2-obligation-graph":
        return None
    from .obligation_graph_spec import route_obligation_graph

    return route_obligation_graph


#: Which role of the graph the product runs carries each declared gate.
#:
#: The gates themselves are declared once (``state.default_human_interrupts``); this says
#: where they *fire*.  Declarations still name the methodology graph's nodes, and until
#: that vocabulary is collapsed (the deletion wave) this table is the one place that maps
#: them onto the live graph.  It exists because keying the *firing* rule on nodes nothing
#: runs made every operator gate silently unfireable -- measured 2026-09-18, four runtime
#: tests that expected an ``interrupted`` run got a ``blocked`` one (C47).
#:
#: Why these roles:
#:
#: * ``enumerate`` -- nothing is turned into work before the operator has confirmed the
#:   scope and approved the assets.  Mapping is where a unit first becomes something the
#:   run would probe, so that is where "is this authorized?" has to be answered; leaving
#:   it outside the graph would let a run with an unconfirmed scope enumerate.
#: * ``decide`` -- the selection layer, where the operator may override the chosen targets
#:   before the run moves from mapping into disposal (objective item 1);
#: * ``prove`` -- the disposal lane, where a high-risk action needs approval before it is
#:   attempted on an obligation (objective item 4).
ROLE_CARRYING_GATE: dict[str, str] = {
    "confirm_scope": "enumerate",
    "approve_assets": "enumerate",
    "select_stage2_targets": "decide",
    "approve_high_risk_host_action": "prove",
}

#: Gates the *shell* owns, not the graph.  Distillation happens after ``close``, and the
#: approval it needs is already the rule that only approved Skills are readable -- so this
#: one stays a console gate.  Saying so here is what keeps "no node fires it" from being
#: rediscovered as a bug.
SHELL_OWNED_GATES: frozenset[str] = frozenset({"publish_skill"})


def interrupts_for_node(node_id: str, state: NetSecAgentGlobalState) -> tuple[AgentFrameworkHumanInterrupt, ...]:
    """The human gates that fire on one node of the graph the product runs.

    A gate fires only on the live node that carries it, so there is exactly one spelling
    per gate: a run parks as ``interrupted`` where an operator decision is owed, and a
    gate keyed on a node no graph runs can no longer look present while firing nothing.
    """

    interrupts = {item.interrupt_id: item for item in default_human_interrupts()}
    needed: list[str] = []
    node_id = str(node_id or "")
    for interrupt_id, carrier in ROLE_CARRYING_GATE.items():
        if carrier != node_id:
            continue
        if interrupt_id == "select_stage2_targets":
            # The selection layer owes a decision when there is something to select and
            # the operator has not recorded one.  This reads the *record*, never the
            # model: asking here would let the run contradict the operator's choice.
            if _has_target_selection_basis(state) and not state.selected_target_ids:
                needed.append(interrupt_id)
        elif interrupt_id == "confirm_scope":
            # Scope is what makes any probe authorized, so the gate sits before the first
            # post-intake action rather than after it.
            if not state.scope_snapshot_id:
                needed.append(interrupt_id)
        elif interrupt_id == "approve_assets":
            if state.candidate_asset_ids and not state.approved_asset_ids:
                needed.append(interrupt_id)
        elif interrupt_id == "approve_high_risk_host_action" and bool(
            state.metadata.get("requires_high_risk_gate")
        ):
            needed.append(interrupt_id)
    return tuple(interrupts[item] for item in needed if item in interrupts)


def append_unique(values: tuple[str, ...], item: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys([*values, item]))


def _has_target_selection_basis(state: NetSecAgentGlobalState) -> bool:
    """True when the mapping layer produced something the operator could select.

    The selection gate's condition, and nothing else: it reads recorded facts (an
    assessment, a previous selection, a prepared host run, or the ranked target set),
    never the model's opinion about which path to take.
    """

    if state.web_assessment_id or state.selected_target_ids or state.host_run_ids:
        return True
    metadata = state.metadata if isinstance(state.metadata, dict) else {}
    ready_ids = metadata.get("stage2_ready_asset_ids")
    if isinstance(ready_ids, (list, tuple, set)) and any(str(item).strip() for item in ready_ids):
        return True
    return False
