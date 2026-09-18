from __future__ import annotations

from typing import Any

from .models import AgentGraphNode, AgentGraphSpec
from .state import AgentFrameworkHumanInterrupt, NetSecAgentGlobalState, default_human_interrupts


#: The only global nodes where the model is asked to choose the next step.  One
#: list, shared by the wiring that asks the model and the reading that counts what
#: happened (F15): two copies of this set is how "the model was wired to a node
#: nobody asks" stayed invisible.
def _declared_decision_points() -> frozenset[str]:
    """Decision points = conditional branches that offer a real choice.

    Derived from the graph spec, never hand-listed (F77, r22 2026-09-17): the
    previous hard-coded pair (``scope_confirmation`` / ``evidence_judge``) had
    drifted away from the live path, so every node that actually branches
    reported ``not_a_decision_point`` -- the model was consulted sixteen times
    in that run and never once had a choice to make, while the reading said it
    had never been consulted at all.

    A branch point is a node whose conditional edges offer **at least two**
    legal continuations; nodes with a single conditional edge only restate a
    deterministic outcome, and the two bookkeeping conditions excluded here
    (``service_handler_pending`` / ``host_pentest_terminal``) are not routing
    choices either.
    """

    from .graph_spec import canonical_graph_spec

    conditions: dict[str, set[str]] = {}
    for edge in canonical_graph_spec().edges:
        if str(getattr(edge, "framework_target", "") or "") != "langgraph_conditional_edge":
            continue
        source = str(getattr(edge, "source", "") or "").strip()
        condition = str(getattr(edge, "condition", "") or "").strip()
        if not source or not condition:
            continue
        if condition in {"service_handler_pending", "host_pentest_terminal"}:
            continue
        conditions.setdefault(source, set()).add(condition)
    return frozenset(
        node for node, legal in conditions.items() if len(legal) >= 2
    ) - FACT_DECIDED_BRANCHES


#: Branch points whose alternatives follow from a *recorded fact* rather than a
#: judgment.  ``target_selection`` routes on ``selected_target_ids``: the run
#: already recorded which targets exist, so letting the model choose the other
#: branch would let it contradict the record.  A new branch point lands in this
#: list only by an explicit decision -- never by silently widening the set.
FACT_DECIDED_BRANCHES: frozenset[str] = frozenset({"target_selection"})


MODEL_ROUTABLE_NODES: frozenset[str] = _declared_decision_points()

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
    """

    if node.node_id == "operator_intake":
        return {
            "current_node": node.node_id,
            "current_phase": "intake",
            "next_action": "Confirm scope, risk mode and initial asset candidates.",
        }
    if node.node_id == "scope_confirmation":
        return {
            "current_node": node.node_id,
            "current_phase": "scope_confirmed",
            "next_action": (
                "Let the Supervisor route from confirmed scope: Web/ASM discovery for broad assets, "
                "or direct Host target selection for LLM-classified explicit IP/service targets."
            ),
        }
    if node.node_id == "web_asset_discovery":
        return {
            "current_node": node.node_id,
            "current_phase": "asset_discovery",
            "active_worker_ids": append_unique(state.active_worker_ids, "web_asset_discovery"),
            "next_action": (
                "Normalize discovered assets and let the Supervisor decide whether more discovery, "
                "Web surface assessment, or direct Host target selection is the next useful step."
            ),
        }
    if node.node_id == "asset_review":
        return {
            "current_node": node.node_id,
            "current_phase": "asset_review",
            "next_action": "Review discovered ownership and boundary signals, then approve or reject every candidate asset.",
        }
    if node.node_id == "web_surface_assessment":
        return {
            "current_node": node.node_id,
            "current_phase": "web_surface_assessment",
            "active_worker_ids": append_unique(state.active_worker_ids, "web_surface_assessment"),
            "blockers": state.blockers,
            "next_action": (
                "Use Supervisor judgement to either run Web/API surface assessment for Web/domain assets "
                "or move explicit IP/service targets toward direct Host selection."
            ),
        }
    if node.node_id == "asm_depth_assessment":
        return {
            "current_node": node.node_id,
            "current_phase": "asm_depth_assessment",
            "active_worker_ids": append_unique(state.active_worker_ids, "asm_depth_assessment"),
            "blockers": state.blockers,
            "next_action": (
                "Advance the single ASM run-agent's internal state machine: route approved assets into "
                "domain/web/service-port/cloud-CDN/organisation lanes, then pass the ownership, exposure "
                "and hypothesis gates with evidence or an explicit skip reason."
            ),
        }
    if node.node_id == "stage1_summary":
        return {
            "current_node": node.node_id,
            "current_phase": "stage1_summary",
            "next_action": "Summarize Stage 1 coverage and either request Host target selection or finish without handoff.",
        }
    if node.node_id == "target_selection":
        return {
            "current_node": node.node_id,
            "current_phase": "target_selection",
            "next_action": "Prepare isolated Host Pentest runs for selected targets.",
        }
    if node.node_id == "host_pentest":
        return {
            "current_node": node.node_id,
            "current_phase": "host_pentest",
            "active_worker_ids": append_unique(state.active_worker_ids, "host_pentest"),
            "next_action": "Execute Host Pentest stage through Tool Runtime with evidence-backed progression.",
        }
    if node.node_id == "evidence_judge":
        next_action = "Judge evidence levels and decide whether repair, retry, Skill distillation or reporting is next."
        return {"current_node": node.node_id, "current_phase": "evidence_judge", "next_action": next_action}
    if node.node_id == "skill_distiller":
        return {
            "current_node": node.node_id,
            "current_phase": "skill_distillation",
            "next_action": "Draft or update reusable Skill from accepted evidence-backed path.",
        }
    return {
        "current_node": node.node_id,
        "current_phase": "reporting",
        "next_action": "Review report, recovery, conformance gaps and remaining blockers.",
    }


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
