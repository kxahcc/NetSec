"""The Stage-1 obligation graph: five roles, with Host proof isolated in its own session.

This spec is the replacement for the methodology pipeline.  The pipeline encoded
*what a pentest does* as a fixed sequence of stages, so the model could only fill
in each stage's contract and the platform owned the strategy.  The obligation
graph encodes *what must be decided* instead:

    Stage 1 (global graph): enumerate -> decide -> END | operator park
    Stage 2 (Host graph):   prove -> verify -> close, inside one target session

The five roles remain the shared vocabulary for both sessions, but they do not
share one execution graph.  A Stage-1 run only enumerates observations and makes
the target decision; it never proves a vulnerability.  Each selected target opens
a separate Host session, where proof, verification and closure run against that
target's ledger.  This separation is what prevents a Host result from reopening a
Recon obligation, and prevents a Recon run from entering Host proof work.

The global graph declares the following explicit session exits:

* ``decide -> END`` after a Stage-2 handoff starts;
* ``decide -> END`` when the Stage-1 session reaches an operator-parked or
  blocked boundary without a handoff.

It also keeps three ledger guards so an *empty or unfinished* ledger can never
look like a closed run:

* ``decide -> enumerate`` -- nothing has been enumerated yet, so look, don't close;
* ``close -> decide``     -- obligations remain open, so there is work to hand back;
* ``close -> enumerate``  -- the ledger is still empty after a close attempt.

The title and this docstring describe all twelve edges declared by ``_edges()``;
a description that says a different number than the structure next to it is a
reading somebody will later trust.

* **enumerate** turns recorded observations into Stage-1 surface facts and, when
  applicable, a handoff ledger;
* **decide** is the supervisor: it selects the target batch for Stage 2 (or
  parks for an operator decision), then ends the Stage-1 session;
* **prove** takes one obligation and works it: evidence, a reproducible
  counterexample, or a structured gap.  It runs in the isolated Host session;
* **verify** applies the class's evidence standard and records a terminal state
  (accepted / refuted / inconclusive / not_attempted) with what is missing;
* **close** may end the run only when every obligation is terminal -- the
  completion gate reads the same ledger.

The graph is deliberately tiny.  Anything that is a *capability* (skills,
knowledge, intelligence, tools, MCP, sub-agents) is equipment attached to an
obligation, and anything that is a *deliverable* (the report, distillation) sits
in the outer lifecycle, after ``close``.  Adding a domain (whitebox, supply
chain) means adding an enumerate/prove subgraph, not another pipeline.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .graph_consistency import ensure_graph_spec_valid
from .models import AgentGraphEdge, AgentGraphNode, AgentGraphSpec
from .state import default_checkpoint_policy, default_human_interrupts, default_state_lanes

ENUMERATE = "enumerate"
DECIDE = "decide"
PROVE = "prove"
VERIFY = "verify"
CLOSE = "close"

#: The five roles, in the order a reader should think about them.
OBLIGATION_GRAPH_NODES: tuple[str, ...] = (ENUMERATE, DECIDE, PROVE, VERIFY, CLOSE)


def build_obligation_graph_spec() -> AgentGraphSpec:
    """The obligation graph, validated like any other graph spec."""

    return ensure_graph_spec_valid(
        AgentGraphSpec(
            graph_id="netsec-v2-obligation-graph",
            title=(
                "NetSec V2 Stage-1 Obligation Graph (five roles; seven-edge core, "
                "three ledger guards, two one-way session exits; 12 edges)"
            ),
            entrypoint=ENUMERATE,
            terminal_nodes=(CLOSE,),
            state_contract={
                "engagement_id": "Current Engagement identifier.",
                "mission_id": "Current user-visible Mission identifier.",
                "conversation_id": "Current conversation branch identifier.",
                "graph_run_id": "Current durable graph run identifier.",
                "scope_snapshot_id": "Immutable ScopePolicySnapshot id.",
                "obligation_ledger": "Handle to the obligation ledger (single source of state).",
                "selected_obligation_ids": "The batch `decide` chose this round, with its stated reason.",
                "current_obligation_id": "The obligation `prove` is working.",
                "obligation_missing": "What the judge recorded as missing for a claim.",
                "evidence_refs": "Evidence references a proof cites (target-bound).",
                "budget": "Remaining tokens, cost and tool calls.",
                "blockers": "Operator/tool/policy blockers, with their reason.",
                "next_action": "Human-readable next action for the console.",
            },
            nodes=_nodes(),
            edges=_edges(),
            invariants=(
                "Stage 1 maps observations and selects targets; the selected Host session owns target-bound obligations.",
                "The model owns the order, the tool choice and the verdict; the platform owns identity, evidence, "
                "policy, budget and delivery.",
                "A verdict comes from the evidence and the class standard, never from a completed checklist.",
                "Capabilities (skill, knowledge, intelligence, tool, MCP, sub-agent) are used per obligation and "
                "attributed to it; they never decide a verdict.",
                "A Host session ends only when its target-bound workboard reaches a terminal state.",
            ),
            long_task_capabilities=(
                "global_state",
                "iterative_repair_loop",
                "checkpoint_resume",
                "fork_from_checkpoint",
                "human_in_the_loop_interrupts",
                "multi_agent_subgraphs",
                "context_compression",
                "knowledge_retrieval",
                "skill_loading_and_distillation",
                "native_tool_runtime_wrapped_as_langchain_tools",
                "external_mcp_connector_after_review",
            ),
            state_lanes=tuple(item.model_dump(mode="json") for item in default_state_lanes()),
            human_interrupts=tuple(
                item.model_dump(mode="json") for item in default_human_interrupts()
            ),
            checkpoint_policy=default_checkpoint_policy().model_dump(mode="json"),
            metadata={
                "orchestration_framework": "LangGraph",
                "tool_prompt_retrieval_framework": "LangChain",
                "stage_boundary": "obligation_driven",
                "global_graph_scope": "stage1_recon_and_target_decision_only",
                "host_graph_id": "netsec-v2-host-pentest-stage-graph",
                "host_target_loop_graph_id": "netsec-v2-host-target-agent-loop",
                "global_state_schema": "netsec.agent_global_state/1",
                # The names the nodes read that arrive from outside the graph.
                "external_state_inputs": {
                    "engagement_id": "runtime",
                    "scope_snapshot_id": "runtime",
                    # The fan-out hands one obligation to each proof invocation.
                    "current_obligation_id": "runtime",
                    "obligation_ledger": "runtime",
                    "budget": "runtime",
                },
            },
        )
    )


def _nodes() -> tuple[AgentGraphNode, ...]:
    return (
        AgentGraphNode(
            node_id=ENUMERATE,
            title="Enumerate: map observations, inputs and target candidates",
            kind="web_asset_worker",
            agent_role="web_asset_intelligence",
            # The platform service each role reaches.  It used to live in a
            # role -> legacy-node table (``obligation_role_dispatch``) because a
            # role node presented itself to the bridge as the legacy node that
            # already implemented its behaviour.  The bridge is keyed on the role
            # now, so the service is declared where the node is.
            netsec_service="netsec_web_intel_agent.web_surface",
            owns_tools=True,
            state_reads=("engagement_id", "scope_snapshot_id", "obligation_ledger"),
            state_writes=("obligation_ledger",),
            notes=(
                "Reads recorded observations (crawler output, surface model, components) and records "
                "target-bound surface facts and explicit model leads. It never decides a vulnerability "
                "and does not force every input through a fixed class matrix.",
            ),
        ),
        AgentGraphNode(
            node_id=DECIDE,
            title="Decide: select the Stage-2 target batch or park at the boundary",
            kind="supervisor",
            # The role that does this step, not the lane it hands work to.  This
            # node declares ``kind="supervisor"`` and the platform runs the
            # selection on the supervisor profile (``obligation_selector``), so
            # naming ``host_pentest`` here contradicted both and left the graph
            # with no node declaring the role that actually orders the work.
            agent_role="supervisor",
            netsec_service="netsec_control_plane.asset_review",
            state_reads=("obligation_ledger", "budget", "blockers"),
            state_writes=("selected_obligation_ids", "next_action"),
            notes=(
                "The supervisor selects the Stage-2 target batch from the mapped surface and records why. "
                "This node ends the Stage-1 session; proof and verification belong to the isolated Host loop.",
            ),
        ),
        AgentGraphNode(
            node_id=PROVE,
            title="Prove: work one obligation to a conclusion",
            kind="host_pentest_worker",
            agent_role="host_pentest",
            # The active implementation is the persistent Host target loop
            # composed by the control-plane worker, not the retired legacy
            # CLI/workbench path.
            netsec_service="netsec_legacy_v2_runtime.host_target_worker",
            owns_tools=True,
            owns_attack_tools=True,
            state_reads=("current_obligation_id", "obligation_ledger", "budget"),
            state_writes=("evidence_refs", "obligation_ledger", "blockers"),
            notes=(
                "One obligation per invocation: gather target-bound evidence, produce a reproducible "
                "counterexample, or report a structured gap.  This is where the model/tool loop runs.",
            ),
        ),
        AgentGraphNode(
            node_id=VERIFY,
            title="Verify: apply the class standard, record a terminal state",
            kind="evidence_worker",
            agent_role="evidence_judge",
            netsec_service="netsec_control_plane.host_evidence",
            state_reads=("current_obligation_id", "evidence_refs", "obligation_ledger"),
            state_writes=("obligation_ledger", "obligation_missing"),
            notes=(
                "Checks the cited evidence against the class standard (judge-side data file) and writes the "
                "terminal state plus what is missing.  It never authors a finding.",
            ),
        ),
        AgentGraphNode(
            node_id=CLOSE,
            title="Close: end only when every obligation is terminal",
            kind="report_worker",
            # Served by the report/recovery lane (``report_recovery`` over
            # ``netsec_control_plane.reporting``), whose role is the report
            # writer.  Declaring ``host_pentest`` made the closing step look like
            # Host work.
            agent_role="report_writer",
            netsec_service="netsec_control_plane.reporting",
            state_reads=("obligation_ledger", "budget"),
            state_writes=("next_action",),
            notes=(
                "The terminal role.  It ends the run when the ledger is closed, otherwise it hands control back "
                "to `decide`; the report and distillation are delivered by the outer lifecycle after this node.",
            ),
        ),
    )


def _edges() -> tuple[AgentGraphEdge, ...]:
    return (
        AgentGraphEdge(source=ENUMERATE, target=DECIDE, framework_target="langgraph_edge"),
        # Stage 1 ends at the target decision that creates the Host run.  The
        # Host run is a separate session and owns its own obligation graph; a
        # Stage-1 supervisor that kept proving referenced recon units here
        # delayed the handoff and could consume its whole node budget.
        AgentGraphEdge(
            source=DECIDE,
            target="END",
            condition="stage2_handoff_started",
            framework_target="langgraph_conditional_edge",
        ),
        # A blocked, operator-parked, or otherwise non-proving Decide outcome
        # is still the end of the Stage-1 graph session.  It must not fall
        # through to the global ``prove`` node just because an enumerated
        # recon obligation remains open.
        AgentGraphEdge(
            source=DECIDE,
            target="END",
            condition="stage1_session_boundary_reached",
            framework_target="langgraph_conditional_edge",
        ),
        # The global graph is the Stage-1 session. Once recon has produced a
        # handoff decision, a completed no-handoff result, or a parked/blocked
        # boundary, it must end; proving belongs to the separate Host target
        # session.  ``stage1_session_boundary_reached`` subsumes the older
        # ``stage1_recon_complete`` reading so recorded pre-boundary runs keep
        # replaying correctly.
        # Fan-out: one proof per selected obligation (LangGraph ``Send``).
        AgentGraphEdge(
            source=DECIDE,
            target=PROVE,
            condition="obligations_remain_open",
            framework_target="langgraph_send",
            fanout_targets=(PROVE,),
        ),
        AgentGraphEdge(
            source=DECIDE,
            target=CLOSE,
            condition="all_obligations_terminal",
            framework_target="langgraph_conditional_edge",
        ),
        # An empty ledger is not "nothing to decide": it means nothing has been
        # enumerated yet, so the supervisor sends the graph back to look again.
        AgentGraphEdge(
            source=DECIDE,
            target=ENUMERATE,
            condition="obligations_empty_needs_enumeration",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(source=PROVE, target=VERIFY, framework_target="langgraph_edge"),
        AgentGraphEdge(
            source=VERIFY,
            target=DECIDE,
            condition="verdict_incomplete_or_new_observations",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source=VERIFY,
            target=CLOSE,
            condition="all_obligations_terminal",
            framework_target="langgraph_conditional_edge",
        ),
        # ``close`` is the terminal role, but not an unconditional end: while nothing
        # has been enumerated there is no ledger to close, and the honest next step is
        # to enumerate again (the lane may have produced observations since).  The
        # platform's close gate is the authority on "may this run finish"; these edges
        # are what let the graph go back for the work instead of stopping.
        AgentGraphEdge(
            source=CLOSE,
            target=DECIDE,
            condition="obligations_remain_open",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source=CLOSE,
            target=ENUMERATE,
            condition="obligations_empty_needs_enumeration",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source=CLOSE,
            target="END",
            condition="all_obligations_terminal",
            framework_target="langgraph_conditional_edge",
        ),
    )


#: The progress a run reports about its own obligations.  The platform publishes it
#: with the rest of the run state; the graph only reads it.
OBLIGATION_SUMMARY_KEY = "obligation_summary"


def _graph_routing_error(message: str) -> Exception:
    from .graph_semantics import GraphRoutingError

    return GraphRoutingError(message)


def _state_metadata(state: Any) -> Mapping[str, Any]:
    """The metadata of either shape a state reaches a router in.

    The deterministic walk hands over ``NetSecAgentGlobalState``; the compiled graph
    hands over the LangGraph state dictionary.  Both carry the same metadata, and a
    router must not care which one it got.
    """

    metadata = getattr(state, "metadata", None)
    if isinstance(metadata, Mapping):
        return metadata
    if isinstance(state, Mapping):
        nested = state.get("metadata")
        if isinstance(nested, Mapping):
            return nested
    return {}


def obligation_progress(state: Any) -> tuple[int, int]:
    """``(total, open)`` obligations, or a loud failure when nobody published it.

    A missing progress reading is not "no obligations": treating it that way makes
    the graph close instantly and the run look finished while nothing was worked.
    The keys are the obligation ledger's own reading names, published unrenamed.
    """

    summary = _state_metadata(state).get(OBLIGATION_SUMMARY_KEY)
    if not isinstance(summary, Mapping):
        raise _graph_routing_error(
            "this run has no obligation progress to route on: the platform has to publish "
            f"{OBLIGATION_SUMMARY_KEY!r} (obligation_total / open_obligation_count) with the run "
            "state before the "
            "obligation graph can decide what to work on"
        )
    try:
        total = int(summary.get("obligation_total") or 0)
        open_count = int(summary.get("open_obligation_count") or 0)
    except (TypeError, ValueError) as exc:  # pragma: no cover - defensive
        raise _graph_routing_error(
            f"obligation progress is not readable: {summary!r} ({exc})"
        ) from exc
    return total, open_count


def _obligations_remain_open(state: Any) -> bool:
    total, open_count = obligation_progress(state)
    return total > 0 and open_count > 0


def _enumeration_recorded(state: Any) -> bool:
    """True once `enumerate` has actually run (C65).

    ``enumerate`` writes this marker through every node handler, so both the compiled
    graph and the deterministic walk see it.  It is the difference between "no obligations
    because nothing has looked yet" and "no obligations because looking found nothing" --
    the first is a reason to look, the second is a terminal fact.
    """

    marker = _state_metadata(state).get("obligation_enumeration")
    return bool(isinstance(marker, Mapping) and marker.get("recorded"))


def _all_obligations_terminal(state: Any) -> bool:
    total, open_count = obligation_progress(state)
    if total > 0 and open_count == 0:
        return True
    # A ledger with nothing in it is not a closed run *before* anything looked: the
    # denominator is zero, so every rate derived from it is vacuous.  After enumeration it
    # is a terminal fact, and the run ends with the gap named (the close gate says which)
    # instead of cycling until the caller's node budget runs out.
    return total == 0 and _enumeration_recorded(state)


def _obligations_empty_needs_enumeration(state: Any) -> bool:
    total, _ = obligation_progress(state)
    return total == 0 and not _enumeration_recorded(state)


def _stage2_handoff_started(state: Any) -> bool:
    handoff = _state_metadata(state).get("stage2_handoff")
    return bool(
        isinstance(handoff, Mapping)
        and handoff.get("started")
        and handoff.get("host_run_ids")
    )


def _stage1_recon_complete(state: Any) -> bool:
    """Whether the Stage-1 session has reached its handoff/no-handoff boundary."""

    return bool(_state_metadata(state).get("stage1_recon_complete"))


def _stage1_session_boundary_reached(state: Any) -> bool:
    """Whether the Stage-1 graph must end, including parked and blocked exits."""

    metadata = _state_metadata(state)
    return bool(
        metadata.get("stage1_session_boundary_reached")
        or metadata.get("stage1_recon_complete")
    )


#: Condition name -> evaluation.  The spec declares the names; this table says what
#: they mean, and both the compiled graph and the deterministic walk read it.
OBLIGATION_CONDITIONS: dict[str, Any] = {
    "stage2_handoff_started": _stage2_handoff_started,
    "stage1_recon_complete": _stage1_recon_complete,
    "stage1_session_boundary_reached": _stage1_session_boundary_reached,
    "obligations_remain_open": _obligations_remain_open,
    "verdict_incomplete_or_new_observations": _obligations_remain_open,
    "all_obligations_terminal": _all_obligations_terminal,
    "obligations_empty_needs_enumeration": _obligations_empty_needs_enumeration,
}


def route_obligation_graph(node_id: str, state: Any) -> str:
    """The next node of the obligation graph, chosen from the graph's own edges."""

    spec = build_obligation_graph_spec()
    outgoing = [edge for edge in spec.edges if edge.source == node_id]
    if not outgoing:
        raise _graph_routing_error(
            f"node {node_id!r} has no outgoing edge in graph {spec.graph_id!r}"
        )
    total, open_count = obligation_progress(state)
    for edge in outgoing:
        targets = tuple(edge.fanout_targets) or (edge.target,)
        if not edge.condition:
            return targets[0]
        predicate = OBLIGATION_CONDITIONS.get(edge.condition)
        if predicate is None:
            raise _graph_routing_error(
                f"condition {edge.condition!r} of graph {spec.graph_id!r} has no evaluation; "
                "declare it in OBLIGATION_CONDITIONS"
            )
        if predicate(state):
            return targets[0]
    raise _graph_routing_error(
        f"no condition of {node_id!r} holds with {total} obligation(s), {open_count} open"
    )
