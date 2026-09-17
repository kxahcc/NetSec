"""The obligation graph: five roles, seven edges (the target orchestration).

This spec is the replacement for the methodology pipeline.  The pipeline encoded
*what a pentest does* as a fixed sequence of stages, so the model could only fill
in each stage's contract and the platform owned the strategy.  The obligation
graph encodes *what must be decided* instead:

    enumerate -> decide <-> prove -> verify -> close

* **enumerate** turns recorded observations into obligations (one unit x one
  class each), including the ones a hypothesis proposes;
* **decide** is the supervisor: it reads the obligation ledger and picks the next
  batch, with a stated reason (the model owns the order, the platform checks it);
* **prove** takes one obligation and works it: evidence, a reproducible
  counterexample, or a structured gap.  The tool loop (ReAct) happens here;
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
            title="NetSec V2 Obligation Graph (five roles, seven edges)",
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
                "Every discovered unit becomes an obligation, and every obligation reaches a terminal state.",
                "The model owns the order, the tool choice and the verdict; the platform owns identity, evidence, "
                "policy, budget and delivery.",
                "A verdict comes from the evidence and the class standard, never from a completed checklist.",
                "Capabilities (skill, knowledge, intelligence, tool, MCP, sub-agent) are used per obligation and "
                "attributed to it; they never decide a verdict.",
                "A run ends only when the ledger says every obligation is terminal.",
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
            title="Enumerate: observations become obligations",
            kind="web_asset_worker",
            agent_role="web_asset_intelligence",
            owns_tools=True,
            state_reads=("engagement_id", "scope_snapshot_id", "obligation_ledger"),
            state_writes=("obligation_ledger",),
            notes=(
                "Reads recorded observations (crawler output, surface model, components) and the hypothesis "
                "ledger; writes one obligation per (unit x class).  It never decides a vulnerability.",
            ),
        ),
        AgentGraphNode(
            node_id=DECIDE,
            title="Decide: which obligations to work next (model-owned)",
            kind="supervisor",
            agent_role="host_pentest",
            state_reads=("obligation_ledger", "budget", "blockers"),
            state_writes=("selected_obligation_ids", "next_action"),
            notes=(
                "The supervisor reads the ledger and chooses a batch, recording why.  It is the only place that "
                "orders work; no fixed stage sequence exists outside it.",
            ),
        ),
        AgentGraphNode(
            node_id=PROVE,
            title="Prove: work one obligation to a conclusion",
            kind="host_pentest_worker",
            agent_role="host_pentest",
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
            agent_role="host_pentest",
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
        AgentGraphEdge(source=CLOSE, target="END", framework_target="langgraph_edge"),
    )
