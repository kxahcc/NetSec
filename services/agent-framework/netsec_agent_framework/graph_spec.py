from __future__ import annotations

import os

from .models import AgentFrameworkMigrationPlan, AgentGraphEdge, AgentGraphNode, AgentGraphSpec
from .state import default_checkpoint_policy, default_human_interrupts, default_state_lanes

#: Temporary selector for the orchestration switch.  The default keeps today's
#: graph; ``obligation`` builds the five-role graph, whose handlers present the
#: legacy node ids through ``obligation_role_dispatch`` so the existing dispatch
#: branches serve them.  The deletion step removes this selector together with
#: the legacy spec.
GRAPH_SELECTOR_ENV = "NETSEC_AGENT_GRAPH"
LEGACY_GRAPH = "legacy"
OBLIGATION_GRAPH = "obligation"


def canonical_graph_spec() -> AgentGraphSpec:
    """The graph the runtime should build: one switch point, explicit values only.

    An unknown value falls back to the legacy graph rather than guessing, so a
    typo cannot silently change which orchestration is running.
    """

    from .obligation_graph_spec import build_obligation_graph_spec

    selector = str(os.environ.get(GRAPH_SELECTOR_ENV) or LEGACY_GRAPH).strip().lower()
    if selector == OBLIGATION_GRAPH:
        return build_obligation_graph_spec()
    return build_netsec_v2_graph_spec()


def build_netsec_v2_graph_spec() -> AgentGraphSpec:
    """Return the canonical V2 graph that LangGraph must implement.

    This is the product-level graph contract. Runtime nodes can be backed by
    LangGraph, tests, or a temporary first-party shim. The Supervisor route is
    LLM-first: broad domain/CIDR/ASN work normally enters Web/ASM, while an
    explicit IP/service target can enter Stage 2 Host review after approval.
    """

    from .graph_consistency import ensure_graph_spec_valid

    return ensure_graph_spec_valid(AgentGraphSpec(
        graph_id="netsec-v2-two-stage-agent-graph",
        title="NetSec V2 ASM/Web to Host Pentest Agent Graph",
        entrypoint="operator_intake",
        terminal_nodes=("report_recovery",),
        state_contract={
            "engagement_id": "Current Engagement identifier.",
            "mission_id": "Current user-visible Mission identifier.",
            "conversation_id": "Current conversation branch identifier.",
            "graph_run_id": "Current durable graph run identifier.",
            "operator_intent": "Natural language request and confirmed execution intent.",
            "scope_snapshot_id": "Immutable ScopePolicySnapshot id.",
            "approved_asset_ids": "Assets approved by the operator for active probing.",
            "web_assessment_id": "Latest Web Asset Intelligence assessment package.",
            "selected_target_ids": "Assets selected for Stage 2 Host Pentest handoff.",
            "host_run_ids": "Isolated Host Pentest runs created from PentestHandoff.",
            "evidence_refs": "Evidence references shared by graph nodes.",
            "skill_refs": "Approved or draft Skill references produced/loaded by graph nodes.",
            "knowledge_refs": "Knowledge source/chunk citations loaded into context.",
            "blockers": "Current operator/tool/evidence blockers.",
            "next_action": "Human-readable next action for UI and LLM context.",
        },
        nodes=_nodes(),
        edges=_edges(),
        invariants=(
            "Candidate assets never become active targets without ScopePolicySnapshot approval.",
            "Web Asset Intelligence performs discovery, normalization, Web/API surface assessment and safe validation only.",
            "Host Pentest is a Stage 2 node, not a separate legacy product path; explicit approved IP/service targets may start there without forced Web assessment.",
            "LLM/Supervisor decisions own routing, planning, tool choice and repair; deterministic code owns schema, target-lock, evidence, quotas, persistence and audit.",
            "RCE, L4/L5, credential and impact actions follow the selected risk mode: safe_mode blocks, manual_review gates, open_mode allows inside approved scope with audit/evidence handling.",
            "Knowledge, Skill, Tool Runtime, Evidence and Recovery are shared graph services.",
            "Agent nodes exchange versioned state and evidence references, not unbounded raw chat context.",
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
        human_interrupts=tuple(item.model_dump(mode="json") for item in default_human_interrupts()),
        checkpoint_policy=default_checkpoint_policy().model_dump(mode="json"),
        metadata={
            "orchestration_framework": "LangGraph",
            "tool_prompt_retrieval_framework": "LangChain",
            "stage_boundary": "unified_v2",
            "global_state_schema": "netsec.agent_global_state/1",
            # AS-11: the names this graph's nodes read but no node writes, with the
            # layer they actually arrive from.  Declared so the cross-layer contract
            # is checkable (graph_consistency.validate_state_contract): a read that is
            # neither written nor declared is a node waiting for a fact nobody
            # produces, which is how a run parks with no driver.
            "external_state_inputs": {
                "operator_intent": "operator",
                "candidate_asset_ids": "runtime",
            },
        },
    ))


def build_netsec_v2_migration_plan() -> AgentFrameworkMigrationPlan:
    return AgentFrameworkMigrationPlan(
        mandatory_direction=(
            "Migrate agent orchestration, tool/prompt/retrieval glue, and Host stage control flow onto "
            "LangGraph/LangChain adapters while preserving NetSec first-party safety and evidence contracts."
        ),
        keep_first_party=(
            "ScopePolicySnapshot and asset approval gates",
            "PolicyEngine, ScopeGuard and Human Gate",
            "EvidenceStore, evidence levels, report/recovery semantics",
            "ToolRegistry metadata, native Tool Runtime execution and parser contracts",
            "Skill lifecycle review states and secret/target/evidence checks",
            "Knowledge trust/TTL/citation policy",
        ),
        migrate_to_langgraph=(
            "Supervisor routing from operator intake to Web/ASM to Host stage",
            "Web Asset Intelligence worker graph",
            "Host Pentest L1/L2/L3/Command Primitive/L4/L5 stage graph",
            "repair/retry/fork/resume conditional control flow",
            "worker pool task claiming and checkpointable state transitions",
        ),
        migrate_to_langchain=(
            "role-level chat model adapters and fallback routes",
            "PromptTemplate-backed system/role/task prompts",
            "Tool Runtime bootstrap tools as LangChain tools",
            "Knowledge retriever adapters returning cited Documents",
            "Runnable/LCEL chains for context build, retrieval, planning and evidence judging",
        ),
        host_stage_policy=(
            "Treat the existing Host proof-loop as implementation material to migrate into the unified V2 Host stage, "
            "not as an isolated product version."
        ),
        immediate_work_items=(
            "Add LangGraph/LangChain dependencies and framework status checks.",
            "Compile the canonical V2 graph when dependencies are installed.",
            "Wrap native Tool Runtime bootstrap calls as LangChain tools.",
            "Wrap Knowledge Gateway search as a LangChain retriever/Runnable with citation metadata.",
            "Move Host stage planning from monolithic RunOrchestrator branches into LangGraph nodes incrementally.",
        ),
        risks=(
            "Directly exposing framework internals to API/UI would make later upgrades brittle.",
            "Moving attack tools into generic LangChain tools without NetSec policy/evidence wrappers would weaken safety and audit.",
            "Migrating Host Pentest in bounded slices preserves working proof-loop behavior while replacing the old isolated runtime shell.",
        ),
    )


def _nodes() -> tuple[AgentGraphNode, ...]:
    return (
        AgentGraphNode(
            node_id="operator_intake",
            title="Operator intake and intent planning",
            kind="supervisor",
            agent_role="supervisor",
            state_reads=("operator_intent",),
            state_writes=("scope_snapshot_id", "next_action"),
            netsec_service="netsec_control_plane.operator_intake",
        ),
        AgentGraphNode(
            node_id="scope_confirmation",
            title="Scope, risk and quota confirmation",
            kind="human_gate",
            agent_role="supervisor",
            state_reads=("scope_snapshot_id",),
            state_writes=("approved_asset_ids", "blockers", "next_action"),
            netsec_service="netsec_control_plane.store",
        ),
        AgentGraphNode(
            node_id="web_asset_discovery",
            title="Web asset discovery and normalization",
            kind="web_asset_worker",
            agent_role="web_asset_intelligence",
            owns_tools=True,
            state_reads=("scope_snapshot_id",),
            state_writes=("approved_asset_ids", "knowledge_refs", "evidence_refs"),
            netsec_service="netsec_web_intel_agent.passive_discovery",
        ),
        AgentGraphNode(
            node_id="asset_review",
            title="Discovered asset ownership and boundary review",
            kind="human_gate",
            agent_role="supervisor",
            state_reads=("candidate_asset_ids", "approved_asset_ids", "scope_snapshot_id"),
            state_writes=("approved_asset_ids", "blockers", "next_action"),
            netsec_service="netsec_control_plane.asset_review",
        ),
        AgentGraphNode(
            node_id="web_surface_assessment",
            title="Web/API surface and safe validation",
            kind="web_asset_worker",
            agent_role="web_asset_intelligence",
            owns_tools=True,
            state_reads=("approved_asset_ids", "knowledge_refs", "skill_refs"),
            state_writes=("web_assessment_id", "evidence_refs", "blockers", "next_action"),
            netsec_service="netsec_web_intel_agent.web_surface",
        ),
        AgentGraphNode(
            # ASM depth workstream: exactly ONE new outer node.  Host keeps its
            # single outer node with a 16-node internal state machine; ASM does
            # the same here -- `asm_depth_assessment` materializes the single
            # persistent ASM run-agent whose internal state machine walks
            # asset_classification -> lane_routing -> lane_execution ->
            # ownership_boundary -> exposure_modeling -> hypothesis_authoring.
            # Granularity comes from `recon_plan`; nothing about a per-asset
            # fan-out reaches this product graph.
            node_id="asm_depth_assessment",
            title="ASM depth assessment: ownership, exposure, hypotheses",
            kind="web_asset_worker",
            agent_role="web_asset_intelligence",
            owns_tools=True,
            state_reads=(
                "approved_asset_ids",
                "web_assessment_id",
                "knowledge_refs",
                "skill_refs",
            ),
            state_writes=("evidence_refs", "blockers", "next_action"),
            netsec_service="netsec_control_plane.asm_depth_assessment",
        ),
        AgentGraphNode(
            node_id="stage1_summary",
            title="Stage 1 coverage, evidence and handoff summary",
            kind="supervisor",
            agent_role="supervisor",
            state_reads=(
                "candidate_asset_ids",
                "approved_asset_ids",
                "web_assessment_id",
                "evidence_refs",
                "knowledge_refs",
                "skill_refs",
                "blockers",
            ),
            state_writes=("blockers", "next_action"),
            netsec_service="netsec_control_plane.stage1_summary",
        ),
        AgentGraphNode(
            node_id="target_selection",
            title="Stage 2 target selection and handoff gate",
            kind="human_gate",
            agent_role="supervisor",
            state_reads=("web_assessment_id", "approved_asset_ids"),
            state_writes=("selected_target_ids", "host_run_ids", "next_action"),
            netsec_service="netsec_control_plane.handoff",
        ),
        AgentGraphNode(
            node_id="host_pentest",
            title="Host Pentest stage",
            kind="host_pentest_worker",
            agent_role="host_pentest",
            owns_tools=True,
            owns_attack_tools=True,
            state_reads=("host_run_ids", "web_assessment_id", "knowledge_refs", "skill_refs"),
            state_writes=("evidence_refs", "blockers", "next_action"),
            netsec_service="agent.core.orchestrator",
            notes=("Current implementation is being migrated into first-class LangGraph Host nodes incrementally.",),
        ),
        AgentGraphNode(
            node_id="evidence_judge",
            title="Evidence judge and level calibration",
            kind="evidence_worker",
            agent_role="evidence_judge",
            state_reads=("evidence_refs",),
            state_writes=("evidence_refs", "blockers", "next_action"),
            netsec_service="netsec_control_plane.host_evidence",
        ),
        AgentGraphNode(
            node_id="skill_distiller",
            title="Skill distillation and review draft",
            kind="skill_worker",
            agent_role="skill_distiller",
            state_reads=("evidence_refs", "web_assessment_id", "host_run_ids"),
            state_writes=("skill_refs", "next_action"),
            netsec_service="netsec_skill_service.distiller",
        ),
        AgentGraphNode(
            node_id="report_recovery",
            title="Report, recovery and conformance",
            kind="report_worker",
            agent_role="supervisor",
            state_reads=("evidence_refs", "skill_refs", "host_run_ids", "blockers"),
            state_writes=("next_action",),
            netsec_service="netsec_control_plane.reporting",
        ),
    )


def _edges() -> tuple[AgentGraphEdge, ...]:
    return (
        AgentGraphEdge(source="operator_intake", target="scope_confirmation"),
        AgentGraphEdge(
            source="scope_confirmation",
            target="web_asset_discovery",
            condition="scope_confirmed",
            gate="operator_scope_confirmation",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="scope_confirmation",
            target="target_selection",
            condition="supervisor_direct_host",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="scope_confirmation",
            target="report_recovery",
            condition="blocked_or_no_scope",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="web_asset_discovery",
            target="asset_review",
            condition="discovery_terminal",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="web_asset_discovery",
            target="target_selection",
            condition="supervisor_direct_host",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="web_asset_discovery",
            target="END",
            condition="service_handler_pending",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="asset_review",
            target="asm_depth_assessment",
            condition="assets_approved_for_depth",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="asset_review",
            # Convention (see web_asset_discovery / host_pentest): a pending
            # service handler parks the graph instead of advancing.  This edge
            # previously pointed at asm_depth_assessment, so the declared
            # orchestration said "proceed into depth work while the node's
            # service handler is still pending" -- the opposite of the router.
            target="END",
            condition="service_handler_pending",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="asm_depth_assessment",
            target="web_surface_assessment",
            condition="asm_depth_terminal",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="asm_depth_assessment",
            target="END",
            condition="service_handler_pending",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="web_surface_assessment",
            target="stage1_summary",
            condition="assessment_terminal",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="web_surface_assessment",
            target="END",
            condition="service_handler_pending",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="stage1_summary",
            target="target_selection",
            condition="stage1_handoff_ready",
            gate="stage2_target_readiness_gate",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="stage1_summary",
            target="report_recovery",
            condition="stage1_completed_without_handoff_or_blocked",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="stage1_summary",
            target="END",
            condition="service_handler_pending",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="target_selection",
            target="host_pentest",
            condition="targets_selected_and_handoffs_prepared",
            gate="stage2_user_target_selection",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="target_selection",
            target="report_recovery",
            condition="targets_not_selected",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="host_pentest",
            target="END",
            condition="service_handler_pending",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="host_pentest",
            target="evidence_judge",
            condition="host_pentest_terminal",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="evidence_judge",
            target="host_pentest",
            condition="evidence_insufficient_and_repairable",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="evidence_judge",
            target="skill_distiller",
            condition="evidence_accepted",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(
            source="evidence_judge",
            target="report_recovery",
            condition="evidence_terminal_no_skill",
            framework_target="langgraph_conditional_edge",
        ),
        AgentGraphEdge(source="skill_distiller", target="report_recovery"),
        AgentGraphEdge(source="report_recovery", target="END"),
    )
