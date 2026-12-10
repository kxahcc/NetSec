from __future__ import annotations

from importlib import import_module
from typing import Any


# Runtime V3 is a portable core and must remain importable without the optional
# V2 LangChain/LangGraph stack. Keep the historical top-level API compatible by
# resolving V2 exports lazily on first access.
_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AgentFrameworkComponent": (".models", "AgentFrameworkComponent"),
    "AgentFrameworkStatus": (".models", "AgentFrameworkStatus"),
    "AgentGraphEdge": (".models", "AgentGraphEdge"),
    "AgentGraphNode": (".models", "AgentGraphNode"),
    "AgentGraphSpec": (".models", "AgentGraphSpec"),
    "AgentGraphCheckpointRecord": (".runtime", "AgentGraphCheckpointRecord"),
    "AgentGraphNodeRunRecord": (".runtime", "AgentGraphNodeRunRecord"),
    "AgentGraphRunRequest": (".runtime", "AgentGraphRunRequest"),
    "AgentGraphRuntimeConfig": (".runtime", "AgentGraphRuntimeConfig"),
    "AgentGraphRunResponse": (".runtime", "AgentGraphRunResponse"),
    "DurableCheckpointerUnavailable": (
        ".checkpoints",
        "DurableCheckpointerUnavailable",
    ),
    "LangGraphCheckpointerRegistry": (".checkpoints", "LangGraphCheckpointerRegistry"),
    "MODEL_ROUTE_OUTCOMES": (".graph_semantics", "MODEL_ROUTE_OUTCOMES"),
    "NetSecGraphExecutionRuntime": (".runtime", "NetSecGraphExecutionRuntime"),
    "AgentGraphServiceCall": (".service_handlers", "AgentGraphServiceCall"),
    "AgentGraphServiceCaller": (".service_handlers", "AgentGraphServiceCaller"),
    "AgentGraphServiceResult": (".service_handlers", "AgentGraphServiceResult"),
    "AgentRuntimeServiceCall": (".service_handlers", "AgentRuntimeServiceCall"),
    "AgentRuntimeServiceResult": (".service_handlers", "AgentRuntimeServiceResult"),
    "AgentContextAssemblyInput": (".context_chain", "AgentContextAssemblyInput"),
    "AgentContextAssemblyOutput": (".context_chain", "AgentContextAssemblyOutput"),
    "CONTEXT_SECTION_CONTRACT": (".context_chain", "CONTEXT_SECTION_CONTRACT"),
    "validate_context_sections": (".context_chain", "validate_context_sections"),
    "AgentExecutionResourceReadIntent": (
        ".agent_execution",
        "AgentExecutionResourceReadIntent",
    ),
    "AgentExecutionToolIntent": (".agent_execution", "AgentExecutionToolIntent"),
    "AgentNodeExecutionEnvelope": (".agent_execution", "AgentNodeExecutionEnvelope"),
    "AgentNodeObservationFeedback": (
        ".agent_execution",
        "AgentNodeObservationFeedback",
    ),
    "AgentIntakeRoute": (".intake_router", "AgentIntakeRoute"),
    "AgentIntakeDecisionEnvelope": (".intake_router", "AgentIntakeDecisionEnvelope"),
    "AgentIntakeTargetHint": (".intake_router", "AgentIntakeTargetHint"),
    "LLMIntakeRouter": (".intake_router", "LLMIntakeRouter"),
    "CancellableToolGateway": (".tool_gateway", "CancellableToolGateway"),
    "canonical_external_mcp_resource_uri": (
        ".tool_gateway",
        "canonical_external_mcp_resource_uri",
    ),
    "ExecutionCancellation": (".tool_gateway", "ExecutionCancellation"),
    "ExecutionCancelledError": (".tool_gateway", "ExecutionCancelledError"),
    "ExecutionCoreAlreadyActiveError": (
        ".execution_core",
        "ExecutionCoreAlreadyActiveError",
    ),
    "LangGraphExecutionCore": (".execution_core", "LangGraphExecutionCore"),
    "LangGraphExecutionCoreRegistry": (
        ".execution_core",
        "LangGraphExecutionCoreRegistry",
    ),
    "MEMORY_FACT_LIMIT": (".memory", "MEMORY_FACT_LIMIT"),
    "merge_memory_facts": (".memory", "merge_memory_facts"),
    "normalize_memory_fact": (".memory", "normalize_memory_fact"),
    "WORK_ORDER_LIMIT": (".mission", "WORK_ORDER_LIMIT"),
    "merge_work_orders": (".mission", "merge_work_orders"),
    "mission_scope_summary": (".mission", "mission_scope_summary"),
    "normalize_mission_scope": (".mission", "normalize_mission_scope"),
    "target_allowed_by_mission_scope": (
        ".mission",
        "target_allowed_by_mission_scope",
    ),
    "work_order_summaries": (".mission", "work_order_summaries"),
    "ToolGateway": (".tool_gateway", "ToolGateway"),
    "ToolDispatchGateway": (".tool_gateway", "ToolDispatchGateway"),
    "ToolGatewayResult": (".tool_gateway", "ToolGatewayResult"),
    "ToolRuntimeCallableGateway": (".tool_gateway", "ToolRuntimeCallableGateway"),
    "ExternalMCPToolGateway": (".tool_gateway", "ExternalMCPToolGateway"),
    "validate_tool_arguments": (".tool_gateway", "validate_tool_arguments"),
    "AgentFrameworkCheckpointPolicy": (
        ".state",
        "AgentFrameworkCheckpointPolicy",
    ),
    "AgentFrameworkHumanInterrupt": (".state", "AgentFrameworkHumanInterrupt"),
    "AgentFrameworkStateLane": (".state", "AgentFrameworkStateLane"),
    "NetSecAgentGlobalState": (".state", "NetSecAgentGlobalState"),
    "canonical_graph_spec": (".graph_spec", "canonical_graph_spec"),
    "build_host_target_agent_loop_graph_spec": (
        ".host_target_loop",
        "build_host_target_agent_loop_graph_spec",
    ),
    "CanonicalDomainLedger": (".domain_ledger", "CanonicalDomainLedger"),
    "CoverageDebt": (".domain_ledger", "CoverageDebt"),
    "DomainEvidence": (".domain_ledger", "DomainEvidence"),
    "EvidenceVerdict": (".domain_ledger", "EvidenceVerdict"),
    "Finding": (".domain_ledger", "Finding"),
    "MechanismHypothesis": (".domain_ledger", "MechanismHypothesis"),
    "ProofAttempt": (".domain_ledger", "ProofAttempt"),
    "SurfaceFact": (".domain_ledger", "SurfaceFact"),
    "build_canonical_domain_ledger": (
        ".domain_ledger",
        "build_canonical_domain_ledger",
    ),
    "build_default_langgraph_checkpointer": (
        ".runtime",
        "build_default_langgraph_checkpointer",
    ),
    "default_checkpoint_policy": (".state", "default_checkpoint_policy"),
    "default_human_interrupts": (".state", "default_human_interrupts"),
    "default_state_lanes": (".state", "default_state_lanes"),
    "detect_agent_framework_stack": (".dependencies", "detect_agent_framework_stack"),
    "build_netsec_dry_run_node_handlers": (
        ".langgraph_backend",
        "build_netsec_dry_run_node_handlers",
    ),
    "build_service_node_handlers": (
        ".service_handlers",
        "build_service_node_handlers",
    ),
    "build_runtime_service_call": (".service_handlers", "build_runtime_service_call"),
    "build_runtime_service_result": (
        ".service_handlers",
        "build_runtime_service_result",
    ),
    "compact_runtime_service_call": (
        ".service_handlers",
        "compact_runtime_service_call",
    ),
    "compact_runtime_service_result": (
        ".service_handlers",
        "compact_runtime_service_result",
    ),
    "build_agent_context_assembly_chain": (
        ".context_chain",
        "build_agent_context_assembly_chain",
    ),
    "canonical_context_fingerprint": (
        ".context_chain",
        "canonical_context_fingerprint",
    ),
    "build_host_node_execution_envelope": (
        ".agent_execution",
        "build_host_node_execution_envelope",
    ),
    "build_host_node_observation_feedback": (
        ".agent_execution",
        "build_host_node_observation_feedback",
    ),
    "build_runtime_task_execution_envelope": (
        ".agent_execution",
        "build_runtime_task_execution_envelope",
    ),
    "compact_agent_execution_envelope": (
        ".agent_execution",
        "compact_agent_execution_envelope",
    ),
    "route_operator_intake": (".intake_router", "route_operator_intake"),
    "global_state_to_langgraph_state": (
        ".langgraph_backend",
        "global_state_to_langgraph_state",
    ),
    "langgraph_state_to_global_state": (
        ".langgraph_backend",
        "langgraph_state_to_global_state",
    ),
    "run_netsec_v2_graph": (".runtime", "run_netsec_v2_graph"),
    "normalize_tool_gateway_result": (
        ".tool_gateway",
        "normalize_tool_runtime_result",
    ),
    "durable_checkpointer": (".checkpoints", "durable_checkpointer"),
    "prune_checkpoint_history": (".checkpoints", "prune_checkpoint_history"),
}

__all__ = list(_LAZY_EXPORTS)


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attribute_name = target
    value = getattr(import_module(module_name, __name__), attribute_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
