"""Runtime V3 public facade with lazy, dependency-light exports.

Importing :mod:`agent.runtime` must not eagerly load concrete providers,
capability packs or the tool runtime. Callers resolve only the names they use.
"""

from __future__ import annotations

import importlib
from typing import Any


_EXPORTS: dict[str, tuple[str, ...]] = {
    "agent.runtime.event_store": (
        "CheckpointConflict",
        "EventStoreError",
        "IdempotencyConflict",
        "LeaseConflict",
        "RunIdentityConflict",
        "RuntimeV3SQLiteStore",
        "TerminalStateConflict",
    ),
    "agent.runtime.task_board_store": (
        "StaleTargetGeneration",
        "TaskBoardConflict",
        "TaskBoardStore",
        "TaskBudgetConflict",
        "TaskLeaseConflict",
        "TaskSolvingDisabled",
        "TaskSolvingError",
        "TaskSolvingValidationError",
    ),
    "agent.kernel.errors": ("DeadlineExceededError", "TraceCaptureError"),
    "agent.kernel.action_contract": (
        "model_visible_capabilities",
        "validate_action_registry",
    ),
    "agent.providers.model_runtime": ("ProviderNativeModelCall",),
    "agent.providers.model_tools": ("NativeToolCatalog", "native_action_tools"),
    "agent.runtime.capabilities": ("CapabilityRegistry", "CapabilityToolAdapter"),
    "agent.tools.capability_packs": ("CapabilityPack", "CapabilityPackRegistry"),
    "agent.runtime.approvals": ("InMemoryApprovalGate",),
    "agent.runtime.adapters": (
        "AdapterEvaluator",
        "AdapterRegistry",
        "DeclarativeTaskAdapter",
        "EvaluatorTransport",
    ),
    "agent.runtime.artifacts": ("ArtifactStore",),
    "agent.runtime.trace_store": (
        "DEFAULT_TRACE_SEGMENT_BYTES",
        "ModelExchangeTraceStore",
        "TraceExchangeConflict",
        "TraceExchangeErrorState",
        "TraceStoreError",
    ),
    "agent.harness.context": ("RuntimeV3ContextBuilder",),
    "agent.kernel.kernel": ("AgentKernel",),
    "agent.kernel.outcomes": ("outcome_contract_for_task",),
    "agent.providers.provider": ("ModelProviderAdapter",),
    "agent.harness.memory": (
        "InMemoryMemoryPort",
        "NullMemoryPort",
        "SQLiteMemoryPort",
    ),
    "agent.tools.domain_packs": (
        "McpToolAdapter",
        "OPTIONAL_RUNTIME_PACK_IDS",
        "build_domain_pack_registry",
    ),
    "agent.harness.domain_agents": (
        "DomainAgentSurface",
        "RuntimeV3DomainAgentRegistry",
        "default_runtime_v3_domain_agents",
        "load_runtime_v3_domain_agents",
    ),
    "agent.harness.harness_registry": (
        "CORE_MAIN_AGENT_PROFILE_ID",
        "CORE_MAIN_AGENT_ROLE",
        "EffectiveAgentProfileResolution",
        "RuntimeV3HarnessRegistry",
        "RuntimeV3PresetRegistry",
        "default_runtime_v3_harness_registry",
        "load_runtime_v3_harness_registry",
    ),
    "agent.harness.prompt_composer": (
        "PLATFORM_INVARIANTS",
        "PromptBundle",
        "PromptComposer",
        "PromptDescriptionRegistry",
        "PromptSection",
        "build_prompt_description_registry",
    ),
    "agent.harness.delegation": ("InProcessDelegationPort",),
    "agent.harness.agent_instances": (
        "ResolvedChildAgentInstance",
        "RuntimeV3AgentInstanceResolver",
    ),
    "agent.harness.agent_instance_events": ("AgentInstanceEventStore",),
    "agent.runtime.sustained_operation": (
        "OperationLease",
        "OperationRunRecord",
        "OperationStatus",
        "OperationWait",
        "OperationWaitKind",
        "RuntimeV3OperationStore",
        "SustainedOperationCoordinator",
        "SustainedOperationPolicy",
        "SustainedOperationSnapshot",
        "SustainedOperationSpec",
        "SustainedOperationState",
    ),
    "agent.verification.evidence": ("EvidenceLedger",),
    "agent.harness.harness_metrics": ("project_harness_metrics",),
    "agent.providers.providers": (
        "BrowserAdapter",
        "ContainerProcessRunner",
        "HttpAdapter",
        "InteractiveProcessSession",
        "LocalProcessRunner",
        "McpBridge",
        "PersistentProcessSession",
        "PersistentShellSession",
        "PlaywrightBrowserDriver",
        "SshProcessRunner",
    ),
    "agent.verification.reporting": ("RuntimeReportBuilder",),
    "agent.verification.viewmodel": ("RuntimeV3ViewModelProjector",),
    "agent.kernel.termination": ("RuntimeTerminationEvaluator",),
    "agent.runtime.scope": (
        "PolicyEngine",
        "ResourceScopeEnvelope",
        "ScopeEnvelope",
    ),
    "agent.runtime.tool_runtime": (
        "TargetExecutionGate",
        "ToolRuntime",
        "ToolRuntimeAdapter",
    ),
    "agent.providers.ports": (
        "CheckpointPort",
        "DelegationPort",
        "EvaluatorPort",
        "EventStorePort",
        "JudgePort",
        "MemoryPort",
        "ModelPort",
        "ToolPort",
        "VerifierPort",
    ),
}

_EXPORT_INDEX: dict[str, str] = {
    name: module_name
    for module_name, names in _EXPORTS.items()
    for name in names
}

__all__ = sorted(_EXPORT_INDEX)


def __getattr__(name: str) -> Any:
    module_name = _EXPORT_INDEX.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(module_name), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
