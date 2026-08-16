"""NetSec V2 control plane core."""

import os

# LiteLLM tries to refresh its model cost map from GitHub on import; use the
# bundled local map so pricing stays offline and deterministic.
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "true")

from .engagements import EngagementCreateRequest, create_scope_policy_snapshot
from .app import create_app
from .agent_framework_bridge import (
    EngagementAgentFrameworkStateResponse,
    EngagementAgentGraphRunRequest,
    EngagementAgentGraphRunHistoryResponse,
    EngagementAgentGraphRunResponse,
    build_engagement_agent_framework_state,
    build_engagement_agent_framework_state_from_store,
    build_engagement_agent_graph_run_history,
    build_engagement_agent_graph_run_history_from_store,
    run_engagement_agent_graph,
    run_engagement_agent_graph_dry_run,
)
from .conformance import ConformanceCapability, ConformanceReportResponse, build_conformance_report
from .flow_eval import FlowEvalRequest, FlowEvalResponse, run_flow_eval_scenario
from .handoff import build_pentest_handoff
from .host_scheduler import GraphHostRunExecutor, HostRunExecutor, HostRunScheduler
from .model_config import (
    LocalModelConfigStore,
    MODEL_AGENT_ROLES,
    ModelAgentRole,
    ModelProviderRoute,
    ModelProviderDefaults,
    ModelProviderOverrides,
    ModelProviderStatus,
    ModelProviderUpdate,
    ModelRoleProfileDocument,
    ModelRoleProfileUpdate,
    RoleModelProviderStatus,
    default_role_profile,
    model_defaults_from_env,
    resolve_role_model_provider_status,
    resolve_model_provider_status,
)
from .operator_intake import (
    OperatorIntakeCommitRequest,
    OperatorIntakePlan,
    OperatorIntakeRequest,
    build_operator_intake_plan,
)
from .server import LOOPBACK_HOSTS, ServerSettings, require_safe_bind
from .sql_store import SqlControlPlaneStore, create_control_plane_store
from .store import (
    AssetApprovalResult,
    AssetIngestionResult,
    ControlPlaneStore,
    EngagementRecord,
    InMemoryControlPlaneStore,
    TargetSelectionResult,
    WebAssessmentRecord,
)

__all__ = [
    "AssetApprovalResult",
    "AssetIngestionResult",
    "ControlPlaneStore",
    "EngagementCreateRequest",
    "EngagementAgentFrameworkStateResponse",
    "EngagementAgentGraphRunRequest",
    "EngagementAgentGraphRunHistoryResponse",
    "EngagementAgentGraphRunResponse",
    "EngagementRecord",
    "FlowEvalRequest",
    "FlowEvalResponse",
    "ConformanceCapability",
    "ConformanceReportResponse",
    "InMemoryControlPlaneStore",
    "GraphHostRunExecutor",
    "HostRunExecutor",
    "HostRunScheduler",
    "LocalModelConfigStore",
    "TargetSelectionResult",
    "WebAssessmentRecord",
    "LOOPBACK_HOSTS",
    "MODEL_AGENT_ROLES",
    "ModelAgentRole",
    "ModelProviderDefaults",
    "ModelProviderOverrides",
    "ModelProviderRoute",
    "ModelProviderStatus",
    "ModelProviderUpdate",
    "ModelRoleProfileDocument",
    "ModelRoleProfileUpdate",
    "OperatorIntakeCommitRequest",
    "OperatorIntakePlan",
    "OperatorIntakeRequest",
    "RoleModelProviderStatus",
    "ServerSettings",
    "SqlControlPlaneStore",
    "build_pentest_handoff",
    "build_conformance_report",
    "build_engagement_agent_framework_state",
    "build_engagement_agent_framework_state_from_store",
    "build_engagement_agent_graph_run_history",
    "build_engagement_agent_graph_run_history_from_store",
    "create_control_plane_store",
    "create_app",
    "create_scope_policy_snapshot",
    "default_role_profile",
    "model_defaults_from_env",
    "build_operator_intake_plan",
    "require_safe_bind",
    "resolve_role_model_provider_status",
    "resolve_model_provider_status",
    "run_engagement_agent_graph",
    "run_engagement_agent_graph_dry_run",
    "run_flow_eval_scenario",
]
