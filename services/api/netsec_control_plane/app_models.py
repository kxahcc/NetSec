from __future__ import annotations

import threading
import time


from dataclasses import dataclass

from datetime import datetime

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netsec_agent_framework import (
    AgentContextAssemblyOutput,
    AgentFrameworkMigrationPlan,
    AgentFrameworkStatus,
    AgentGraphSpec,
    HostPentestStageState,
)

from netsec_skill_service import NetSecSkill

from netsec_skill_service import (
    SkillDistillationCheck,
    SkillDistillationRequest,
    SkillDistillationResult,
)

from netsec_knowledge_service import (
    KnowledgeCatalogEntry,
    KnowledgeOnlineSearchResponse as KnowledgeOnlineSearchGatewayResponse,
    KnowledgeQuery,
    KnowledgeSearchHit,
    KnowledgeSource,
    KnowledgeIndexRunRecord,
)

from netsec_v2_contracts import (
    ActionRequest,
    AgentActionCandidate,
    AgentEvent,
    ApprovalDecision,
    AssetRelation,
    Asset,
    AssetAssessmentPackage,
    CandidateFinding,
    EvidenceReference,
    HostRunRecord,
    LayeredQuotas,
    PentestHandoff,
    RiskMode,
    ScopePolicySnapshot,
    ToolResultEnvelope,
    TargetBinding,
    WebSurface,
)

from netsec_web_intel_agent import DiscoveredAsset

from netsec_web_intel_agent import (
    PassiveDiscoveryProfile,
    PassiveDiscoveryRunResult,
    PassiveToolAvailability,
    WebSurfaceProbeCommand,
    WebSurfaceProbeProfile,
    WebSurfaceProbeRunResult,
    WebSurfaceToolAvailability,
)

from .agent_framework_bridge import (
    EngagementAgentGraphRunResponse,
)

from .agent_runtime import (
    AgentRuntimeContext,
    AgentRuntimePlanResponse,
    AgentRuntimeSession,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    AgentRuntimeWorkerReportResponse,
)

from .subagent_profiles import SubagentProfileRegistry

from .conversation_memory import (
    ConversationMemorySnapshot,
)

from .context_planner import AgentContextPackPlan

from .host_evidence import (
    HostRunEvidenceSyncRecord,
)
from .host_target_projection import HostTargetSessionProjection

from .localization import ResponseLanguage

from .model_config import (
    ModelProviderOverrides,
    ModelProviderStatus,
    ModelProviderUpdate,
    ModelRoleProfileUpdate,
    RoleModelProviderStatus,
)

from .operator_intake import (
    OperatorIntakePlan,
)

from .recovery import HostRunRecoveryResponse

from .tool_capabilities import (
    AgentToolCapability,
    AgentToolCapabilityCatalog,
)


__all__ = [
    'ActionRequestProposalRequest',
    'ActionRequestProposalResponse',
    'AgentActionCandidateListResponse',
    'AgentActionCandidateMutationResponse',
    'AgentActionDecisionRequest',
    'AgentActionRetryPreviewResponse',
    'AgentActionRetryRequest',
    'AgentActionRetryResponse',
    'AgentContextCacheSnapshot',
    'AgentContextRequest',
    'AgentContextResponse',
    'AgentForcedSkillContent',
    'AgentFrameworkOverviewResponse',
    'AgentGuidancePolicy',
    'AgentModelCallEventRequest',
    'AgentModelStreamDeltaRequest',
    'AgentModelStreamTailResponse',
    'AgentPromptBrief',
    'AgentProposalEvaluationRequest',
    'AgentProposalEvaluationResponse',
    'AgentRuntimeDispatchDecision',
    'AgentRuntimeDispatchExecution',
    'AgentRuntimeDispatchJobListResponse',
    'AgentRuntimeDispatchJobRecord',
    'AgentRuntimeDispatchLoopRequest',
    'AgentRuntimeDispatchLoopResponse',
    'AgentRuntimeDispatchRequest',
    'AgentRuntimeDispatchResponse',
    'AgentRuntimeDispatchTaskResult',
    'AgentRuntimeSessionCockpitContextConnectors',
    'AgentRuntimeSessionCockpitFocusTask',
    'AgentRuntimeSessionCockpitNavigationTarget',
    'AgentRuntimeSessionCockpitObservationFeedback',
    'AgentRuntimeSessionCockpitOperation',
    'AgentRuntimeSessionCockpitResponse',
    'AgentRuntimeSessionCockpitWorkerPoolSummary',
    'AgentRuntimeSessionControlRequest',
    'AgentRuntimeSessionMutationResponse',
    'AgentRuntimeTaskExecutionEnvelopeResponse',
    'AgentRuntimeWorkerPoolPolicy',
    'AgentRuntimeWorkerPoolRunnerHeartbeatRequest',
    'AgentRuntimeWorkerPoolRunnerHeartbeatResponse',
    'AgentRuntimeWorkerPoolRunnerListResponse',
    'AgentRuntimeWorkerPoolRunnerRecord',
    'AgentRuntimeWorkerPoolStatusResponse',
    'AgentRuntimeWorkerPoolTickRequest',
    'AgentRuntimeWorkerPoolTickResponse',
    'AgentRuntimeWorkerPoolUpdateRequest',
    'AgentRuntimeWorkerPoolUpdateResponse',
    'AgentSafetyPolicy',
    'AgentSkillCatalogEntry',
    'AgentToolCallEventRequest',
    'AgentToolGateConsumeRequest',
    'AgentToolGateConsumeResponse',
    'AgentToolGateRequest',
    'AgentToolLoopHistoryResponse',
    'AgentToolLoopToolCallRecord',
    'AgentToolLoopTurnRecord',
    'AgentToolLoopTurnRequest',
    'AgentToolLoopTurnResponse',
    'AssetApprovalResponse',
    'AssetGraphEdge',
    'AssetGraphNeo4jSyncResponse',
    'AssetGraphNode',
    'AssetGraphResponse',
    'AssetIdsRequest',
    'AssetIngestionResponse',
    'AssetListResponse',
    'AttackGraphExpandRequest',
    'AttackGraphExpandResponse',
    'ChainAdvanceResponse',
    'ChainArtifactPublishRequest',
    'ConversationMemoryCorrectRequest',
    'ConversationMemoryMergeRequest',
    'ConversationRestoreResponse',
    'EngagementDeleteResponse',
    'EngagementKnowledgeOnlineSearchResponse',
    'EngagementListResponse',
    'EngagementResponse',
    'EngagementSkillSelectionRequest',
    'EngagementSkillSelectionResponse',
    'EngagementSummary',
    'EventListResponse',
    'EvidenceListResponse',
    'FlowStateResponse',
    'FlowStateStep',
    'HOST_AGENT_INTEGRATION_ENV_KEYS',
    'HandoffPreviewRequest',
    'HandoffPreviewResponse',
    'HostExecutionPlan',
    'HostRunCancelRequest',
    'HostRunCancelResponse',
    'HostRunEvidenceSyncListResponse',
    'HostRunEvidenceSyncRequest',
    'HostRunListResponse',
    'HostRunPrepareResponse',
    'HostRunRecoveryApiResponse',
    'HostRunResumeRequest',
    'HostRunResumeResponse',
    'HostRunStartRequest',
    'HostRunStartResponse',
    'HostStageFrameworkStateResponse',
    'HostStageMaterializeRequest',
    'HostStageMaterializeResponse',
    'HostStageNodeExecutionRecord',
    'HostStageNodeRuntimeTaskSummary',
    'HostStageRunRequest',
    'HostStageRunResponse',
    'IngestAssetsRequest',
    'KnowledgeCatalogMutationResponse',
    'KnowledgeIndexRunListResponse',
    'KnowledgeSourceListResponse',
    'MissionKnowledgeSelectionRequest',
    'MissionKnowledgeSelectionResponse',
    'ModelProviderStatusResponse',
    'ModelProviderUpdateRequest',
    'ModelRoleProfileStatusResponse',
    'ModelRoleProfileUpdateRequest',
    'OperatorConversationTurn',
    'OperatorIntakeCommitResponse',
    'OperatorIntakeHistoryResponse',
    'PassiveDiscoveryRequest',
    'PassiveDiscoveryResponse',
    'PassiveToolAvailabilityResponse',
    'QuotaAdjustmentRequest',
    'QuotaAdjustmentResponse',
    'QuotaStateResponse',
    'SkillAvailabilityRequest',
    'SkillAvailabilityResponse',
    'SkillDetailResponse',
    'SkillDraftApprovalRequest',
    'SkillDraftApprovalResponse',
    'SkillDraftDistillationRequest',
    'SkillDraftDistillationResponse',
    'SkillDraftListResponse',
    'SkillDraftReviewRequest',
    'SkillDraftSummary',
    'SkillLifecycleMutationResponse',
    'SkillListResponse',
    'SkillPluginCreateRequest',
    'SkillPluginCreateResponse',
    'SkillRecommendationEntry',
    'SkillRecommendationRequest',
    'SkillRecommendationResponse',
    'SkillResourceContentResponse',
    'SkillResourceSummary',
    'SkillSearchResponse',
    'SkillSummary',
    'Stage1AssetCluster',
    'Stage1AttackPathView',
    'Stage1CandidatePath',
    'Stage1CorrelationResponse',
    'Stage1Recommendation',
    'Stage1RecommendationResponse',
    'Stage2HandoffBuild',
    'TargetSelectionResponse',
    'WebAssessmentResponse',
    'WebSurfaceProbeRequest',
    'WebSurfaceProbeResponse',
    'WebSurfaceToolAvailabilityResponse',
    'WorkerPoolServicePreflightCheckResponse',
    'WorkerPoolServicePreflightRequest',
    'WorkerPoolServicePreflightResponse',
    '_SUBAGENT_AGENT_ROLES',
    '_SUBAGENT_PROFILE_REGISTRY',
    '_SUBAGENT_WORKER_KINDS',
    'ReportConfigUpdateRequest',
    '_AppScopedViewCache',
]

class EngagementResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    scope_snapshot: ScopePolicySnapshot
    created_at: datetime
    demo_mode: bool = False

class EngagementDeleteResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.engagement_delete/1"] = "netsec.engagement_delete/1"
    engagement_id: str
    deleted: bool
    cancelled_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    event_count: int = 0
    asset_count: int = 0
    approval_count: int = 0
    host_run_count: int = 0
    web_assessment_count: int = 0
    checkpoint_purge: dict[str, int] = Field(default_factory=dict)

class ConversationRestoreResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.conversation_restore/1"] = "netsec.conversation_restore/1"
    conversation_id: str
    engagement_id: str
    restored: bool = True

class AgentFrameworkOverviewResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AgentFrameworkStatus
    graph: AgentGraphSpec
    host_graph: AgentGraphSpec
    migration_plan: AgentFrameworkMigrationPlan

class EngagementSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    scope_snapshot: ScopePolicySnapshot
    created_at: datetime
    current_phase: str
    ready_for_handoff: bool
    metrics: dict[str, int | float | bool | str] = Field(default_factory=dict)
    demo_mode: bool = False
    #: The project-level decision, derived from its events.  The console shows "cancelled"
    #: and offers restore on this -- a project-level state must not be inferred from whether
    #: its conversations happen to be cancelled.
    cancelled: bool = False
    #: The worker-pool switch (``enabled``/``paused``) as the scheduler needs it.  The
    #: embedded daemon polls every project, and reading the switch per project meant a second
    #: source for one fact -- and the heavier one: the ``/agent-runtime/worker-pool``
    #: projection replays the event stream and builds a whole runtime snapshot to answer a
    #: yes/no question (27 such calls a minute were measured on 2026-09-21).  Carrying it on
    #: the row the poll already reads leaves one reading per poll.
    worker_pool: "WorkerPoolSwitch | None" = None


class WorkerPoolSwitch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    paused: bool = False

class EngagementListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagements: tuple[EngagementSummary, ...]

class IngestAssetsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    discoveries: tuple[DiscoveredAsset, ...] = Field(min_length=1)

class AssetIngestionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    assets: tuple[Asset, ...]
    boundary_assessments: tuple[dict, ...]
    event: AgentEvent

class AssetListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assets: tuple[Asset, ...]
    # Server-side paging metadata; defaults keep every existing caller working.
    total: int = Field(default=0, ge=0)
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=0, ge=0)

class AssetGraphNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str
    node_type: str
    label: str
    status: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

class AssetGraphEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    edge_id: str
    source_id: str
    target_id: str
    relation_type: str
    confidence: float
    evidence_ids: tuple[str, ...] = Field(default_factory=tuple)

class AssetGraphResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    nodes: tuple[AssetGraphNode, ...]
    edges: tuple[AssetGraphEdge, ...]

class Stage1Recommendation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: str = Field(min_length=1)
    value: str = Field(min_length=1)
    asset_type: str = Field(min_length=1)
    attention_score: int = Field(ge=0)
    attention_level: Literal["low", "mid", "high"]
    live_service_count: int = Field(default=0, ge=0)
    reasons: tuple[str, ...] = Field(default_factory=tuple)
    #: Who decided this priority: the mapping agent ("model") or the platform's rules
    #: ("rule-fallback").  A rule answer must be labelled as such (C.46).
    source: Literal["model", "rule-fallback"] = "rule-fallback"
    #: The model's own sentence, when it gave one.
    reason: str = ""
    evidence_ref_count: int = Field(default=0, ge=0)

class Stage1RecommendationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str = Field(min_length=1)
    recommendations: tuple[Stage1Recommendation, ...] = Field(default_factory=tuple)
    generated_at: datetime

class Stage1AssetCluster(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cluster_type: Literal["shared_ip", "shared_tech", "waf_front", "exposure"]
    key: str = Field(min_length=1)
    member_count: int = Field(ge=1)
    member_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    representative_value: str = Field(default="")
    note: str = Field(default="")

class Stage1CandidatePath(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    asset_value: str = Field(min_length=1)
    service: str = Field(default="")
    channel_type: str = Field(default="")
    finding_id: str = Field(default="")
    finding_title: str = Field(default="")
    url: str = Field(default="")
    validation_tool: str = Field(default="")
    gate: str = Field(default="")
    attention_score: int = Field(default=0, ge=0)
    source: Literal["model", "rule-fallback"] = "rule-fallback"
    validation_rationale: str = ""

class Stage1AttackPathView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    priority: str = Field(default="medium")
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    rationale: str = Field(default="")
    chain: tuple[str, ...] = Field(default_factory=tuple)
    validation_sequence: tuple[str, ...] = Field(default_factory=tuple)

class Stage1CorrelationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str = Field(min_length=1)
    clusters: tuple[Stage1AssetCluster, ...] = Field(default_factory=tuple)
    candidate_paths: tuple[Stage1CandidatePath, ...] = Field(default_factory=tuple)
    attack_paths: tuple[Stage1AttackPathView, ...] = Field(default_factory=tuple)
    generated_at: datetime

class AssetGraphNeo4jSyncResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str = Field(min_length=1)
    synced: bool
    counts: dict[str, int] = Field(default_factory=dict)
    reason: str = ""

class AttackGraphExpandRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_ids: tuple[str, ...] = Field(min_length=1)
    max_hops: int = Field(default=2, ge=1, le=4)
    actor_id: str = Field(default="operator", min_length=1)

class AttackGraphExpandResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str = Field(min_length=1)
    nodes: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    edges: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    reason: str = ""

class ChainArtifactPublishRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    asset_id: str = Field(min_length=1)
    artifact: dict[str, Any] = Field(min_length=1)

class ChainAdvanceResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str = Field(min_length=1)
    chain_id: str = Field(min_length=1)
    started_run_id: str = ""
    status: str = ""
    message: str = ""

class AssetIdsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_ids: tuple[str, ...] = Field(min_length=1)
    actor_id: str = Field(default="operator", min_length=1)
    reason: str | None = None
    #: The path each selected target is handed to (C42): a lane name per target, with the
    #: reason it was chosen.  The selection layer picks targets *and* routes; a target with
    #: no route is still selected but is counted as unrouted rather than given a default.
    routes: tuple["TargetRouteSelection", ...] = Field(default_factory=tuple, max_length=32)


class TargetRouteSelection(BaseModel):
    """One target's chosen lane and the reason for it."""

    model_config = ConfigDict(extra="forbid")

    asset_id: str = Field(min_length=1, max_length=200)
    lane: str = Field(min_length=1, max_length=40)
    reason: str = Field(default="", max_length=600)

class AssetApprovalResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    decision: ApprovalDecision
    assets: tuple[Asset, ...]
    event: AgentEvent

class TargetSelectionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    decision: ApprovalDecision
    selected_assets: tuple[Asset, ...]
    event: AgentEvent

class QuotaAdjustmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    quotas: LayeredQuotas
    actor_id: str = Field(default="operator", min_length=1)
    reason: str | None = None

class QuotaStateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    baseline_quotas: LayeredQuotas
    active_quotas: LayeredQuotas
    adjustment_count: int = 0
    latest_decision: ApprovalDecision | None = None
    latest_event: AgentEvent | None = None

class QuotaAdjustmentResponse(QuotaStateResponse):
    decision: ApprovalDecision
    event: AgentEvent

class EventListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    events: tuple[AgentEvent, ...]
    event_count: int = 0
    total_event_count: int = 0
    after_event_id: str | None = None
    next_cursor: str | None = None
    cursor_found: bool = True
    has_more: bool = False
    truncated: bool = False

class AgentActionCandidateListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    candidates: tuple[AgentActionCandidate, ...] = Field(default_factory=tuple)
    metrics: dict[str, int] = Field(default_factory=dict)

class AgentActionDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    reason: str | None = None

class AgentActionCandidateMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    candidate: AgentActionCandidate
    event: AgentEvent

class AgentActionRetryPreviewResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    action_id: str
    ready: bool
    candidate: AgentActionCandidate
    asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    profile: WebSurfaceProbeProfile
    planned_commands: tuple[WebSurfaceProbeCommand, ...] = Field(default_factory=tuple)
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)

class AgentActionRetryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    reason: str | None = None

class AgentActionRetryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    action_id: str
    candidate: AgentActionCandidate
    preview: AgentActionRetryPreviewResponse
    run: WebSurfaceProbeRunResult
    web_surface: WebSurface
    relations: tuple[AssetRelation, ...]
    assessment_event: AgentEvent
    retry_event: AgentEvent
    completion_event: AgentEvent

class AgentRuntimeDispatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="runtime_dispatcher", min_length=1, max_length=120)
    ensure_plan_materialized: bool = True
    include_planned: bool = False
    include_waiting_user: bool = False
    include_completed: bool = False
    agent_roles: tuple[str, ...] = Field(default_factory=tuple)
    worker_kinds: tuple[str, ...] = Field(default_factory=tuple)
    target_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = Field(default=None, max_length=180)
    max_tasks: int = Field(default=4, ge=1, le=16)
    max_active_leases: int = Field(default=8, ge=1, le=64)
    per_role_limit: dict[str, int] = Field(default_factory=dict)
    ttl_seconds: int = Field(default=1800, ge=30, le=86400)
    holder_prefix: str = Field(default="dispatcher", min_length=1, max_length=80)
    worker_id_prefix: str = Field(default="dispatcher", min_length=1, max_length=80)
    dry_run: bool = True
    ingest_passive_candidates: bool = True
    passive_profile: PassiveDiscoveryProfile | None = None
    web_surface_profile: WebSurfaceProbeProfile | None = None
    include_mission_reports: bool = True
    reason: str = Field(default="run explicit maintenance runtime workers", max_length=800)


def _live_worker_pool_dispatch() -> AgentRuntimeDispatchRequest:
    """An enabled production pool is an execution switch, not a dry-run demo."""

    return AgentRuntimeDispatchRequest(dry_run=False)


class AgentRuntimeDispatchExecution(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    summary: str
    next_action: str = ""
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    artifact_refs: tuple[str, ...] = Field(default_factory=tuple)
    context_fingerprint: str = ""
    context_plan_summary: dict[str, Any] = Field(default_factory=dict)
    framework_context_assembly_summary: dict[str, Any] = Field(default_factory=dict)
    context_recommended_actions: tuple[str, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | float | str | bool] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    events: tuple[AgentEvent, ...] = Field(default_factory=tuple)

class AgentRuntimeDispatchTaskResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str
    agent_role: str
    worker_kind: str
    status: str
    summary: str
    report_id: str | None = None
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    artifact_refs: tuple[str, ...] = Field(default_factory=tuple)
    context_fingerprint: str = ""
    context_plan_summary: dict[str, Any] = Field(default_factory=dict)
    framework_context_assembly_summary: dict[str, Any] = Field(default_factory=dict)
    context_recommended_actions: tuple[str, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | float | str | bool] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    event_ids: tuple[str, ...] = Field(default_factory=tuple)
    skipped_reason: str = ""

class AgentRuntimeTaskExecutionEnvelopeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_runtime_task_execution_envelope/1"] = "netsec.agent_runtime_task_execution_envelope/1"
    engagement_id: str
    task_id: str
    host_run_id: str = ""
    worker_kind: str
    agent_role: str
    execution_envelope: dict[str, Any]
    context_fingerprint: str = ""
    event: AgentEvent | None = None
    warnings: tuple[str, ...] = Field(default_factory=tuple)

class AgentRuntimeTaskExecutionEnvelopeLoadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="worker", min_length=1, max_length=120)

class AgentToolLoopToolCallRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(default="", max_length=160)
    tool_id: str = Field(min_length=1, max_length=180)
    arguments: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="", max_length=800)
    status: Literal["proposed", "called", "completed", "failed", "blocked", "waiting_user", "skipped"] = "proposed"
    result_envelope_id: str = Field(default="", max_length=180)
    action_request_id: str = Field(default="", max_length=180)
    command: tuple[str, ...] = Field(default_factory=tuple)
    returncode: int | None = None
    output_summary: str = Field(default="", max_length=1600)
    artifact_refs: tuple[str, ...] = Field(default_factory=tuple)
    failure_category: str = Field(default="", max_length=160)
    gateway_trace: dict[str, Any] = Field(default_factory=dict)
    knowledge_usage: dict[str, Any] = Field(default_factory=dict)

class AgentToolGateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    tool_id: str = Field(min_length=1, max_length=180)
    tool_call_fingerprint: str = Field(min_length=16, max_length=128)
    arguments_preview: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="Agent requested an operator-gated tool action", max_length=1200)
    risk: str = Field(default="policy_review", min_length=1, max_length=80)
    summary: str = Field(default="", max_length=2000)
    turn_index: int = Field(default=1, ge=1, le=10_000)
    execution_id: str = Field(default="", max_length=180)

class AgentToolGateConsumeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    tool_id: str = Field(min_length=1, max_length=180)
    tool_call_fingerprint: str = Field(min_length=16, max_length=128)

class AgentToolGateConsumeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_tool_gate_consumption/1"] = "netsec.agent_tool_gate_consumption/1"
    task_id: str
    consumed: bool
    action_request_id: str = ""
    event: AgentEvent | None = None

class AgentToolLoopTurnRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    execution_id: str = Field(default="", max_length=180)
    turn_index: int = Field(default=1, ge=1, le=10_000)
    llm_message: dict[str, Any] = Field(default_factory=dict)
    thought_summary: str = Field(default="", max_length=2000)
    chosen_action: str = Field(default="", max_length=1200)
    tool_calls: tuple[AgentToolLoopToolCallRecord, ...] = Field(default_factory=tuple)
    tool_result_envelopes: tuple[ToolResultEnvelope, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    evidence_judgements: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    failure_attribution: dict[str, Any] = Field(default_factory=dict)
    repair_actions: tuple[str, ...] = Field(default_factory=tuple)
    status: Literal[
        "running",
        "waiting_user",
        "waiting_agent",
        "blocked",
        "deferred",
        "completed",
        "failed",
        "ready",
    ] = "running"
    summary: str = Field(default="", max_length=2000)
    next_action: str = Field(default="", max_length=1200)
    update_task: bool = False
    release_lease: bool = False
    lease_id: str = Field(default="", max_length=180)
    worker_id: str = Field(default="", max_length=180)
    holder_id: str = Field(default="", max_length=120)
    metadata: dict[str, Any] = Field(default_factory=dict)

class AgentToolLoopTurnResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_tool_loop_turn/1"] = "netsec.agent_tool_loop_turn/1"
    engagement_id: str
    task_id: str
    turn_id: str
    status: str
    event: AgentEvent
    worker_report: AgentRuntimeWorkerReportResponse | None = None
    snapshot: AgentRuntimeSnapshot
    tool_result_envelope_refs: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)

class AgentModelStreamDeltaRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    execution_id: str = Field(default="", max_length=180)
    turn_index: int = Field(default=1, ge=1, le=10_000)
    text: str = Field(default="", max_length=4096)
    done: bool = False

class AgentModelStreamTailResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_model_stream/1"] = "netsec.agent_model_stream/1"
    engagement_id: str
    task_id: str
    execution_id: str = ""
    turn_index: int = 0
    after: int = 0
    seq: int = 0
    text: str = ""
    done: bool = False

class AgentModelCallEventRequest(BaseModel):
    """Safe lifecycle telemetry for one model call.

    The Worker deliberately sends no prompts, credentials or raw provider
    responses through this contract.  It exists so the product conversation
    can distinguish waiting for a Worker, waiting for a model and processing a
    model response without exposing chain-of-thought.
    """

    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    execution_id: str = Field(default="", max_length=180)
    turn_index: int = Field(default=1, ge=1, le=10_000)
    status: Literal["queued", "started", "completed", "failed"]
    provider: str = Field(default="", max_length=120)
    model: str = Field(default="", max_length=240)
    route: str = Field(default="", max_length=120)
    duration_ms: int = Field(default=0, ge=0, le=86_400_000)
    cache_status: Literal["unknown", "hit", "miss", "bypass"] = "unknown"
    usage: dict[str, Any] = Field(default_factory=dict)
    failure_stage: str = Field(default="", max_length=120)
    error_type: str = Field(default="", max_length=160)
    error_message: str = Field(default="", max_length=1200)
    retryable: bool = False
    summary: str = Field(default="", max_length=1200)
    metadata: dict[str, Any] = Field(default_factory=dict)

class AgentToolCallEventRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    execution_id: str = Field(default="", max_length=180)
    turn_index: int = Field(default=1, ge=1, le=10_000)
    status: Literal["started", "completed", "failed", "waiting_user"]
    tool_id: str = Field(min_length=1, max_length=240)
    tool_call_id: str = Field(default="", max_length=240)
    duration_ms: int = Field(default=0, ge=0, le=86_400_000)
    summary: str = Field(default="", max_length=1200)
    error_type: str = Field(default="", max_length=160)
    error_message: str = Field(default="", max_length=1200)
    metadata: dict[str, Any] = Field(default_factory=dict)

class AgentToolLoopTurnRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    turn_id: str
    task_id: str
    event_id: str
    host_run_id: str = ""
    execution_id: str = ""
    turn_index: int
    status: str
    summary: str = ""
    thought_summary: str = ""
    chosen_action: str = ""
    llm_message: dict[str, Any] = Field(default_factory=dict)
    tool_calls: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    tool_result_envelopes: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    tool_result_envelope_refs: tuple[str, ...] = Field(default_factory=tuple)
    evidence_ref_ids: tuple[str, ...] = Field(default_factory=tuple)
    observation_evidence_ref_ids: tuple[str, ...] = Field(default_factory=tuple)
    unresolved_evidence_ref_ids: tuple[str, ...] = Field(default_factory=tuple)
    evidence_judgements: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    failure_attribution: dict[str, Any] = Field(default_factory=dict)
    repair_actions: tuple[str, ...] = Field(default_factory=tuple)
    reflection_required: bool = False
    judge_required: bool = False
    next_action: str = ""
    actor: str = ""
    created_at: datetime
    metadata: dict[str, Any] = Field(default_factory=dict)

class AgentToolLoopHistoryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_tool_loop_history/1"] = "netsec.agent_tool_loop_history/1"
    engagement_id: str
    task_id: str
    host_run_id: str = ""
    turns: tuple[AgentToolLoopTurnRecord, ...] = Field(default_factory=tuple)
    latest_turn: AgentToolLoopTurnRecord | None = None
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)

class AgentRuntimeDispatchDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_runtime_dispatch_decision/1"] = "netsec.agent_runtime_dispatch_decision/1"
    severity: Literal["ok", "idle", "review", "action_required", "blocked"] = "ok"
    summary: str = ""
    next_action: str = ""
    stop_reason_hint: str = ""
    requires_user_attention: bool = False
    auto_retry_candidate_count: int = 0
    problem_count: int = 0
    blocker_categories: tuple[str, ...] = Field(default_factory=tuple)
    failure_categories: tuple[str, ...] = Field(default_factory=tuple)
    recommended_action_types: tuple[str, ...] = Field(default_factory=tuple)
    missing_required_tool_ids: tuple[str, ...] = Field(default_factory=tuple)
    gated_tool_ids: tuple[str, ...] = Field(default_factory=tuple)
    deferred_lanes: tuple[str, ...] = Field(default_factory=tuple)
    context_fingerprints: tuple[str, ...] = Field(default_factory=tuple)
    task_cues: tuple[dict[str, Any], ...] = Field(default_factory=tuple)

class AgentRuntimeDispatchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    dispatch_id: str
    tick_id: str
    claimed_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    executed_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    skipped_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    task_results: tuple[AgentRuntimeDispatchTaskResult, ...] = Field(default_factory=tuple)
    decision: AgentRuntimeDispatchDecision = Field(default_factory=AgentRuntimeDispatchDecision)
    events: tuple[AgentEvent, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | float | bool | str] = Field(default_factory=dict)
    snapshot: AgentRuntimeSnapshot

class AgentRuntimeDispatchLoopRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="runtime_dispatcher", min_length=1, max_length=120)
    dispatch: AgentRuntimeDispatchRequest = Field(default_factory=AgentRuntimeDispatchRequest)
    max_rounds: int = Field(default=3, ge=1, le=12)
    stop_on_no_claims: bool = True
    stop_on_blocker: bool = True
    stop_on_waiting_user: bool = True
    stop_on_deferred: bool = False
    reason: str = Field(default="run bounded maintenance runtime dispatch loop", max_length=800)

class AgentRuntimeDispatchLoopResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    loop_id: str
    stop_reason: str
    dispatches: tuple[AgentRuntimeDispatchResponse, ...] = Field(default_factory=tuple)
    decision: AgentRuntimeDispatchDecision = Field(default_factory=AgentRuntimeDispatchDecision)
    events: tuple[AgentEvent, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | float | bool | str] = Field(default_factory=dict)
    snapshot: AgentRuntimeSnapshot

class AgentRuntimeDispatchJobRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job_id: str
    job_type: Literal["dispatch", "dispatch_loop"]
    status: Literal["completed"] = "completed"
    actor: str
    created_at: datetime
    updated_at: datetime
    stop_reason: str = ""
    dispatch_ids: tuple[str, ...] = Field(default_factory=tuple)
    claimed_task_count: int = 0
    executed_task_count: int = 0
    skipped_task_count: int = 0
    round_count: int = 0
    task_result_count: int = 0
    filtered_worker_kind_count: int = 0
    dry_run: bool = True
    decision: AgentRuntimeDispatchDecision = Field(default_factory=AgentRuntimeDispatchDecision)
    event_ids: tuple[str, ...] = Field(default_factory=tuple)

class AgentRuntimeDispatchJobListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    jobs: tuple[AgentRuntimeDispatchJobRecord, ...] = Field(default_factory=tuple)
    metrics: dict[str, int] = Field(default_factory=dict)

class AgentRuntimeWorkerPoolPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_runtime_worker_pool/1"] = "netsec.agent_runtime_worker_pool/1"
    enabled: bool = False
    paused: bool = True
    dispatch: AgentRuntimeDispatchRequest = Field(
        default_factory=_live_worker_pool_dispatch
    )
    auto_reap_expired_leases: bool = True
    max_rounds: int = Field(default=3, ge=1, le=12)
    stop_on_no_claims: bool = True
    stop_on_blocker: bool = True
    stop_on_waiting_user: bool = True
    stop_on_deferred: bool = False
    tick_interval_seconds: int = Field(default=10, ge=2, le=3600)
    notes: str = Field(default="", max_length=1200)

class AgentRuntimeWorkerPoolStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    desired_state: Literal["disabled", "paused", "running"]
    policy: AgentRuntimeWorkerPoolPolicy
    latest_config_event: AgentEvent | None = None
    latest_tick_event: AgentEvent | None = None
    latest_job: AgentRuntimeDispatchJobRecord | None = None
    latest_decision: AgentRuntimeDispatchDecision = Field(default_factory=AgentRuntimeDispatchDecision)
    active_lease_count: int = 0
    expired_lease_count: int = 0
    stale_runner_count: int = 0
    open_task_count: int = 0
    blocker_count: int = 0
    next_action: str = ""
    recovery_recommendations: tuple[str, ...] = Field(default_factory=tuple)
    snapshot: AgentRuntimeSnapshot | None = None

class AgentRuntimeWorkerPoolUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    enabled: bool = False
    paused: bool = True
    dispatch: AgentRuntimeDispatchRequest = Field(
        default_factory=_live_worker_pool_dispatch
    )
    auto_reap_expired_leases: bool = True
    max_rounds: int = Field(default=3, ge=1, le=12)
    stop_on_no_claims: bool = True
    stop_on_blocker: bool = True
    stop_on_waiting_user: bool = True
    stop_on_deferred: bool = False
    tick_interval_seconds: int = Field(default=10, ge=2, le=3600)
    notes: str = Field(default="", max_length=1200)
    reason: str = Field(default="configure runtime worker pool", max_length=800)

class AgentRuntimeWorkerPoolUpdateResponse(AgentRuntimeWorkerPoolStatusResponse):
    event: AgentEvent

class AgentRuntimeWorkerPoolTickRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="worker_pool", min_length=1, max_length=120)
    force: bool = False
    sweep_expired_leases: bool = True
    reason: str = Field(default="runtime worker pool tick", max_length=800)

class AgentRuntimeWorkerPoolTickResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    tick_id: str
    executed: bool
    skipped_reason: str = ""
    expired_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    loop: AgentRuntimeDispatchLoopResponse | None = None
    event: AgentEvent
    status: AgentRuntimeWorkerPoolStatusResponse

class AgentRuntimeSessionControlRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="", max_length=1000)
    operator_message: str = Field(default="", max_length=8000)
    include_child_tasks: bool = True
    source_task_id: str = Field(default="", max_length=180)
    checkpoint_id: str = Field(default="", max_length=180)
    worker_pool_control: Literal["unchanged", "pause", "resume"] = "unchanged"
    metadata: dict[str, Any] = Field(default_factory=dict)

class AgentRuntimeSessionMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    session: AgentRuntimeSession
    affected_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    events: tuple[AgentEvent, ...] = Field(default_factory=tuple)
    worker_pool_status: AgentRuntimeWorkerPoolStatusResponse | None = None
    snapshot: AgentRuntimeSnapshot

class AgentRuntimeSessionCockpitWorkerPoolSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    desired_state: Literal["disabled", "paused", "running"]
    active_lease_count: int = 0
    expired_lease_count: int = 0
    stale_runner_count: int = 0
    open_task_count: int = 0
    blocker_count: int = 0
    latest_job_id: str = ""
    latest_job_type: str = ""
    latest_job_stop_reason: str = ""
    latest_decision_severity: str = ""
    latest_decision_summary: str = ""
    next_action: str = ""
    recovery_recommendations: tuple[str, ...] = Field(default_factory=tuple)

class AgentRuntimeSessionCockpitOperation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operation_id: str
    label: str
    method: Literal["GET", "POST", "PUT", "PATCH"] = "POST"
    endpoint: str = ""
    enabled: bool = True
    tone: Literal["primary", "neutral", "warn", "danger"] = "neutral"
    task_id: str = ""
    action_id: str = ""
    reason: str = ""
    request_template: dict[str, Any] = Field(default_factory=dict)

class AgentRuntimeSessionCockpitFocusTask(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task: AgentRuntimeTask
    is_root: bool = False
    has_active_lease: bool = False
    latest_tool_loop_status: str = ""
    latest_tool_loop_turn_index: int = 0
    evidence_ref_count: int = 0
    blocker_count: int = 0
    recommended_view: Literal["execute", "review", "recover", "complete"] = "execute"

class AgentRuntimeSessionCockpitContextConnectors(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operator_intake_plan_id: str = ""
    operator_intake_route: str = ""
    operator_goal: str = ""
    model_route: str = ""
    knowledge_default: str = ""
    network_context_default: str = ""
    skill_loading_default: str = ""
    context_cache_enabled: bool = False
    context_fingerprint: str = ""
    context_overflow_state: str = ""
    context_sections: tuple[str, ...] = Field(default_factory=tuple)
    active_knowledge_source_count: int = 0
    approved_skill_count: int = 0
    retrieved_knowledge_ref_count: int = 0
    loaded_skill_ref_count: int = 0

class AgentRuntimeSessionCockpitNavigationTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str
    label: str
    panel: str
    endpoint: str = ""
    enabled: bool = True
    reason: str = ""

class AgentRuntimeSessionCockpitObservationFeedback(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_runtime_session_observation_feedback/1"] = (
        "netsec.agent_runtime_session_observation_feedback/1"
    )
    feedback_id: str = ""
    execution_id: str = ""
    node_id: str = ""
    task_id: str = ""
    source_event_id: str = ""
    status: str = ""
    summary: str = ""
    next_action: str = ""
    reflection_required: bool = False
    judge_required: bool = False
    failure_category: str = ""
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    evidence_judgements: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    tool_result_envelope_refs: tuple[str, ...] = Field(default_factory=tuple)
    tool_result_resource_refs: tuple[str, ...] = Field(default_factory=tuple)
    stale_or_superseded_refs: tuple[str, ...] = Field(default_factory=tuple)
    repair_actions: tuple[str, ...] = Field(default_factory=tuple)
    created_at: str = ""

class AgentRuntimeSessionCockpitResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_runtime_session_cockpit/1"] = "netsec.agent_runtime_session_cockpit/1"
    engagement_id: str
    session: AgentRuntimeSession
    root_task: AgentRuntimeTask
    focus_task: AgentRuntimeSessionCockpitFocusTask
    child_tasks: tuple[AgentRuntimeTask, ...] = Field(default_factory=tuple)
    latest_tool_loop: AgentToolLoopTurnRecord | None = None
    latest_observation_feedback: AgentRuntimeSessionCockpitObservationFeedback | None = None
    target_session: HostTargetSessionProjection | None = None
    worker_pool: AgentRuntimeSessionCockpitWorkerPoolSummary
    runners: tuple[AgentRuntimeWorkerPoolRunnerRecord, ...] = Field(default_factory=tuple)
    actions: tuple[AgentActionCandidate, ...] = Field(default_factory=tuple)
    available_operations: tuple[AgentRuntimeSessionCockpitOperation, ...] = Field(default_factory=tuple)
    context_connectors: AgentRuntimeSessionCockpitContextConnectors = Field(default_factory=AgentRuntimeSessionCockpitContextConnectors)
    navigation_targets: tuple[AgentRuntimeSessionCockpitNavigationTarget, ...] = Field(default_factory=tuple)
    next_action: str = ""
    # The projected Host phase and where it came from, so the cockpit and the
    # session list cannot disagree about where a Host run actually is.  Empty for
    # non-Host sessions.
    host_phase: str = ""
    phase_source: str = ""
    # Product lifecycle is projected from the authoritative Host run for a
    # target session, otherwise from the Mission projection. UI surfaces must
    # consume this value instead of rebuilding a precedence chain from stale
    # session, task, focus and action state.
    product_status: str = ""
    status_source: str = ""
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    evidence_count: int = 0
    report_id: str = ""
    event_cursor: str = ""
    event_count: int = 0
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)
    # The Cockpit is already a bounded read model. Returning the full Runtime
    # snapshot here duplicated the heaviest engagement payload on every poll
    # and session-control refresh. Keep it as an explicit diagnostics opt-in.
    snapshot: AgentRuntimeSnapshot | None = None

class AgentRuntimeWorkerPoolRunnerHeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    runner_id: str = Field(min_length=1, max_length=180)
    actor_id: str = Field(default="worker_pool_runner", min_length=1, max_length=120)
    # `idle` is a healthy persistent worker between claims.  It must remain
    # distinct from `stopped`, otherwise the embedded daemon cannot report a
    # completed turn and continue its LangGraph after-work safely.
    status: Literal["starting", "running", "idle", "stopping", "stopped", "error"] = "running"
    hostname: str = Field(default="", max_length=240)
    process_id: int | None = Field(default=None, ge=1)
    started_at: datetime | None = None
    tick_count: int = Field(default=0, ge=0)
    executed_count: int = Field(default=0, ge=0)
    skipped_count: int = Field(default=0, ge=0)
    last_tick_id: str = Field(default="", max_length=180)
    last_loop_id: str = Field(default="", max_length=180)
    last_skipped_reason: str = Field(default="", max_length=800)
    interval_seconds: float = Field(default=0.0, ge=0.0)
    max_ticks: int = Field(default=0, ge=0)
    force: bool = False
    version: str = Field(default="v2-alpha", max_length=120)
    message: str = Field(default="", max_length=1200)
    metadata: dict[str, int | float | str | bool] = Field(default_factory=dict)

class AgentRuntimeWorkerPoolRunnerRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    runner_id: str
    actor: str
    status: Literal["starting", "running", "idle", "stopping", "stopped", "error"]
    online: bool
    stale_after_seconds: int
    last_seen_at: datetime
    heartbeat_age_seconds: float
    hostname: str = ""
    process_id: int | None = None
    started_at: datetime | None = None
    tick_count: int = 0
    executed_count: int = 0
    skipped_count: int = 0
    last_tick_id: str = ""
    last_loop_id: str = ""
    last_skipped_reason: str = ""
    interval_seconds: float = 0.0
    max_ticks: int = 0
    force: bool = False
    version: str = "v2-alpha"
    message: str = ""
    runner_kind: str = "worker_pool_runner"
    dry_run_llm: bool = False
    execute_tools: bool = False
    auto_reap_expired_leases: bool = False
    ttl_seconds: int = 0
    max_turns_per_task: int = 0
    agent_roles: str = ""
    worker_kinds: str = ""
    last_task_id: str = ""
    last_task_status: str = ""
    event_id: str

class AgentRuntimeWorkerPoolRunnerHeartbeatResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    runner: AgentRuntimeWorkerPoolRunnerRecord
    event: AgentEvent

class AgentRuntimeWorkerPoolRunnerListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    runners: tuple[AgentRuntimeWorkerPoolRunnerRecord, ...] = Field(default_factory=tuple)
    metrics: dict[str, int] = Field(default_factory=dict)
    stale_after_seconds: int = 120

class WorkerPoolServicePreflightRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repo_root: str | None = Field(default=None, max_length=2000)
    home_dir: str | None = Field(default=None, max_length=2000)
    python_bin: str | None = Field(default=None, max_length=2000)
    control_plane_url: str = Field(default="http://127.0.0.1:8000", max_length=500)
    require_online_runner: bool = False
    check_systemd: bool = False
    stale_after_seconds: int = Field(default=120, ge=5, le=86400)

class WorkerPoolServicePreflightCheckResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    check_id: str
    status: Literal["ok", "warn", "blocked"]
    summary: str
    remediation: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)

class WorkerPoolServicePreflightResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.worker_pool_service_preflight/1"]
    engagement_id: str
    control_plane_url: str
    overall_status: Literal["ok", "warn", "blocked"]
    ready_for_service_start: bool
    ready_for_background_execution: bool
    checks: tuple[WorkerPoolServicePreflightCheckResponse, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | float | bool | str] = Field(default_factory=dict)

class EvidenceListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    evidence_refs: tuple[EvidenceReference, ...]

class HostRunEvidenceSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)

class WebAssessmentResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    assessment_present: bool = False
    asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    attempted_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    web_surface: WebSurface = Field(default_factory=WebSurface)
    relations: tuple[AssetRelation, ...] = Field(default_factory=tuple)
    candidate_findings: tuple[CandidateFinding, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    coverage: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    updated_at: datetime | None = None

class AsmDepthGateView(BaseModel):
    """One Stage 1 depth gate: evidence, an explicit skip with a reason, or pending."""

    model_config = ConfigDict(extra="forbid")

    gate: str
    status: Literal["evidence", "skipped", "pending"] = "pending"
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    reason: str = ""
    reason_code: str = ""
    detail: dict[str, Any] = Field(default_factory=dict)


class AsmDepthLaneView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lane: str
    asset_ids: tuple[str, ...] = Field(default_factory=tuple)


class AsmDepthOwnershipView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: str
    value: str = ""
    asset_type: str = ""
    status: Literal["evidenced", "unproven", "not_applicable"] = "unproven"
    criteria: str = ""
    criteria_code: str = ""
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)


class AsmDepthExposureView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    component: str = ""
    version: str = ""
    cve_id: str = ""
    severity: str = ""
    confidence: str = ""
    summary: str = ""
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)


class AsmDepthSkippedChannelView(BaseModel):
    model_config = ConfigDict(extra="forbid")

    channel: str
    reason: str
    reason_code: str = ""


class AsmDepthViewResponse(BaseModel):
    """Read model behind the asset page's ASM depth panels."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.asm_depth_view/1"] = "netsec.asm_depth_view/1"
    engagement_id: str
    node: str = ""
    complete: bool = False
    # `build_asm_depth_view` has always returned these two keys, but this model
    # is ``extra="forbid"`` and never declared them, so constructing the response
    # raised and `GET /engagements/{id}/asm-depth` answered 500 for *every*
    # engagement (the asset page rendered "读取测绘深度失败").  The Web panel
    # reads `depth_status` directly, so the field is part of the contract.
    depth_status: str = "pending"
    # The same drift happened again with these two: ``build_asm_depth_view`` has
    # published them since F49/F51 (a stalled ladder must say who stopped it, and a
    # re-dispatched ladder is a fact, not something to infer from task history), and
    # the strict model refused them, so every ``GET /asm-depth`` answered 500.
    # A reading the builder publishes belongs in the contract that carries it.
    redispatch_count: int = Field(default=0, ge=0)
    stall: dict[str, Any] = Field(default_factory=dict)
    gates_without_evidence: tuple[str, ...] = Field(default_factory=tuple)
    endpoint_coverage: dict[str, Any] = Field(default_factory=dict)
    intensity: str = ""
    floor_intensity: str = ""
    rationale: str = ""
    max_run_agents: int = Field(default=0, ge=0)
    lanes_required: tuple[str, ...] = Field(default_factory=tuple)
    lanes_completed: tuple[str, ...] = Field(default_factory=tuple)
    channels_required: tuple[str, ...] = Field(default_factory=tuple)
    channels_skipped: tuple[AsmDepthSkippedChannelView, ...] = Field(default_factory=tuple)
    gates: tuple[AsmDepthGateView, ...] = Field(default_factory=tuple)
    lanes: tuple[AsmDepthLaneView, ...] = Field(default_factory=tuple)
    no_response_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    ownership: tuple[AsmDepthOwnershipView, ...] = Field(default_factory=tuple)
    exposure_versions: tuple[str, ...] = Field(default_factory=tuple)
    unversioned_technologies: tuple[str, ...] = Field(default_factory=tuple)
    exposure: tuple[AsmDepthExposureView, ...] = Field(default_factory=tuple)
    hypotheses: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)


class FlowStateStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    step_id: str
    title: str
    status: str
    detail: str
    action_label: str | None = None

class SelectedTargetRoute(BaseModel):
    """One target of the last target-selection decision, and why it is in the batch."""

    model_config = ConfigDict(extra="forbid")

    asset_id: str
    #: The target as the operator knows it (the URL / host / address).  Showing the internal
    #: asset id on a card is the "internal identifier on screen" defect; the id stays for the
    #: record and for tooltips.
    label: str = ""
    lane: str = ""
    reason: str = ""


class FlowStateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    current_phase: str
    ready_for_handoff: bool
    handoff_ready_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    #: The batch the last target-selection decision recorded: which target, which disposal
    #: lane, and which reading chose it.  The record has carried this since C42; the console
    #: could not show "what is in this batch and why" without it.
    selected_target_routes: tuple[SelectedTargetRoute, ...] = Field(default_factory=tuple)
    web_coverage_missing_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    recommended_actions: tuple[str, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | float | bool | str] = Field(default_factory=dict)
    web_coverage: dict[str, int] = Field(default_factory=dict)
    web_coverage_summary: str = ""
    discovery_warnings: tuple[str, ...] = Field(default_factory=tuple)
    steps: tuple[FlowStateStep, ...] = Field(default_factory=tuple)

class OperatorIntakeCommitResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.operator_intake_commit/1"] = "netsec.operator_intake_commit/1"
    plan: OperatorIntakePlan
    engagement: EngagementResponse
    mission_id: str
    conversation_id: str
    ingestion: AssetIngestionResponse | None = None
    flow_state: FlowStateResponse
    event: AgentEvent
    run_initial_discovery_requested: bool = False
    runtime_plan: AgentRuntimePlanResponse | None = None
    graph_execution: EngagementAgentGraphRunResponse | None = None
    agent_worker: dict[str, Any] | None = None
    confirmed_seed_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    graph_start_error: str = ""
    # Committing an engagement does not by itself start anything: the
    # authoritative graph run is triggered by ``run_initial_discovery`` (the
    # console always sends true) or later by the worker pool.  Reporting it
    # explicitly keeps a caller from believing a run is under way when the
    # engagement is only holding UI projection tasks.
    graph_started: bool = False
    graph_start_skipped_reason: str = ""

class OperatorConversationTurn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    turn_id: str
    role: Literal["operator", "agent", "system", "tool"]
    event_type: str
    actor: str
    summary: str
    plan_id: str | None = None
    run_id: str | None = None
    payload_ref: str | None = None
    created_at: datetime

class AgentContextCacheSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cache_key: str
    enabled: bool = True
    source_plan_id: str | None = None
    source_event_id: str | None = None
    source_message_hash: str | None = None
    start_phase_hint: str | None = None
    token_policy: dict[str, Any] = Field(default_factory=dict)
    cache_policy: dict[str, Any] = Field(default_factory=dict)
    reusable_summaries: tuple[str, ...] = Field(default_factory=tuple)
    invalidation_signals: tuple[str, ...] = Field(default_factory=tuple)

class OperatorIntakeHistoryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    latest_plan: OperatorIntakePlan | None = None
    conversation_tail: tuple[OperatorConversationTurn, ...] = Field(default_factory=tuple)
    context_cache: AgentContextCacheSnapshot

class PassiveToolAvailabilityResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tools: tuple[PassiveToolAvailability, ...]

class WebSurfaceToolAvailabilityResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tools: tuple[WebSurfaceToolAvailability, ...]

class SkillSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    version: str
    kind: Literal["plugin", "experience"] = "plugin"
    status: str
    enabled: bool = True
    title: str | None = None
    description: str
    summary: str
    risk: str
    applies_to: dict
    tags: tuple[str, ...] = Field(default_factory=tuple)
    allowed_tools: tuple[str, ...] = Field(default_factory=tuple)
    source: Literal["local_directory", "distilled_experience"] = "local_directory"
    path: str | None = None

class SkillListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skills: tuple[SkillSummary, ...]
    total_skills: int = Field(default=0, ge=0)

class SkillSearchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str
    total: int = Field(default=0, ge=0)
    skills: tuple[SkillSummary, ...] = Field(default_factory=tuple)

class SkillDetailResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skill: SkillSummary
    body: str
    resource_uri: str
    resources: tuple["SkillResourceSummary", ...] = Field(default_factory=tuple)
    metadata: dict[str, Any] = Field(default_factory=dict)

class SkillResourceSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    kind: Literal["reference", "script", "asset", "agent_metadata", "file"]
    mime_type: str
    byte_count: int = Field(ge=0)
    loadable: bool
    resource_uri: str

class SkillResourceContentResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skill_name: str
    resource: SkillResourceSummary
    content: str
    truncated: bool = False

class SkillAvailabilityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    actor_id: str = Field(default="operator", min_length=1, max_length=120)

class SkillAvailabilityResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skill: SkillSummary

class SkillPluginCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
    description: str = Field(min_length=4, max_length=1200)
    body: str = Field(min_length=8, max_length=120000)
    replace_existing: bool = False

class SkillPluginCreateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skill: SkillSummary
    path: str

class AgentSkillCatalogEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    description: str
    kind: Literal["plugin", "experience"]
    version: str
    allowed_tools: tuple[str, ...] = Field(default_factory=tuple)

class AgentForcedSkillContent(AgentSkillCatalogEntry):
    body: str
    resource_uri: str
    resources: tuple[SkillResourceSummary, ...] = Field(default_factory=tuple)

class SkillRecommendationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(default="", max_length=600)
    technologies: tuple[str, ...] = Field(default_factory=tuple)
    services: tuple[str, ...] = Field(default_factory=tuple)
    vulnerability_families: tuple[str, ...] = Field(default_factory=tuple)
    asset_type: str = Field(default="", max_length=80)
    risk_mode: str = Field(default="", max_length=80)
    phase: str = Field(default="", max_length=80)
    max_results: int = Field(default=6, ge=1, le=12)

class SkillRecommendationEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    description: str = ""
    reason: str = ""

class SkillRecommendationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    recommendations: tuple[SkillRecommendationEntry, ...] = Field(default_factory=tuple)
    total_skills: int = Field(default=0, ge=0)
    model: str = ""
    warnings: tuple[str, ...] = Field(default_factory=tuple)

class EngagementSkillSelectionRequest(BaseModel):
    """Persist the complete set of approved Skills attached to an engagement.

    The request replaces the previous selection instead of applying a partial
    toggle so browser refresh, session resume and graph forks all observe the
    same explicit context.
    """

    model_config = ConfigDict(extra="forbid")

    skill_refs: tuple[str, ...] = Field(default_factory=tuple, max_length=32)
    mission_id: str = Field(default="", max_length=180)
    conversation_id: str = Field(default="", max_length=180)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="Operator updated the engagement Skill selection.", max_length=800)

class EngagementSkillSelectionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    mission_id: str = ""
    conversation_id: str = ""
    skill_refs: tuple[str, ...] = Field(default_factory=tuple)
    event: AgentEvent | None = None

class MissionKnowledgeSelectionRequest(BaseModel):
    """Replace the explicit Knowledge sources pinned to one Mission branch."""

    model_config = ConfigDict(extra="forbid")

    knowledge_refs: tuple[str, ...] = Field(default_factory=tuple, max_length=32)
    conversation_id: str = Field(default="", max_length=180)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="Operator updated the Mission Knowledge selection.", max_length=800)

class MissionKnowledgeSelectionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    mission_id: str
    conversation_id: str
    knowledge_refs: tuple[str, ...] = Field(default_factory=tuple)
    event: AgentEvent | None = None

class SkillDraftSummary(SkillSummary):
    ready_for_review: bool = False
    checks: tuple[SkillDistillationCheck, ...] = Field(default_factory=tuple)
    duplicate_candidates: tuple[str, ...] = Field(default_factory=tuple)
    redacted_targets: tuple[str, ...] = Field(default_factory=tuple)
    manifest_path: str | None = None
    qualification_kind: Literal["stage_candidate", "complete_target_experience"] = "stage_candidate"
    qualification_status: Literal["blocked", "eligible"] = "blocked"
    qualification_reasons: tuple[str, ...] = Field(default_factory=tuple)
    covered_asset_count: int = Field(default=0, ge=0)
    target_asset_count: int = Field(default=0, ge=0)
    evidence_lineage_count: int = Field(default=0, ge=0)
    report_lineage_count: int = Field(default=0, ge=0)
    terminal_run_ids: tuple[str, ...] = Field(default_factory=tuple)

class SkillDraftListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    drafts: tuple[SkillDraftSummary, ...]

class SkillDraftDistillationRequest(SkillDistillationRequest):
    pass

class SkillDraftDistillationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    result: SkillDistillationResult
    draft_path: str | None = None
    event: AgentEvent

class SkillDraftApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    notes: str | None = None

class SkillDraftReviewRequest(BaseModel):
    """Operator decision for a distilled Skill, independent of UI task focus."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject"]
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    notes: str | None = Field(default=None, max_length=1200)

class SkillDraftApprovalResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    skill: NetSecSkill
    approved_path: str
    event: AgentEvent

class SkillLifecycleMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skill: NetSecSkill
    path: str

class KnowledgeSourceListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sources: tuple[KnowledgeSource, ...]

class KnowledgeCatalogMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entry: KnowledgeCatalogEntry

class EngagementKnowledgeOnlineSearchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    search: KnowledgeOnlineSearchGatewayResponse
    imported_entries: tuple[KnowledgeCatalogEntry, ...] = Field(default_factory=tuple)
    event: AgentEvent | None = None
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)

class KnowledgeIndexRunListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    index_runs: tuple[KnowledgeIndexRunRecord, ...] = Field(default_factory=tuple)

class AgentContextRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_role: Literal["auto", "supervisor", "web_asset_intelligence", "host_pentest"] = "auto"
    worker_kind: str = Field(default="", max_length=80)
    mission_id: str = Field(default="", max_length=180)
    conversation_id: str = Field(default="", max_length=180)
    graph_run_id: str = Field(default="", max_length=180)
    asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = None
    explicit_goal: str | None = None
    autonomy_mode_override: Literal[
        "bounded_exploration",
        "balanced_verification",
        "lab_expansive",
        "operator_gated",
    ] | None = None
    max_knowledge_hits: int = Field(default=5, ge=1, le=10)
    include_untrusted_knowledge: bool = True
    include_expired_knowledge: bool = False
    forced_skill_names: tuple[str, ...] = Field(default_factory=tuple)
    response_language: ResponseLanguage = "en-US"
    retrieval_guard: dict[str, Any] = Field(default_factory=dict)

class AgentSafetyPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    risk_mode: RiskMode = RiskMode.MANUAL_REVIEW
    allowed_tool_groups: tuple[str, ...] = Field(default_factory=tuple)
    blocked_tool_groups: tuple[str, ...] = Field(default_factory=tuple)
    human_gate_points: tuple[str, ...] = Field(default_factory=tuple)
    evidence_requirements: tuple[str, ...] = Field(default_factory=tuple)
    usage_policy: str

class AgentGuidancePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    autonomy_mode: Literal[
        "bounded_exploration",
        "balanced_verification",
        "lab_expansive",
        "operator_gated",
    ]
    hard_boundaries: tuple[str, ...] = Field(default_factory=tuple)
    soft_constraints: tuple[str, ...] = Field(default_factory=tuple)
    exploration_budget: dict[str, Any] = Field(default_factory=dict)
    allowed_state_transitions: tuple[str, ...] = Field(default_factory=tuple)
    transition_evidence: tuple[str, ...] = Field(default_factory=tuple)
    drift_signals: tuple[str, ...] = Field(default_factory=tuple)
    stall_recovery_actions: tuple[str, ...] = Field(default_factory=tuple)
    stop_conditions: tuple[str, ...] = Field(default_factory=tuple)
    operator_escalation_points: tuple[str, ...] = Field(default_factory=tuple)
    operator_override: Literal[
        "bounded_exploration",
        "balanced_verification",
        "lab_expansive",
        "operator_gated",
    ] | None = None
    rationale: str

class AgentPromptBrief(BaseModel):
    model_config = ConfigDict(extra="forbid")

    system_prompt: str
    task_prompt: str
    response_language: ResponseLanguage = "en-US"
    response_language_instruction: str = ""
    phase_notes: tuple[str, ...] = Field(default_factory=tuple)
    recommended_actions: tuple[str, ...] = Field(default_factory=tuple)
    citations: tuple[KnowledgeSearchHit, ...] = Field(default_factory=tuple)

class AgentContextResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_context/1"] = "netsec.agent_context/1"
    engagement_id: str
    mission_id: str = ""
    conversation_id: str = ""
    graph_run_id: str = ""
    agent_role: Literal["supervisor", "web_asset_intelligence", "host_pentest"]
    current_phase: str
    requested_goal: str | None = None
    scope_snapshot: ScopePolicySnapshot
    target_asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    target_assets: tuple[Asset, ...] = Field(default_factory=tuple)
    host_run: HostRunRecord | None = None
    flow_state: FlowStateResponse
    web_assessment: WebAssessmentResponse
    operator_intake: OperatorIntakePlan | None = None
    conversation_tail: tuple[OperatorConversationTurn, ...] = Field(default_factory=tuple)
    context_cache: AgentContextCacheSnapshot
    conversation_memory: ConversationMemorySnapshot
    model_provider: RoleModelProviderStatus | None = None
    context_plan: AgentContextPackPlan
    framework_context_assembly: AgentContextAssemblyOutput | None = None
    runtime_context: AgentRuntimeContext
    tool_catalog: AgentToolCapabilityCatalog
    tool_result_envelopes: tuple[ToolResultEnvelope, ...] = Field(default_factory=tuple)
    available_skill_catalog: tuple[AgentSkillCatalogEntry, ...] = Field(default_factory=tuple)
    skill_catalog_total: int = Field(default=0, ge=0)
    forced_skill_contents: tuple[AgentForcedSkillContent, ...] = Field(default_factory=tuple)
    knowledge_query: KnowledgeQuery
    knowledge_hits: tuple[KnowledgeSearchHit, ...] = Field(default_factory=tuple)
    safety_policy: AgentSafetyPolicy
    guidance_policy: AgentGuidancePolicy
    prompt_brief: AgentPromptBrief
    context_fingerprint: str

class AgentProposalEvaluationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_role: Literal["auto", "supervisor", "web_asset_intelligence", "host_pentest"] = "auto"
    asset_ids: tuple[str, ...] = Field(default_factory=tuple)
    host_run_id: str | None = None
    autonomy_mode_override: Literal[
        "bounded_exploration",
        "balanced_verification",
        "lab_expansive",
        "operator_gated",
    ] | None = None
    description: str = Field(default="", max_length=2000)
    tool_group: str = Field(default="", max_length=120)
    tool_name: str | None = Field(default=None, max_length=160)
    target_asset_id: str | None = Field(default=None, max_length=160)
    target_value: str | None = Field(default=None, max_length=320)
    intended_transition: str | None = Field(default=None, max_length=240)
    risk_tags: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    requires_target_facing_execution: bool = True
    uses_credentials: bool = False
    may_create_impact: bool = False
    scope_expansion_requested: bool = False
    claim_level: Literal[
        "none",
        "candidate",
        "attempted",
        "vulnerability",
        "rce",
        "command_primitive",
        "l4",
        "l5",
    ] = "none"

class AgentProposalEvaluationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_proposal_evaluation/1"] = "netsec.agent_proposal_evaluation/1"
    engagement_id: str
    agent_context_fingerprint: str
    agent_role: Literal["supervisor", "web_asset_intelligence", "host_pentest"]
    autonomy_mode: str
    risk_mode: RiskMode
    resolved_tool: AgentToolCapability | None = None
    decision: Literal["allow", "allow_with_cautions", "needs_evidence", "needs_user_gate", "drift_repair", "block"]
    action_cue: Literal["continue", "continue_carefully", "collect_evidence", "ask_operator", "repair_plan", "stop"]
    reasons: tuple[str, ...] = Field(default_factory=tuple)
    matched_hard_boundaries: tuple[str, ...] = Field(default_factory=tuple)
    matched_drift_signals: tuple[str, ...] = Field(default_factory=tuple)
    required_evidence: tuple[str, ...] = Field(default_factory=tuple)
    required_operator_escalations: tuple[str, ...] = Field(default_factory=tuple)
    recommended_repair_actions: tuple[str, ...] = Field(default_factory=tuple)
    allowed_tool_groups: tuple[str, ...] = Field(default_factory=tuple)
    blocked_tool_groups: tuple[str, ...] = Field(default_factory=tuple)
    exploration_budget: dict[str, Any] = Field(default_factory=dict)
    prompt_hint: str

class ActionRequestProposalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    gate_type: Literal["asset_approval", "target_selection", "scope_amendment"]
    asset_ids: tuple[str, ...] = Field(min_length=1)
    scope_roots: tuple[str, ...] = Field(default_factory=tuple)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="", max_length=1200)
    title: str | None = Field(default=None, max_length=240)
    proposed_action: str | None = Field(default=None, max_length=4000)
    risk_mode: RiskMode | None = None
    skill_refs: tuple[str, ...] = Field(default_factory=tuple)
    model_overrides: ModelProviderOverrides = Field(default_factory=ModelProviderOverrides)
    prepare_host_runs: bool = False
    finding_ids: tuple[str, ...] = Field(
        default_factory=tuple,
        description=(
            "Optional focused deep-test filter for target_selection proposals: only these candidate findings "
            "become handoff hypotheses."
        ),
    )
    max_steps: int | None = Field(default=None, ge=1, le=256)

class ActionRequestProposalResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    action_request: ActionRequest
    event: AgentEvent
    existing: bool = False

class ConversationMemoryMergeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_memory_ids: tuple[str, ...] = Field(min_length=1, max_length=24)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="", max_length=800)

class ConversationMemoryCorrectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    corrected_summary: str = Field(min_length=1, max_length=1200)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="", max_length=800)

class HandoffPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_ids: tuple[str, ...] = Field(min_length=1)
    actor_id: str = Field(default="operator", min_length=1)
    reason: str | None = None
    auto_start_stage2: bool | None = Field(
        default=None,
        description=(
            "Explicitly start Stage 2 after preparing Host Missions.  When omitted the risk mode decides: "
            "open_mode auto-starts; safe_mode/manual_review keep the human runtime-start gate."
        ),
    )
    finding_ids: tuple[str, ...] = Field(
        default_factory=tuple,
        description=(
            "Optional focused deep-test filter: only these candidate findings become handoff hypotheses. "
            "When set, each finding must belong to one of the selected assets."
        ),
    )
    risk_mode: RiskMode | None = None
    skill_refs: tuple[str, ...] = Field(default_factory=tuple)
    model_overrides: ModelProviderOverrides = Field(default_factory=ModelProviderOverrides)
    max_steps: int | None = Field(
        default=None,
        ge=1,
        le=256,
        description=(
            "Optional Agent planning/execution budget hint for the handoff. "
            "The V2 Host runtime uses LangGraph nodes instead of CLI command construction."
        ),
    )

class PassiveDiscoveryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile: PassiveDiscoveryProfile = Field(default_factory=PassiveDiscoveryProfile)
    ingest_candidates: bool = False
    actor_id: str = Field(default="web_asset_agent", min_length=1)

class PassiveDiscoveryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    run: PassiveDiscoveryRunResult
    ingestion: AssetIngestionResponse | None = None
    event: AgentEvent

class WebSurfaceProbeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_ids: tuple[str, ...] = Field(min_length=1)
    profile: WebSurfaceProbeProfile = Field(default_factory=WebSurfaceProbeProfile)
    actor_id: str = Field(default="web_asset_agent", min_length=1)

class WebSurfaceProbeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    run: WebSurfaceProbeRunResult
    web_surface: WebSurface
    relations: tuple[AssetRelation, ...]
    event: AgentEvent

class HandoffPreviewResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    target_selection: TargetSelectionResponse
    package: AssetAssessmentPackage
    handoffs: tuple[PentestHandoff, ...]
    execution_plans: tuple["HostExecutionPlan", ...]
    model_provider: RoleModelProviderStatus
    event: AgentEvent

class HostRunPrepareResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    target_selection: TargetSelectionResponse
    package: AssetAssessmentPackage
    handoffs: tuple[PentestHandoff, ...]
    execution_plans: tuple["HostExecutionPlan", ...]
    model_provider: RoleModelProviderStatus
    host_runs: tuple[HostRunRecord, ...]
    event: AgentEvent

class HostStageNodeRuntimeTaskSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.host_stage_node_task/1"] = "netsec.host_stage_node_task/1"
    node_id: str
    node_title: str = ""
    task_id: str
    mission_id: str = ""
    conversation_id: str = ""
    graph_run_id: str = ""
    parent_mission_id: str = ""
    status: str
    phase: str
    priority: int = 0
    depends_on_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    next_action: str = ""
    requires_human_gate: bool = False
    host_stage_reopen_reason: str = ""
    context_fingerprint: str = ""
    agent_execution_envelope_id: str = ""
    reasoning_patterns: tuple[str, ...] = Field(default_factory=tuple)
    tool_intent_count: int = Field(default=0, ge=0)
    resource_read_intent_count: int = Field(default=0, ge=0)

class HostStageFrameworkStateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.host_stage_framework_state/1"] = "netsec.host_stage_framework_state/1"
    engagement_id: str
    run_id: str
    state: HostPentestStageState
    graph: AgentGraphSpec
    node_tasks: tuple[HostStageNodeRuntimeTaskSummary, ...] = Field(default_factory=tuple)
    recovery: HostRunRecoveryResponse
    source_event_ids: tuple[str, ...] = Field(default_factory=tuple)
    source_sha256: str = ""
    metrics: dict[str, int | float | str | bool] = Field(default_factory=dict)
    warnings: tuple[str, ...] = Field(default_factory=tuple)

class HostStageMaterializeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    include_completed: bool = False
    include_terminal_nodes: bool = True
    reason: str = Field(default="materialize Host stage LangGraph runtime tasks", max_length=800)

class HostStageMaterializeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.host_stage_materialization/1"] = "netsec.host_stage_materialization/1"
    engagement_id: str
    run_id: str
    state: HostStageFrameworkStateResponse
    created_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    reused_task_ids: tuple[str, ...] = Field(default_factory=tuple)
    events: tuple[AgentEvent, ...] = Field(default_factory=tuple)
    agent_context_file: str = ""
    host_stage_context_file: str = ""
    agent_context_fingerprint: str = ""
    snapshot: AgentRuntimeSnapshot
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)

class HostStageRunAgentSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="embedded_agent_worker", min_length=1, max_length=120)
    reason: str = Field(
        default="sync ready Host run agent before claim",
        max_length=800,
    )

class HostStageRunAgentSyncResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.host_stage_run_agent_sync/1"] = (
        "netsec.host_stage_run_agent_sync/1"
    )
    engagement_id: str
    run_id: str
    status: Literal["synced", "no_change"]
    task_updated: bool = False
    event_id: str = ""


class HostStageRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    max_nodes: int = Field(default=6, ge=1, le=20)
    require_langgraph: bool = False
    start_node: str = Field(default="auto", max_length=120)
    node_recovery: bool = False
    include_completed: bool = False
    include_terminal_nodes: bool = True
    approved_gate_ids: tuple[str, ...] = Field(default_factory=tuple)
    resume_from_checkpoint_id: str = Field(default="", max_length=180)
    resume_payload: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="run Host Pentest LangGraph stage coordinator", max_length=800)

class HostStageNodeExecutionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.host_stage_node_execution/1"] = "netsec.host_stage_node_execution/1"
    node_id: str
    node_title: str = ""
    task_id: str = ""
    status: str
    summary: str
    next_action: str = ""
    blockers: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    artifact_refs: tuple[str, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | float | str | bool] = Field(default_factory=dict)
    event_ids: tuple[str, ...] = Field(default_factory=tuple)
    agent_execution_envelope_id: str = ""
    observation_feedback_id: str = ""
    reasoning_patterns: tuple[str, ...] = Field(default_factory=tuple)
    tool_intent_count: int = Field(default=0, ge=0)
    resource_read_intent_count: int = Field(default=0, ge=0)
    reflection_required: bool = False
    judge_required: bool = False

class HostStageRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.host_stage_run/1"] = "netsec.host_stage_run/1"
    engagement_id: str
    run_id: str
    backend: Literal["langgraph", "dependency_missing", "failed"]
    status: Literal["completed", "interrupted", "waiting_worker", "blocked", "failed"]
    graph_thread_id: str = ""
    checkpoint_id: str = ""
    execution_core: dict[str, Any] = Field(default_factory=dict)
    materialization: HostStageMaterializeResponse
    node_executions: tuple[HostStageNodeExecutionRecord, ...] = Field(default_factory=tuple)
    state: HostStageFrameworkStateResponse
    snapshot: AgentRuntimeSnapshot
    events: tuple[AgentEvent, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | float | str | bool] = Field(default_factory=dict)
    notes: tuple[str, ...] = Field(default_factory=tuple)

class HostRunListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_runs: tuple[HostRunRecord, ...]

class HostRunStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)

class HostRunStartResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    host_run: HostRunRecord

class HostRunCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    reason: str = Field(default="operator cancelled Host run", max_length=800)
    terminate_process: bool = True


class ObligationGapRequest(BaseModel):
    """The platform's own named gap on an obligation nobody could settle.

    Only the two unsettled statuses are allowed: whether a class is *present* is the
    model's and the judge's call, and a platform that could write ``accepted`` would be
    the platform authoring findings.  This is the door for "the run stopped and nobody
    decided this, because of X" -- not a second way to conclude anything.
    """

    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    #: The obligation the gap belongs to.  It travels in the body rather than the path on
    #: purpose: an obligation id is ``obligation:web:endpoint:http://host/path::::class``,
    #: and a path segment carrying an encoded ``/`` is a routing argument nobody needs to
    #: have (this module's neighbours already document a greedy-match bug of that family).
    obligation_id: str = Field(min_length=1, max_length=400)
    status: Literal["not_attempted", "inconclusive"] = "not_attempted"
    reason: str = Field(min_length=1, max_length=800)
    missing: list[str] = Field(default_factory=list, max_length=32)

class HostRunCancelResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    host_run: HostRunRecord

class HostRunResumeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1)
    checkpoint: str | None = None

class HostRunResumeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    host_run: HostRunRecord
    recovery: HostRunRecoveryResponse

class HostRunEvidenceSyncListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    run_id: str | None = None
    syncs: tuple[HostRunEvidenceSyncRecord, ...] = Field(default_factory=tuple)
    latest_sync: HostRunEvidenceSyncRecord | None = None
    metrics: dict[str, int | float | bool | str] = Field(default_factory=dict)

class HostRunRecoveryApiResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    recovery: HostRunRecoveryResponse

class ModelProviderStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_provider: ModelProviderStatus
    role_profiles: tuple[RoleModelProviderStatus, ...] = Field(default_factory=tuple)

class ModelProviderUpdateRequest(ModelProviderUpdate):
    pass

class ModelRoleProfileUpdateRequest(ModelRoleProfileUpdate):
    pass

class ModelRoleProfileStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_provider: ModelProviderStatus
    role_profile: RoleModelProviderStatus
    role_profiles: tuple[RoleModelProviderStatus, ...] = Field(default_factory=tuple)

@dataclass(frozen=True)
class Stage2HandoffBuild:
    target_selection: TargetSelectionResponse
    package: AssetAssessmentPackage
    handoffs: tuple[PentestHandoff, ...]
    execution_plans: tuple["HostExecutionPlan", ...]
    model_provider: RoleModelProviderStatus

class HostExecutionPlan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.host_execution_plan/1"] = "netsec.host_execution_plan/1"
    run_id: str
    mission_id: str
    execution_backend: Literal["langgraph_agent_worker"] = "langgraph_agent_worker"
    graph_entrypoint: str = "host_context_bootstrap"
    target: TargetBinding
    risk_mode: RiskMode
    tool_runtime: Literal["native_with_optional_external_mcp"] = "native_with_optional_external_mcp"
    context_strategy: Literal["knowledge_skill_memory_envelope"] = "knowledge_skill_memory_envelope"
    model_provider: str
    model: str

HOST_AGENT_INTEGRATION_ENV_KEYS = (
    "NETSEC_MSF_ADAPTER",
    "NETSEC_MSF_AUTO_START",
    "MSF_RPC_HOST",
    "MSF_RPC_PORT",
    "MSF_RPC_SSL",
    "MSF_RPC_URI",
    "MSF_RPC_USER",
    "MSF_RPC_PASS",
    "MSF_RPC_TIMEOUT",
    "MSF_WORKSPACE",
    "NETSEC_NETWORK_CONTEXT_MODE",
    "NETSEC_HTML_SEARCH_URL",
    "NETSEC_NETWORK_CONTEXT_IMPORT_TO_KNOWLEDGE",
    "NETSEC_NETWORK_CONTEXT_UNTRUSTED_BY_DEFAULT",
    "NETSEC_NETWORK_CONTEXT_TTL_SECONDS",
)

_SUBAGENT_AGENT_ROLES = frozenset(
    {
        "supervisor",
        "web_asset_intelligence",
        "host_pentest",
        "knowledge",
        "skill_distiller",
        "skill_reviewer",
        "evidence_judge",
        "subagent",
    }
)

_SUBAGENT_WORKER_KINDS = frozenset(
    {
        "supervisor",
        "passive_recon",
        "dns_ownership",
        "web_surface",
        "technology_waf",
        "attack_correlator",
        "safe_validation",
        "host_handoff",
        "host_pentest",
        "knowledge_retriever",
        "skill_loader",
        "skill_distiller",
        "skill_reviewer",
        "evidence_judge",
        "subagent",
    }
)

_SUBAGENT_PROFILE_REGISTRY: SubagentProfileRegistry | None = None

class ReportConfigUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    language: Literal["zh-CN", "en-US"]

class _AppScopedViewCache:
    """TTL cache owned by one app instance.

    Module-level caches leak responses between independently constructed app
    instances (unit tests, embedded daemons, multi-worker deployments).  Each
    ``create_app`` gets its own instance so a cache hit is always scoped to
    the same store/model stack it was built from.
    """

    __slots__ = (
        "_max_age_seconds",
        "_single",
        "_keyed",
        "_lock",
        "_refresh_lock",
        "_refreshing",
        "_build_events",
    )

    def __init__(self, max_age_seconds: float) -> None:
        self._max_age_seconds = max_age_seconds
        self._single: tuple[float, Any] | None = None
        self._keyed: dict[str, tuple[float, Any]] = {}
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._refreshing: set[str] = set()
        self._build_events: dict[str, threading.Event] = {}

    def get_single(self, version: int) -> Any | None:
        with self._lock:
            cached = self._single
            if (
                cached is not None
                and cached[0] == version
                and time.monotonic() - cached[2] <= self._max_age_seconds
            ):
                return cached[1]
            self._single = None
            return None

    def set_single(self, value: Any, version: int) -> None:
        with self._lock:
            self._single = (version, value, time.monotonic())

    def get(self, key: str) -> Any | None:
        with self._lock:
            cached = self._keyed.get(key)
            if cached is not None and time.monotonic() - cached[0] <= self._max_age_seconds:
                return cached[1]
            return None

    def get_with_freshness(self, key: str) -> tuple[Any | None, bool]:
        """``(value, fresh)``; an expired value comes back as ``(value, False)``.

        The expired entry is *kept*: dropping it here is what made every cache expiry pay a
        full rebuild inside the request.  Measured on the live console (2026-09-21): the three
        list projections take 15-18s to rebuild across 27 engagements, and their TTLs are
        10-15s -- so the console stalled on a rebuild almost every time a page opened.
        """

        with self._lock:
            cached = self._keyed.get(key)
            if cached is None:
                return None, False
            fresh = time.monotonic() - cached[0] <= self._max_age_seconds
            return cached[1], fresh

    def serve(self, key: str, build: Any) -> Any:
        """Return the cached view; refresh it behind the request when it has gone stale.

        A stale view is served immediately and one background refresh is started for that key.
        The first-ever build is single-flight: startup warm-up and a live request share one
        build instead of each replaying the same expensive projection.
        """
        value, fresh = self.get_with_freshness(key)
        if value is not None:
            if fresh:
                return value
            self._refresh_in_background(key, build)
            return value

        owns_build = False
        with self._refresh_lock:
            value, fresh = self.get_with_freshness(key)
            if value is not None:
                owns_build = False
                build_event = None
            else:
                build_event = self._build_events.get(key)
                if build_event is None:
                    build_event = threading.Event()
                    self._build_events[key] = build_event
                    owns_build = True
        if value is not None:
            if fresh:
                return value
            self._refresh_in_background(key, build)
            return value
        if not owns_build:
            build_event.wait()
            value, _fresh = self.get_with_freshness(key)
            if value is not None:
                return value

        try:
            built = build()
            self.set(key, built)
            return built
        finally:
            with self._refresh_lock:
                if self._build_events.get(key) is build_event:
                    self._build_events.pop(key, None)
            build_event.set()

    def _refresh_in_background(self, key: str, build: Any) -> None:
        with self._refresh_lock:
            if key in self._refreshing:
                return
            self._refreshing.add(key)

        def _run() -> None:
            try:
                self.set(key, build())
            except Exception as exc:  # noqa: BLE001 - a failed refresh keeps the stale value
                print(f"[view-cache] refresh {key[:40]}: {type(exc).__name__}: {exc}", flush=True)
            finally:
                with self._refresh_lock:
                    self._refreshing.discard(key)

        threading.Thread(target=_run, name=f"view-refresh:{key[:24]}", daemon=True).start()

    def set(self, key: str, value: Any, *, prune_to: int = 32) -> None:
        with self._lock:
            self._keyed[key] = (time.monotonic(), value)
            if len(self._keyed) > 64:
                for stale in list(self._keyed)[:prune_to]:
                    self._keyed.pop(stale, None)

    def mark_stale(self) -> None:
        """Keep the current value, but make the next read refresh in background.

        A projection becoming stale is not a product mutation. Clearing the
        entry here turns a cheap stale-while-revalidate read back into a full
        synchronous rebuild, which is exactly the page stall this cache exists
        to prevent.
        """

        with self._lock:
            if self._single is not None:
                self._single = (self._single[0], self._single[1], 0.0)
            self._keyed = {key: (0.0, value) for key, (_, value) in self._keyed.items()}

    def invalidate(self) -> None:
        with self._lock:
            self._single = None
            self._keyed.clear()
