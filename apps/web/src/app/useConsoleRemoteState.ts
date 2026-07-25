import { useState } from "react";

import type {
  AgentActionCandidate,
  AgentActionRetryPreviewResponse,
  AgentConversationSummary,
  AgentContextResponse,
  AgentFrameworkOverviewResponse,
  AgentProposalEvaluationResponse,
  AgentRuntimeDispatchJobRecord,
  AgentRuntimeDispatchLoopResponse,
  AgentRuntimeDispatchResponse,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeSnapshot,
  AgentRuntimeTaskExecutionEnvelopeResponse,
  AgentRuntimeWorkerPoolRunnerRecord,
  AgentRuntimeWorkerPoolStatusResponse,
  AgentRuntimeWorkerPoolTickResponse,
  AgentToolCapabilityCatalog,
  AgentToolLoopHistoryResponse,
  Asset,
  AssetGraphResponse,
  ConformanceReportResponse,
  ConversationMemorySnapshot,
  EngagementAgentFrameworkStateResponse,
  EngagementAgentGraphRunHistoryRecord,
  EngagementAgentGraphRunResponse,
  EngagementKnowledgeOnlineSearchResponse,
  EngagementSummary,
  EventListResponse,
  EvidenceReference,
  FlowEvalResponse,
  FlowStateResponse,
  HealthStatus,
  HostRunEvidenceSyncListResponse,
  HostRunEvidenceSyncResponse,
  HostRunRecoveryResponse,
  HostRunRecord,
  HostStageFrameworkStateResponse,
  HostStageMaterializeResponse,
  HostStageRunResponse,
  KnowledgeCatalogEntry,
  KnowledgeIndexRunRecord,
  KnowledgeSearchHit,
  MCPConnectorConfigResponse,
  MCPConnectorProbeResponse,
  MCPExternalToolCallResponse,
  Mission,
  MissionDetailResponse,
  ConversationTimelineResponse,
  ActionRequest,
  ModelProviderCapabilityCatalog,
  ModelProviderCheckResponse,
  ModelProviderStatus,
  OperatorIntakeHistoryResponse,
  OperatorIntakePlan,
  QuotaStateResponse,
  ReadinessResponse,
  ReportResponse,
  RoleModelProviderStatus,
  SkillDiffResponse,
  SkillDraftSummary,
  SkillEvaluationRecord,
  SkillExportResponse,
  SkillRecommendation,
  SkillSummary,
  SkillVersionRecord,
  SystemStatus,
  ToolAvailability,
  ToolResourceReadResponse,
  WebAssessmentResponse,
  WebSurfaceProbeResponse,
  WorkerPoolServicePreflightSummary,
} from "../types";

export function useConsoleRemoteState() {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [systemStatus, setSystemStatus] = useState<SystemStatus | null>(null);
  const [modelProvider, setModelProvider] = useState<ModelProviderStatus | null>(null);
  const [modelProviderCapabilities, setModelProviderCapabilities] = useState<ModelProviderCapabilityCatalog | null>(null);
  const [modelProviderCheck, setModelProviderCheck] = useState<ModelProviderCheckResponse | null>(null);
  const [roleProfiles, setRoleProfiles] = useState<RoleModelProviderStatus[]>([]);
  const [mcpConnectorConfig, setMcpConnectorConfig] = useState<MCPConnectorConfigResponse | null>(null);
  const [operatorIntakePlan, setOperatorIntakePlan] = useState<OperatorIntakePlan | null>(null);
  const [operatorIntakeHistory, setOperatorIntakeHistory] = useState<OperatorIntakeHistoryResponse | null>(null);
  const [quotaState, setQuotaState] = useState<QuotaStateResponse | null>(null);
  const [mcpProbeResult, setMcpProbeResult] = useState<MCPConnectorProbeResponse | null>(null);
  const [mcpToolCallResult, setMcpToolCallResult] = useState<MCPExternalToolCallResponse | null>(null);

  const [assets, setAssets] = useState<Asset[]>([]);
  const [engagements, setEngagements] = useState<EngagementSummary[]>([]);
  const [missions, setMissions] = useState<Mission[]>([]);
  const [missionDetail, setMissionDetail] = useState<MissionDetailResponse | null>(null);
  const [conversationTimeline, setConversationTimeline] = useState<ConversationTimelineResponse | null>(null);
  const [actionRequests, setActionRequests] = useState<ActionRequest[]>([]);
  const [agentConversations, setAgentConversations] = useState<AgentConversationSummary[]>([]);
  const [selectedAssetIds, setSelectedAssetIds] = useState<string[]>([]);
  const [selectedSkillRefs, setSelectedSkillRefs] = useState<string[]>([]);
  const [webAssessment, setWebAssessment] = useState<WebAssessmentResponse | null>(null);
  const [lastWebProbe, setLastWebProbe] = useState<WebSurfaceProbeResponse | null>(null);
  const [assetGraph, setAssetGraph] = useState<AssetGraphResponse | null>(null);
  const [flowState, setFlowState] = useState<FlowStateResponse | null>(null);
  const [flowEval, setFlowEval] = useState<FlowEvalResponse | null>(null);
  const [agentFramework, setAgentFramework] = useState<AgentFrameworkOverviewResponse | null>(null);
  const [agentFrameworkState, setAgentFrameworkState] = useState<EngagementAgentFrameworkStateResponse | null>(null);
  const [agentFrameworkRuns, setAgentFrameworkRuns] = useState<EngagementAgentGraphRunHistoryRecord[]>([]);
  const [lastAgentFrameworkRun, setLastAgentFrameworkRun] = useState<EngagementAgentGraphRunResponse | null>(null);
  const [conformance, setConformance] = useState<ConformanceReportResponse | null>(null);
  const [agentContext, setAgentContext] = useState<AgentContextResponse | null>(null);
  const [agentToolCatalog, setAgentToolCatalog] = useState<AgentToolCapabilityCatalog | null>(null);
  const [resourceReadResult, setResourceReadResult] = useState<ToolResourceReadResponse | null>(null);
  const [agentRuntime, setAgentRuntime] = useState<AgentRuntimeSnapshot | null>(null);
  const [conversationMemory, setConversationMemory] = useState<ConversationMemorySnapshot | null>(null);
  const [lastRuntimeDispatch, setLastRuntimeDispatch] = useState<AgentRuntimeDispatchResponse | null>(null);
  const [lastRuntimeDispatchLoop, setLastRuntimeDispatchLoop] = useState<AgentRuntimeDispatchLoopResponse | null>(null);
  const [runtimeDispatchJobs, setRuntimeDispatchJobs] = useState<AgentRuntimeDispatchJobRecord[]>([]);
  const [runtimeWorkerPool, setRuntimeWorkerPool] = useState<AgentRuntimeWorkerPoolStatusResponse | null>(null);
  const [lastRuntimeWorkerPoolTick, setLastRuntimeWorkerPoolTick] = useState<AgentRuntimeWorkerPoolTickResponse | null>(null);
  const [runtimeWorkerPoolRunners, setRuntimeWorkerPoolRunners] = useState<AgentRuntimeWorkerPoolRunnerRecord[]>([]);
  const [workerPoolServicePreflight, setWorkerPoolServicePreflight] = useState<WorkerPoolServicePreflightSummary | null>(null);
  const [runtimeSessionCockpit, setRuntimeSessionCockpit] = useState<AgentRuntimeSessionCockpitResponse | null>(null);
  const [proposalEvaluation, setProposalEvaluation] = useState<AgentProposalEvaluationResponse | null>(null);
  const [readiness, setReadiness] = useState<ReadinessResponse | null>(null);
  const [evidenceRefs, setEvidenceRefs] = useState<EvidenceReference[]>([]);
  const [hostEvidenceSyncs, setHostEvidenceSyncs] = useState<HostRunEvidenceSyncListResponse["syncs"]>([]);
  const [selectedHostEvidenceSyncDetail, setSelectedHostEvidenceSyncDetail] = useState<HostRunEvidenceSyncResponse | null>(null);
  const [hostRuns, setHostRuns] = useState<HostRunRecord[]>([]);
  const [hostRunRecovery, setHostRunRecovery] = useState<HostRunRecoveryResponse | null>(null);
  const [hostStageState, setHostStageState] = useState<HostStageFrameworkStateResponse | null>(null);
  const [lastHostStageMaterialize, setLastHostStageMaterialize] = useState<HostStageMaterializeResponse | null>(null);
  const [lastHostStageRun, setLastHostStageRun] = useState<HostStageRunResponse | null>(null);
  const [lastRuntimeTaskExecutionEnvelope, setLastRuntimeTaskExecutionEnvelope] = useState<AgentRuntimeTaskExecutionEnvelopeResponse | null>(null);
  const [lastRuntimeTaskToolLoop, setLastRuntimeTaskToolLoop] = useState<AgentToolLoopHistoryResponse | null>(null);
  const [events, setEvents] = useState<EventListResponse["events"]>([]);
  const [agentActions, setAgentActions] = useState<AgentActionCandidate[]>([]);
  const [agentActionMetrics, setAgentActionMetrics] = useState<Record<string, number>>({});
  const [agentActionRetryPreview, setAgentActionRetryPreview] = useState<AgentActionRetryPreviewResponse | null>(null);
  const [missionReport, setMissionReport] = useState<ReportResponse | null>(null);
  const [engagementReport, setEngagementReport] = useState<ReportResponse | null>(null);
  const [knowledgeHits, setKnowledgeHits] = useState<KnowledgeSearchHit[]>([]);
  const [selectedKnowledgeRefs, setSelectedKnowledgeRefs] = useState<string[]>([]);
  const [knowledgeCatalog, setKnowledgeCatalog] = useState<KnowledgeCatalogEntry[]>([]);
  const [knowledgeIndexRuns, setKnowledgeIndexRuns] = useState<KnowledgeIndexRunRecord[]>([]);
  const [lastOnlineSearch, setLastOnlineSearch] = useState<EngagementKnowledgeOnlineSearchResponse | null>(null);
  const [approvedSkills, setApprovedSkills] = useState<SkillSummary[]>([]);
  const [skillRecommendations, setSkillRecommendations] = useState<SkillRecommendation[]>([]);
  const [skillDrafts, setSkillDrafts] = useState<SkillDraftSummary[]>([]);
  const [skillEvaluations, setSkillEvaluations] = useState<SkillEvaluationRecord[]>([]);
  const [lastSkillExport, setLastSkillExport] = useState<SkillExportResponse | null>(null);
  const [skillVersionState, setSkillVersionState] = useState<{
    skillName: string;
    versions: SkillVersionRecord[];
    diff?: SkillDiffResponse | null;
  }>({
    skillName: "",
    versions: [],
    diff: null,
  });
  const [passiveTools, setPassiveTools] = useState<ToolAvailability[]>([]);
  const [webTools, setWebTools] = useState<ToolAvailability[]>([]);

  function resetEngagementWorkspace() {
    setOperatorIntakePlan(null);
    setOperatorIntakeHistory(null);
    setQuotaState(null);
    setAssets([]);
    setMissionDetail(null);
    setConversationTimeline(null);
    setActionRequests([]);
    setSelectedAssetIds([]);
    setSelectedSkillRefs([]);
    setWebAssessment(null);
    setLastWebProbe(null);
    setAssetGraph(null);
    setFlowState(null);
    setFlowEval(null);
    setAgentFrameworkState(null);
    setAgentFrameworkRuns([]);
    setLastAgentFrameworkRun(null);
    setConformance(null);
    setAgentContext(null);
    setAgentToolCatalog(null);
    setResourceReadResult(null);
    setAgentRuntime(null);
    setConversationMemory(null);
    setLastRuntimeDispatch(null);
    setLastRuntimeDispatchLoop(null);
    setRuntimeDispatchJobs([]);
    setRuntimeWorkerPool(null);
    setLastRuntimeWorkerPoolTick(null);
    setRuntimeWorkerPoolRunners([]);
    setWorkerPoolServicePreflight(null);
    setRuntimeSessionCockpit(null);
    setProposalEvaluation(null);
    setReadiness(null);
    setEvidenceRefs([]);
    setHostEvidenceSyncs([]);
    setSelectedHostEvidenceSyncDetail(null);
    setHostRuns([]);
    setHostRunRecovery(null);
    setHostStageState(null);
    setLastHostStageMaterialize(null);
    setLastHostStageRun(null);
    setLastRuntimeTaskExecutionEnvelope(null);
    setLastRuntimeTaskToolLoop(null);
    setEvents([]);
    setAgentActions([]);
    setAgentActionMetrics({});
    setAgentActionRetryPreview(null);
    setMissionReport(null);
    setEngagementReport(null);
    setKnowledgeHits([]);
    setSelectedKnowledgeRefs([]);
    setLastOnlineSearch(null);
    setSkillRecommendations([]);
  }

  return {
    health,
    setHealth,
    systemStatus,
    setSystemStatus,
    modelProvider,
    setModelProvider,
    modelProviderCapabilities,
    setModelProviderCapabilities,
    modelProviderCheck,
    setModelProviderCheck,
    roleProfiles,
    setRoleProfiles,
    mcpConnectorConfig,
    setMcpConnectorConfig,
    operatorIntakePlan,
    setOperatorIntakePlan,
    operatorIntakeHistory,
    setOperatorIntakeHistory,
    quotaState,
    setQuotaState,
    mcpProbeResult,
    setMcpProbeResult,
    mcpToolCallResult,
    setMcpToolCallResult,
    assets,
    setAssets,
    engagements,
    setEngagements,
    missions,
    setMissions,
    missionDetail,
    setMissionDetail,
    conversationTimeline,
    setConversationTimeline,
    actionRequests,
    setActionRequests,
    agentConversations,
    setAgentConversations,
    selectedAssetIds,
    setSelectedAssetIds,
    selectedSkillRefs,
    setSelectedSkillRefs,
    webAssessment,
    setWebAssessment,
    lastWebProbe,
    setLastWebProbe,
    assetGraph,
    setAssetGraph,
    flowState,
    setFlowState,
    flowEval,
    setFlowEval,
    agentFramework,
    setAgentFramework,
    agentFrameworkState,
    setAgentFrameworkState,
    agentFrameworkRuns,
    setAgentFrameworkRuns,
    lastAgentFrameworkRun,
    setLastAgentFrameworkRun,
    conformance,
    setConformance,
    agentContext,
    setAgentContext,
    agentToolCatalog,
    setAgentToolCatalog,
    resourceReadResult,
    setResourceReadResult,
    agentRuntime,
    setAgentRuntime,
    conversationMemory,
    setConversationMemory,
    lastRuntimeDispatch,
    setLastRuntimeDispatch,
    lastRuntimeDispatchLoop,
    setLastRuntimeDispatchLoop,
    runtimeDispatchJobs,
    setRuntimeDispatchJobs,
    runtimeWorkerPool,
    setRuntimeWorkerPool,
    lastRuntimeWorkerPoolTick,
    setLastRuntimeWorkerPoolTick,
    runtimeWorkerPoolRunners,
    setRuntimeWorkerPoolRunners,
    workerPoolServicePreflight,
    setWorkerPoolServicePreflight,
    runtimeSessionCockpit,
    setRuntimeSessionCockpit,
    proposalEvaluation,
    setProposalEvaluation,
    readiness,
    setReadiness,
    evidenceRefs,
    setEvidenceRefs,
    hostEvidenceSyncs,
    setHostEvidenceSyncs,
    selectedHostEvidenceSyncDetail,
    setSelectedHostEvidenceSyncDetail,
    hostRuns,
    setHostRuns,
    hostRunRecovery,
    setHostRunRecovery,
    hostStageState,
    setHostStageState,
    lastHostStageMaterialize,
    setLastHostStageMaterialize,
    lastHostStageRun,
    setLastHostStageRun,
    lastRuntimeTaskExecutionEnvelope,
    setLastRuntimeTaskExecutionEnvelope,
    lastRuntimeTaskToolLoop,
    setLastRuntimeTaskToolLoop,
    events,
    setEvents,
    agentActions,
    setAgentActions,
    agentActionMetrics,
    setAgentActionMetrics,
    agentActionRetryPreview,
    setAgentActionRetryPreview,
    missionReport,
    setMissionReport,
    engagementReport,
    setEngagementReport,
    knowledgeHits,
    setKnowledgeHits,
    selectedKnowledgeRefs,
    setSelectedKnowledgeRefs,
    knowledgeCatalog,
    setKnowledgeCatalog,
    knowledgeIndexRuns,
    setKnowledgeIndexRuns,
    lastOnlineSearch,
    setLastOnlineSearch,
    approvedSkills,
    setApprovedSkills,
    skillRecommendations,
    setSkillRecommendations,
    skillDrafts,
    setSkillDrafts,
    skillEvaluations,
    setSkillEvaluations,
    lastSkillExport,
    setLastSkillExport,
    skillVersionState,
    setSkillVersionState,
    passiveTools,
    setPassiveTools,
    webTools,
    setWebTools,
    resetEngagementWorkspace,
  };
}
