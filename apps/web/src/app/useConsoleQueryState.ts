import { useQuery } from "@tanstack/react-query";

import { api } from "../api";
import { netsecQueryKeys } from "../product/query-keys";
import type {
  AgentActionCandidateListResponse,
  ActionRequest,
  AgentConversationListResponse,
  AgentFrameworkOverviewResponse,
  AgentRuntimeDispatchJobListResponse,
  AgentRuntimeSnapshot,
  AgentRuntimeWorkerPoolRunnerListResponse,
  AgentRuntimeWorkerPoolStatusResponse,
  Asset,
  AssetGraphResponse,
  ConformanceReportResponse,
  ConversationMemorySnapshot,
  EngagementAgentFrameworkStateResponse,
  EngagementAgentGraphRunHistoryResponse,
  EngagementSkillSelectionResponse,
  EngagementSummary,
  EventListResponse,
  EvidenceReference,
  FlowStateResponse,
  HealthStatus,
  HostRunEvidenceSyncListResponse,
  HostRunRecord,
  KnowledgeCatalogEntry,
  KnowledgeIndexRunListResponse,
  MCPConnectorConfigResponse,
  ActionRequestListResponse,
  ConversationTimelineResponse,
  MissionDetailResponse,
  MissionKnowledgeSelectionResponse,
  MissionListResponse,
  ModelProviderCapabilityCatalog,
  ModelProviderStatusResponse,
  OperatorIntakeHistoryResponse,
  QuotaStateResponse,
  ReadinessResponse,
  ReportResponse,
  SkillDraftSummary,
  SkillSummary,
  SystemStatus,
  ToolAvailability,
  WebAssessmentResponse,
} from "../types";

const EMPTY_QUERY_LIST = Object.freeze([]) as unknown as never[];

export function useConsoleQueryState({
  currentEngagementId,
  selectedMissionId,
  selectedConversationId,
  responseLanguage,
}: {
  currentEngagementId: string;
  selectedMissionId: string;
  selectedConversationId: string;
  responseLanguage: string;
}) {
  const global = netsecQueryKeys.global;
  const engagement = netsecQueryKeys.engagement;
  const mission = netsecQueryKeys.mission;
  const conversation = netsecQueryKeys.conversation;
  const hasEngagement = Boolean(currentEngagementId);
  const hasMission = Boolean(selectedMissionId);
  const hasConversation = Boolean(selectedConversationId);

  const health = useSafeQuery(global.health, () => api.health() as Promise<HealthStatus>);
  const systemStatus = useSafeQuery(global.systemStatus, () => api.systemStatus() as Promise<SystemStatus>);
  const modelProvider = useSafeQuery(global.modelProvider, () => api.modelProvider() as Promise<ModelProviderStatusResponse>);
  const modelCapabilities = useSafeQuery(global.modelCapabilities, () => api.modelProviderCapabilities() as Promise<ModelProviderCapabilityCatalog>);
  const mcpConnectors = useSafeQuery(global.mcpConnectors, () => api.mcpConnectors() as Promise<MCPConnectorConfigResponse>);
  const agentFramework = useSafeQuery(global.agentFramework, () => api.agentFramework() as Promise<AgentFrameworkOverviewResponse>);
  const engagements = useSafeQuery(global.engagements, () => api.listEngagements() as Promise<{ engagements: EngagementSummary[] }>);
  const missions = useSafeQuery(global.missions, () => api.missions() as Promise<MissionListResponse>);
  const conversations = useSafeQuery(global.conversations, () => api.agentConversations() as Promise<AgentConversationListResponse>);
  const passiveTools = useSafeQuery(global.passiveTools, () => api.passiveDiscoveryTools() as Promise<{ tools: ToolAvailability[] }>);
  const webTools = useSafeQuery(global.webTools, () => api.webSurfaceTools() as Promise<{ tools: ToolAvailability[] }>);
  const knowledgeCatalog = useSafeQuery(global.knowledgeCatalog, () => api.knowledgeCatalog() as Promise<{ entries: KnowledgeCatalogEntry[] }>);
  const knowledgeIndexRuns = useSafeQuery(global.knowledgeIndexRuns, () => api.knowledgeIndexRuns() as Promise<KnowledgeIndexRunListResponse>);
  // Packages can be copied into skills/<name>/ while the console stays open.
  // The control plane scans the catalog per request; this focused React Query
  // poll makes that discovery visible without a restart or manual refresh.
  const approvedSkills = useSafeQuery(
    global.skills,
    () => api.skills() as Promise<{ skills: SkillSummary[] }>,
    true,
    { refetchInterval: 5_000, refetchOnWindowFocus: true },
  );
  const skillDrafts = useSafeQuery(global.skillDrafts, () => api.skillDrafts() as Promise<{ drafts: SkillDraftSummary[] }>);
  const missionDetail = useSafeQuery(
    mission.detail(selectedMissionId),
    () => api.missionDetail(selectedMissionId) as Promise<MissionDetailResponse>,
    hasMission,
  );
  const conversationTimeline = useSafeQuery(
    conversation.timeline(selectedConversationId),
    () => api.conversationTimeline(selectedConversationId) as Promise<ConversationTimelineResponse>,
    hasConversation,
  );
  const actionRequests = useSafeQuery(
    conversation.actionRequests(selectedConversationId),
    () => api.conversationActionRequests(selectedConversationId) as Promise<ActionRequestListResponse>,
    hasConversation,
  );
  const missionReport = useSafeQuery(
    mission.report(selectedMissionId, selectedConversationId, responseLanguage),
    () =>
      api.missionReport(selectedMissionId, {
        language: responseLanguage,
        conversationId: selectedConversationId,
      }) as Promise<ReportResponse>,
    hasMission && hasConversation,
  );
  const missionSkillSelection = useSafeQuery(
    mission.skillSelection(selectedMissionId, selectedConversationId),
    () =>
      api.missionSkillSelection(selectedMissionId, {
        conversationId: selectedConversationId,
      }) as Promise<EngagementSkillSelectionResponse>,
    hasMission,
  );
  const missionKnowledgeSelection = useSafeQuery(
    mission.knowledgeSelection(selectedMissionId, selectedConversationId),
    () =>
      api.missionKnowledgeSelection(selectedMissionId, {
        conversationId: selectedConversationId,
      }) as Promise<MissionKnowledgeSelectionResponse>,
    hasMission,
  );

  const assets = useSafeQuery(
    engagement.assets(currentEngagementId),
    () => api.listAssets(currentEngagementId) as Promise<{ assets: Asset[] }>,
    hasEngagement,
  );
  const flow = useSafeQuery(
    engagement.flow(currentEngagementId),
    () => api.flowState(currentEngagementId) as Promise<FlowStateResponse>,
    hasEngagement,
  );
  const webAssessment = useSafeQuery(
    engagement.webAssessment(currentEngagementId),
    () => api.webAssessment(currentEngagementId) as Promise<WebAssessmentResponse>,
    hasEngagement,
  );
  const assetGraph = useSafeQuery(
    engagement.assetGraph(currentEngagementId),
    () => api.assetGraph(currentEngagementId) as Promise<AssetGraphResponse>,
    hasEngagement,
  );
  const evidence = useSafeQuery(
    engagement.evidence(currentEngagementId),
    () => api.evidence(currentEngagementId) as Promise<{ evidence_refs: EvidenceReference[] }>,
    hasEngagement,
  );
  const frameworkState = useSafeQuery(
    engagement.frameworkState(currentEngagementId),
    () => api.engagementAgentFrameworkState(currentEngagementId) as Promise<EngagementAgentFrameworkStateResponse>,
    hasEngagement,
  );
  const frameworkRuns = useSafeQuery(
    engagement.frameworkRuns(currentEngagementId),
    () => api.engagementAgentFrameworkRuns(currentEngagementId) as Promise<EngagementAgentGraphRunHistoryResponse>,
    hasEngagement,
  );
  const readiness = useSafeQuery(
    engagement.readiness(currentEngagementId),
    () => api.readiness(currentEngagementId) as Promise<ReadinessResponse>,
    hasEngagement,
  );
  const runtime = useSafeQuery(
    engagement.runtime(currentEngagementId),
    () => api.agentRuntime(currentEngagementId) as Promise<AgentRuntimeSnapshot>,
    hasEngagement,
  );
  const runtimeDispatchJobs = useSafeQuery(
    engagement.runtimeDispatchJobs(currentEngagementId),
    () => api.agentRuntimeDispatchJobs(currentEngagementId) as Promise<AgentRuntimeDispatchJobListResponse>,
    hasEngagement,
  );
  const workerPool = useSafeQuery(
    engagement.runtimeWorkerPool(currentEngagementId),
    () => api.agentRuntimeWorkerPool(currentEngagementId) as Promise<AgentRuntimeWorkerPoolStatusResponse>,
    hasEngagement,
  );
  const workerPoolRunners = useSafeQuery(
    engagement.runtimeWorkerPoolRunners(currentEngagementId),
    () => api.agentRuntimeWorkerPoolRunners(currentEngagementId) as Promise<AgentRuntimeWorkerPoolRunnerListResponse>,
    hasEngagement,
  );
  const memory = useSafeQuery(
    engagement.conversationMemory(currentEngagementId),
    () => api.conversationMemory(currentEngagementId) as Promise<ConversationMemorySnapshot>,
    hasEngagement,
  );
  const conformance = useSafeQuery(
    engagement.conformance(currentEngagementId),
    () => api.conformance(currentEngagementId) as Promise<ConformanceReportResponse>,
    hasEngagement,
  );
  const hostEvidenceSyncs = useSafeQuery(
    engagement.hostEvidenceSyncs(currentEngagementId),
    () => api.hostEvidenceSyncs(currentEngagementId) as Promise<HostRunEvidenceSyncListResponse>,
    hasEngagement,
  );
  const hostRuns = useSafeQuery(
    engagement.hostRuns(currentEngagementId),
    () => api.hostRuns(currentEngagementId) as Promise<{ host_runs: HostRunRecord[] }>,
    hasEngagement,
  );
  const events = useSafeQuery(
    engagement.events(currentEngagementId),
    () => api.events(currentEngagementId) as Promise<EventListResponse>,
    hasEngagement,
  );
  const agentActions = useSafeQuery(
    engagement.agentActions(currentEngagementId),
    () => api.agentActions(currentEngagementId) as Promise<AgentActionCandidateListResponse>,
    hasEngagement,
  );
  const report = useSafeQuery(
    engagement.report(currentEngagementId, responseLanguage),
    () => api.report(currentEngagementId, { language: responseLanguage }) as Promise<ReportResponse>,
    hasEngagement,
  );
  const operatorIntake = useSafeQuery(
    engagement.operatorIntake(currentEngagementId),
    () => api.operatorIntakeHistory(currentEngagementId) as Promise<OperatorIntakeHistoryResponse>,
    hasEngagement,
  );
  const quotas = useSafeQuery(
    engagement.quotas(currentEngagementId),
    () => api.quotas(currentEngagementId) as Promise<QuotaStateResponse>,
    hasEngagement,
  );
  const engagementConversations = useSafeQuery(
    engagement.conversations(currentEngagementId),
    () => api.engagementAgentConversations(currentEngagementId) as Promise<AgentConversationListResponse>,
    hasEngagement,
  );
  const engagementMissions = useSafeQuery(
    engagement.missions(currentEngagementId),
    () => api.engagementMissions(currentEngagementId) as Promise<MissionListResponse>,
    hasEngagement,
  );
  const engagementSkillSelection = useSafeQuery(
    engagement.skillSelection(currentEngagementId),
    () => api.engagementSkillSelection(currentEngagementId) as Promise<EngagementSkillSelectionResponse>,
    hasEngagement,
  );
  const mergedConversations = mergeEngagementRows(
    pickList(engagementConversations.data, [], (value) => value?.conversations || []),
    pickList(conversations.data, [], (value) => value?.conversations || []),
    currentEngagementId,
    "conversation_id",
    "updated_at",
  );
  const mergedMissions = mergeEngagementRows(
    pickList(engagementMissions.data, [], (value) => value?.missions || []),
    pickList(missions.data, [], (value) => value?.missions || []),
    currentEngagementId,
    "mission_id",
    "updated_at",
  );
  const engagementSkillRefs = pickList(
    engagementSkillSelection.data,
    [],
    (value) => value?.skill_refs || [],
  );
  const selectedSkillRefs = hasMission
    ? pickList(missionSkillSelection.data, engagementSkillRefs, (value) => value?.skill_refs || [])
    : engagementSkillRefs;
  const resolvedMissionDetail = pickNullable(missionDetail.data, null);
  const resolvedConversationTimeline = pickNullable(conversationTimeline.data, null);

  return {
    health: pickNullable(health.data, null),
    systemStatus: pickNullable(systemStatus.data, null),
    modelProvider: pickNullable(modelProvider.data, null)?.model_provider ?? null,
    roleProfiles: pickList(modelProvider.data, [], (value) => value?.role_profiles || []),
    modelProviderCapabilities: pickNullable(modelCapabilities.data, null),
    mcpConnectorConfig: pickNullable(mcpConnectors.data, null),
    agentFramework: pickNullable(agentFramework.data, null),
    engagements: pickList(engagements.data, [], (value) => value?.engagements || []),
    missions: mergedMissions,
    agentConversations: mergedConversations,
    passiveTools: pickList(passiveTools.data, [], (value) => value?.tools || []),
    webTools: pickList(webTools.data, [], (value) => value?.tools || []),
    knowledgeCatalog: pickList(knowledgeCatalog.data, [], (value) => value?.entries || []),
    knowledgeIndexRuns: pickList(knowledgeIndexRuns.data, [], (value) => value?.index_runs || []),
    approvedSkills: pickList(approvedSkills.data, [], (value) => value?.skills || []),
    skillDrafts: pickList(skillDrafts.data, [], (value) => value?.drafts || []),
    missionDetail: resolvedMissionDetail,
    conversationTimeline: resolvedConversationTimeline,
    actionRequests: resolveActionRequests({
      actionRequests: actionRequests.data,
      timeline: conversationTimeline.data,
      missionDetail: missionDetail.data,
      fallback: [],
    }),
    missionReport: pickNullable(missionReport.data, null),
    selectedSkillRefs,
    selectedKnowledgeRefs: hasMission
      ? pickList(missionKnowledgeSelection.data, [], (value) => value?.knowledge_refs || [])
      : [],
    assets: pickList(assets.data, [], (value) => value?.assets || []),
    flowState: pickNullable(flow.data, null),
    webAssessment: pickNullable(webAssessment.data, null),
    assetGraph: pickNullable(assetGraph.data, null),
    evidenceRefs: pickList(evidence.data, [], (value) => value?.evidence_refs || []),
    agentFrameworkState: pickNullable(frameworkState.data, null),
    agentFrameworkRuns: pickList(frameworkRuns.data, [], (value) => value?.runs || []),
    readiness: pickNullable(readiness.data, null),
    agentRuntime: pickNullable(runtime.data, null),
    runtimeDispatchJobs: pickList(runtimeDispatchJobs.data, [], (value) => value?.jobs || []),
    runtimeWorkerPool: pickNullable(workerPool.data, null),
    runtimeWorkerPoolRunners: pickList(workerPoolRunners.data, [], (value) => value?.runners || []),
    conversationMemory: pickNullable(memory.data, null),
    conformance: pickNullable(conformance.data, null),
    hostEvidenceSyncs: pickList(hostEvidenceSyncs.data, [], (value) => value?.syncs || []),
    hostRuns: pickList(hostRuns.data, [], (value) => value?.host_runs || []),
    events: pickList(events.data, [], (value) => value?.events || []),
    agentActions: pickList(agentActions.data, [], (value) => value?.candidates || []),
    agentActionMetrics: pickNullable(agentActions.data, null)?.metrics || {},
    engagementReport: pickNullable(report.data, null),
    operatorIntakeHistory: pickNullable(operatorIntake.data, null),
    operatorIntakePlan: pickNullable(operatorIntake.data, null)?.latest_plan || null,
    quotaState: pickNullable(quotas.data, null),
  };
}

function useSafeQuery<T>(
  queryKey: readonly unknown[],
  queryFn: () => Promise<T>,
  enabled = true,
  options: { refetchInterval?: number; refetchOnWindowFocus?: boolean } = {},
) {
  return useQuery<T | null>({
    queryKey,
    enabled,
    queryFn,
    ...options,
  });
}

function pickNullable<T>(value: T | null | undefined, fallback: T | null): T | null {
  return value === undefined ? fallback : value;
}

function pickList<TPayload, TItem>(
  value: TPayload | null | undefined,
  fallback: TItem[],
  select: (payload: TPayload | null) => TItem[],
): TItem[] {
  if (value === undefined) return fallback.length ? fallback : (EMPTY_QUERY_LIST as TItem[]);
  const selected = select(value);
  return selected.length ? selected : (EMPTY_QUERY_LIST as TItem[]);
}

function mergeEngagementRows<T extends { engagement_id: string }>(
  engagementRows: T[],
  globalRows: T[],
  engagementId: string,
  idKey: keyof T,
  sortKey: keyof T,
): T[] {
  if (!engagementId) return globalRows;
  const next = new Map<string, T>();
  for (const row of engagementRows) {
    next.set(String(row[idKey]), row);
  }
  for (const row of globalRows) {
    if (row.engagement_id === engagementId) continue;
    next.set(String(row[idKey]), row);
  }
  return [...next.values()].sort(
    (left, right) => new Date(String(right[sortKey] || "")).getTime() - new Date(String(left[sortKey] || "")).getTime(),
  );
}

function resolveActionRequests({
  actionRequests,
  timeline,
  missionDetail,
  fallback,
}: {
  actionRequests: ActionRequestListResponse | null | undefined;
  timeline: ConversationTimelineResponse | null | undefined;
  missionDetail: MissionDetailResponse | null | undefined;
  fallback: ActionRequest[];
}): ActionRequest[] {
  if (actionRequests !== undefined) {
    return actionRequests?.action_requests || [];
  }
  if (timeline !== undefined) {
    return timeline?.action_requests || [];
  }
  if (missionDetail !== undefined) {
    return missionDetail?.action_requests || [];
  }
  return fallback;
}
