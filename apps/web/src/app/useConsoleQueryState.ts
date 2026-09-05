import { useQuery } from "@tanstack/react-query";

import { api } from "../api";
import { netsecQueryKeys } from "../product/query-keys";
import type { WorkspaceId } from "../product/workspaces";
import type {
  AgentActionCandidateListResponse,
  ActionRequest,
  AgentConversationListResponse,
  AgentRuntimeDispatchJobListResponse,
  AgentRuntimeSnapshot,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeWorkerPoolRunnerListResponse,
  AgentRuntimeWorkerPoolStatusResponse,
  Asset,
  AssetGraphResponse,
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
  activeWorkspace,
  selectedRuntimeSessionId,
  selectedRuntimeSessionTaskId,
}: {
  currentEngagementId: string;
  selectedMissionId: string;
  selectedConversationId: string;
  responseLanguage: string;
  activeWorkspace: WorkspaceId;
  selectedRuntimeSessionId: string;
  selectedRuntimeSessionTaskId: string;
}) {
  const global = netsecQueryKeys.global;
  const engagement = netsecQueryKeys.engagement;
  const mission = netsecQueryKeys.mission;
  const conversation = netsecQueryKeys.conversation;
  const isSettings = activeWorkspace === "settings";
  const isKnowledge = activeWorkspace === "knowledge";
  const isSkills = activeWorkspace === "skills";
  const isAssets = activeWorkspace === "assets";
  const isCockpit = activeWorkspace === "cockpit";
  const isRuntime = activeWorkspace === "runtime";
  const isDeepTest = activeWorkspace === "deeptest";
  const isHost = activeWorkspace === "host";
  const isReports = activeWorkspace === "reports";
  const isScope = activeWorkspace === "scope";
  const needsToolAvailability = isSettings || isAssets;
  const needsKnowledgeCatalog = isSettings || isKnowledge;
  // Invariant: every workspace that renders TaskScopeSwitcher or resolves a
  // selected mission (mission_type) must be able to read the mission catalog.
  // Runtime, DeepTest, Assets, Host and Reports all consume selectedMissionId;
  // if one is missed, that page silently falls back to project-wide data.
  const taskWorkspaces = isRuntime || isDeepTest || isAssets || isHost || isReports;
  const needsGlobalMissionCatalog = taskWorkspaces;
  const needsMissionDetail = isCockpit || taskWorkspaces;
  const needsConversationState = isCockpit || isAssets || isHost || isReports;
  const needsTaskCatalog = isCockpit || taskWorkspaces;

  const health = useSafeQuery(global.health, () => api.health() as Promise<HealthStatus>);
  const systemStatus = useSafeQuery(
    global.systemStatus,
    () => api.systemStatus() as Promise<SystemStatus>,
    isSettings,
    { refetchInterval: 8000 },
  );
  const modelProvider = useSafeQuery(global.modelProvider, () => api.modelProvider() as Promise<ModelProviderStatusResponse>, true, { refetchInterval: 8000 });
  const modelCapabilities = useSafeQuery(
    global.modelCapabilities,
    () => api.modelProviderCapabilities() as Promise<ModelProviderCapabilityCatalog>,
    isSettings,
  );
  const mcpConnectors = useSafeQuery(
    global.mcpConnectors,
    () => api.mcpConnectors() as Promise<MCPConnectorConfigResponse>,
    isSettings,
  );
  const engagements = useSafeQuery(global.engagements, () => api.listEngagements() as Promise<{ engagements: EngagementSummary[] }>, true, { refetchInterval: 5000 });
  const engagementCatalogLoaded = engagements.data !== undefined;
  const hasEngagement = Boolean(
    currentEngagementId &&
      engagementCatalogLoaded &&
      engagements.data?.engagements.some((item) => item.engagement_id === currentEngagementId),
  );
  const hasMission = hasEngagement && Boolean(selectedMissionId);
  const hasConversation = hasEngagement && Boolean(selectedConversationId);
  const missions = useSafeQuery(
    global.missions,
    () => api.missions() as Promise<MissionListResponse>,
    needsGlobalMissionCatalog,
    { refetchInterval: 5000 },
  );
  const conversations = useSafeQuery(global.conversations, () => api.agentConversations() as Promise<AgentConversationListResponse>);
  const passiveTools = useSafeQuery(
    global.passiveTools,
    () => api.passiveDiscoveryTools() as Promise<{ tools: ToolAvailability[] }>,
    needsToolAvailability,
  );
  const webTools = useSafeQuery(
    global.webTools,
    () => api.webSurfaceTools() as Promise<{ tools: ToolAvailability[] }>,
    needsToolAvailability,
  );
  const knowledgeCatalog = useSafeQuery(
    global.knowledgeCatalog,
    () => api.knowledgeCatalog() as Promise<{ entries: KnowledgeCatalogEntry[] }>,
    needsKnowledgeCatalog,
  );
  const knowledgeIndexRuns = useSafeQuery(
    global.knowledgeIndexRuns,
    () => api.knowledgeIndexRuns({ limit: 50 }) as Promise<KnowledgeIndexRunListResponse>,
    needsKnowledgeCatalog,
  );
  const approvedSkills = useSafeQuery(
    global.skills,
    () => api.skills() as Promise<{ skills: SkillSummary[] }>,
    isSkills,
    // A Skill catalog may contain thousands of packages. Scanning it from
    // every workspace every five seconds made unrelated pages contend with a
    // filesystem walk. Mutations invalidate this key precisely and the
    // Skills workspace exposes an explicit catalog refresh for copied files.
    { staleTime: 60_000, refetchOnWindowFocus: false },
  );
  const skillDrafts = useSafeQuery(
    global.skillDrafts,
    () => api.skillDrafts() as Promise<{ drafts: SkillDraftSummary[] }>,
    isSkills,
  );
  const missionDetail = useSafeQuery(
    mission.detail(selectedMissionId),
    () => api.engagementMissionDetail(currentEngagementId, selectedMissionId) as Promise<MissionDetailResponse>,
    hasMission && needsMissionDetail,
  );
  const conversationTimeline = useSafeQuery(
    conversation.timeline(selectedConversationId),
    () =>
      api.engagementConversationTimeline(currentEngagementId, selectedConversationId) as Promise<ConversationTimelineResponse>,
    hasConversation && needsConversationState,
  );
  const actionRequests = useSafeQuery(
    conversation.actionRequests(selectedConversationId),
    () =>
      api.engagementConversationActionRequests(currentEngagementId, selectedConversationId) as Promise<ActionRequestListResponse>,
    hasConversation && needsConversationState,
  );
  const missionReport = useSafeQuery(
    mission.report(selectedMissionId, selectedConversationId, responseLanguage),
    () =>
      api.missionReport(selectedMissionId, {
        language: responseLanguage,
        conversationId: selectedConversationId,
        view: "latest",
      }) as Promise<ReportResponse>,
    hasMission && hasConversation && isReports,
  );
  const missionSkillSelection = useSafeQuery(
    mission.skillSelection(selectedMissionId, selectedConversationId),
    () =>
      api.missionSkillSelection(selectedMissionId, {
        conversationId: selectedConversationId,
      }) as Promise<EngagementSkillSelectionResponse>,
    hasMission && (isCockpit || isAssets || isHost || isSkills),
  );
  const missionKnowledgeSelection = useSafeQuery(
    mission.knowledgeSelection(selectedMissionId, selectedConversationId),
    () =>
      api.missionKnowledgeSelection(selectedMissionId, {
        conversationId: selectedConversationId,
      }) as Promise<MissionKnowledgeSelectionResponse>,
    hasMission && (isCockpit || isKnowledge),
  );

  const assets = useSafeQuery(
    engagement.assets(currentEngagementId),
    () => api.listAssets(currentEngagementId) as Promise<{ assets: Asset[] }>,
    hasEngagement && isAssets,
  );
  const flow = useSafeQuery(
    engagement.flow(currentEngagementId),
    () => api.flowState(currentEngagementId) as Promise<FlowStateResponse>,
    hasEngagement && (isCockpit || isAssets || isHost || isReports),
  );
  const webAssessment = useSafeQuery(
    engagement.webAssessment(currentEngagementId),
    () => api.webAssessment(currentEngagementId) as Promise<WebAssessmentResponse>,
    hasEngagement && (isAssets || isReports || isSkills),
  );
  const assetGraph = useSafeQuery(
    engagement.assetGraph(currentEngagementId),
    () => api.assetGraph(currentEngagementId) as Promise<AssetGraphResponse>,
    hasEngagement && (isAssets || isReports),
  );
  const evidence = useSafeQuery(
    engagement.evidence(currentEngagementId),
    () => api.evidence(currentEngagementId) as Promise<{ evidence_refs: EvidenceReference[] }>,
    hasEngagement && (isCockpit || isHost || isReports),
  );
  const frameworkState = useSafeQuery(
    engagement.frameworkState(currentEngagementId),
    () => api.engagementAgentFrameworkState(currentEngagementId) as Promise<EngagementAgentFrameworkStateResponse>,
    hasEngagement && (isCockpit || isRuntime),
  );
  const frameworkRuns = useSafeQuery(
    engagement.frameworkRuns(currentEngagementId),
    () => api.engagementAgentFrameworkRuns(currentEngagementId) as Promise<EngagementAgentGraphRunHistoryResponse>,
    hasEngagement && (isCockpit || isRuntime),
  );
  const runtime = useSafeQuery(
    engagement.runtime(currentEngagementId),
    () => api.agentRuntime(currentEngagementId, true) as Promise<AgentRuntimeSnapshot>,
    hasEngagement && (isCockpit || isRuntime),
  );
  const runtimeSessionCockpit = useSafeQuery(
    engagement.runtimeSessionCockpit(
      currentEngagementId,
      selectedRuntimeSessionId,
      selectedRuntimeSessionTaskId,
    ),
    () =>
      api.agentRuntimeSessionCockpit(
        currentEngagementId,
        selectedRuntimeSessionId,
        selectedRuntimeSessionTaskId,
      ) as Promise<AgentRuntimeSessionCockpitResponse>,
    hasEngagement && Boolean(selectedRuntimeSessionId) && (isCockpit || isRuntime),
  );
  const runtimeDispatchJobs = useSafeQuery(
    engagement.runtimeDispatchJobs(currentEngagementId),
    () => api.agentRuntimeDispatchJobs(currentEngagementId) as Promise<AgentRuntimeDispatchJobListResponse>,
    hasEngagement && isRuntime,
  );
  const workerPool = useSafeQuery(
    engagement.runtimeWorkerPool(currentEngagementId),
    () => api.agentRuntimeWorkerPool(currentEngagementId) as Promise<AgentRuntimeWorkerPoolStatusResponse>,
    hasEngagement && isRuntime,
  );
  const workerPoolRunners = useSafeQuery(
    engagement.runtimeWorkerPoolRunners(currentEngagementId),
    () => api.agentRuntimeWorkerPoolRunners(currentEngagementId) as Promise<AgentRuntimeWorkerPoolRunnerListResponse>,
    hasEngagement && isRuntime,
  );
  const memory = useSafeQuery(
    engagement.conversationMemory(currentEngagementId),
    () => api.conversationMemory(currentEngagementId) as Promise<ConversationMemorySnapshot>,
    hasEngagement && isCockpit,
  );
  const hostEvidenceSyncs = useSafeQuery(
    engagement.hostEvidenceSyncs(currentEngagementId),
    () => api.hostEvidenceSyncs(currentEngagementId) as Promise<HostRunEvidenceSyncListResponse>,
    hasEngagement && isHost,
  );
  const hostRuns = useSafeQuery(
    engagement.hostRuns(currentEngagementId),
    () => api.hostRuns(currentEngagementId) as Promise<{ host_runs: HostRunRecord[] }>,
    hasEngagement && (isCockpit || isAssets || isHost || isReports),
  );
  // Full event lists are heavy for large projects (hundreds of KB to MBs).
  // The cockpit needs them live; the reports audit tab fetches its own bounded
  // event page lazily instead of paying this cost on every report first paint.
  const events = useSafeQuery(
    engagement.events(currentEngagementId),
    () => api.events(currentEngagementId, { limit: 100 }) as Promise<EventListResponse>,
    hasEngagement && isCockpit,
  );
  const agentActions = useSafeQuery(
    engagement.agentActions(currentEngagementId),
    () => api.agentActions(currentEngagementId) as Promise<AgentActionCandidateListResponse>,
    hasEngagement && (isCockpit || isHost),
  );
  const report = useSafeQuery(
    engagement.report(currentEngagementId, responseLanguage),
    () => api.report(currentEngagementId, { language: responseLanguage, view: "latest" }) as Promise<ReportResponse>,
    hasEngagement && isReports,
  );
  const operatorIntake = useSafeQuery(
    engagement.operatorIntake(currentEngagementId),
    () => api.operatorIntakeHistory(currentEngagementId) as Promise<OperatorIntakeHistoryResponse>,
    hasEngagement && isCockpit,
  );
  const quotas = useSafeQuery(
    engagement.quotas(currentEngagementId),
    () => api.quotas(currentEngagementId) as Promise<QuotaStateResponse>,
    hasEngagement && isScope,
  );
  const engagementConversations = useSafeQuery(
    engagement.conversations(currentEngagementId),
    () => api.engagementAgentConversations(currentEngagementId) as Promise<AgentConversationListResponse>,
    hasEngagement && needsTaskCatalog,
  );
  const engagementMissions = useSafeQuery(
    engagement.missions(currentEngagementId),
    () => api.engagementMissions(currentEngagementId) as Promise<MissionListResponse>,
    hasEngagement && needsTaskCatalog,
  );
  const engagementSkillSelection = useSafeQuery(
    engagement.skillSelection(currentEngagementId),
    () => api.engagementSkillSelection(currentEngagementId) as Promise<EngagementSkillSelectionResponse>,
    hasEngagement && (isCockpit || isAssets || isHost || isSkills),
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
    engagements: pickList(engagements.data, [], (value) => value?.engagements || []),
    engagementCatalogLoaded,
    // Navigation must not treat a freshly created conversation as missing
    // while its engagement-scoped catalog is still in flight. Consumers use
    // this signal to distinguish an authoritative empty response from the
    // global list's stale cache.
    engagementConversationsLoaded: engagementConversations.data !== undefined,
    missions: mergedMissions,
    agentConversations: mergedConversations,
    passiveTools: pickList(passiveTools.data, [], (value) => value?.tools || []),
    webTools: pickList(webTools.data, [], (value) => value?.tools || []),
    knowledgeCatalog: pickList(knowledgeCatalog.data, [], (value) => value?.entries || []),
    knowledgeIndexRuns: pickList(knowledgeIndexRuns.data, [], (value) => value?.index_runs || []),
    approvedSkills: pickList(approvedSkills.data, [], (value) => value?.skills || []),
    skillLibraryTotal:
      Number((approvedSkills.data as { total_skills?: number } | undefined)?.total_skills || 0) ||
      (approvedSkills.data?.skills?.length || 0),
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
    agentRuntime: pickNullable(runtime.data, null),
    runtimeSessionCockpit: pickNullable(runtimeSessionCockpit.data, null),
    runtimeDispatchJobs: pickList(runtimeDispatchJobs.data, [], (value) => value?.jobs || []),
    runtimeWorkerPool: pickNullable(workerPool.data, null),
    runtimeWorkerPoolRunners: pickList(workerPoolRunners.data, [], (value) => value?.runners || []),
    conversationMemory: pickNullable(memory.data, null),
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
  options: {
    staleTime?: number;
    refetchInterval?: number | false;
    refetchOnWindowFocus?: boolean;
  } = {},
) {
  return useQuery<T | null>({
    queryKey,
    enabled,
    queryFn,
    // Defaults keep page loads/navigation fast and avoid refetch storms from
    // window focus.  Explicit callers override with their own options; the
    // event feed and imperative refresh actions are the freshness source.
    staleTime: 15_000,
    refetchOnWindowFocus: false,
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
  // The global catalog is the product navigation source: users must be able
  // to return to another Engagement from the conversation sidebar.  The
  // engagement-scoped projection is fresher for the active task, so overlay
  // it instead of replacing the rest of the catalog with it.
  for (const row of globalRows) {
    next.set(String(row[idKey]), row);
  }
  for (const row of engagementRows) {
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
