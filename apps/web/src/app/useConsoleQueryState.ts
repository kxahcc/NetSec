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
import { VISIBLE_ACTIVITY_EVENT_TYPES } from "../product/activity-event-types";

const EMPTY_QUERY_LIST = Object.freeze([]) as unknown as never[];
const EMPTY_QUERY_METRICS = Object.freeze({}) as Record<string, number>;

export function useConsoleQueryState({
  currentEngagementId,
  blankConversationIntent,
  selectedMissionId,
  selectedConversationId,
  responseLanguage,
  activeWorkspace,
  selectedRuntimeSessionId,
  selectedRuntimeSessionTaskId,
}: {
  currentEngagementId: string;
  blankConversationIntent: boolean;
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
  // A blank new-conversation intent is a real selection boundary. Keep stale
  // identifiers out of query keys while that boundary is active so disabled
  // queries cannot expose the previous task's cached projection.
  const scopedEngagementId = blankConversationIntent ? "" : currentEngagementId;
  const scopedMissionId = blankConversationIntent ? "" : selectedMissionId;
  const scopedConversationId = blankConversationIntent ? "" : selectedConversationId;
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
  // Invariant: every workspace that renders TaskScopeSwitcher, resolves a
  // selected mission (mission_type), or reports a project's task state must be
  // able to read the mission catalog.  Runtime, DeepTest, Assets, Host and
  // Reports consume selectedMissionId; if one is missed, that page silently
  // falls back to project-wide data.  The scope page lists projects with the
  // same task state the task center shows, and without the catalog every
  // project there read as "not started".
  const taskWorkspaces = isRuntime || isDeepTest || isAssets || isHost || isReports;
  const needsGlobalMissionCatalog = taskWorkspaces || isScope;
  const needsMissionDetail = isCockpit || taskWorkspaces;
  const needsConversationState = isCockpit || isAssets || isHost || isReports;
  const needsTaskCatalog = isCockpit || taskWorkspaces;

  const health = useSafeQuery(global.health, () => api.health() as Promise<HealthStatus>);
  const systemStatus = useSafeQuery(
    global.systemStatus,
    () => api.systemStatus() as Promise<SystemStatus>,
    isSettings,
    { refetchInterval: backgroundAwareInterval(15_000) },
  );
  const modelProvider = useSafeQuery(global.modelProvider, () => api.modelProvider() as Promise<ModelProviderStatusResponse>, true, { refetchInterval: backgroundAwareInterval(60_000) });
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
  const engagements = useSafeQuery(global.engagements, () => api.listEngagements() as Promise<{ engagements: EngagementSummary[] }>, true, { refetchInterval: backgroundAwareInterval(30_000) });
  const engagementCatalogLoaded = engagements.data !== undefined;
  const hasEngagement = Boolean(
    scopedEngagementId &&
      engagementCatalogLoaded &&
      engagements.data?.engagements.some((item) => item.engagement_id === scopedEngagementId),
  );
  const hasMission = hasEngagement && Boolean(scopedMissionId);
  const hasConversation = hasEngagement && Boolean(scopedConversationId);
  const missions = useSafeQuery(
    global.missions,
    () => api.missions({ lightweight: true }) as Promise<MissionListResponse>,
    needsGlobalMissionCatalog,
    { refetchInterval: backgroundAwareInterval(30_000) },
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
    mission.detail(scopedMissionId),
    () => api.engagementMissionDetail(scopedEngagementId, scopedMissionId) as Promise<MissionDetailResponse>,
    hasMission && needsMissionDetail,
  );
  const conversationTimeline = useSafeQuery(
    conversation.timeline(scopedConversationId),
    () =>
      api.engagementConversationTimeline(scopedEngagementId, scopedConversationId) as Promise<ConversationTimelineResponse>,
    hasConversation && needsConversationState,
  );
  const actionRequests = useSafeQuery(
    conversation.actionRequests(scopedConversationId),
    () =>
      api.engagementConversationActionRequests(scopedEngagementId, scopedConversationId) as Promise<ActionRequestListResponse>,
    hasConversation && needsConversationState,
  );
  const missionReport = useSafeQuery(
    mission.report(scopedMissionId, scopedConversationId, responseLanguage),
    () =>
      api.missionReport(scopedMissionId, {
        engagementId: scopedEngagementId,
        language: responseLanguage,
        conversationId: scopedConversationId,
        view: "latest",
      }) as Promise<ReportResponse>,
    hasMission && hasConversation && isReports,
  );
  const missionSkillSelection = useSafeQuery(
    mission.skillSelection(scopedMissionId, scopedConversationId),
    () =>
      api.missionSkillSelection(scopedMissionId, {
        conversationId: scopedConversationId,
      }) as Promise<EngagementSkillSelectionResponse>,
    hasMission && (isCockpit || isAssets || isHost || isSkills),
  );
  const missionKnowledgeSelection = useSafeQuery(
    mission.knowledgeSelection(scopedMissionId, scopedConversationId),
    () =>
      api.missionKnowledgeSelection(scopedMissionId, {
        conversationId: scopedConversationId,
      }) as Promise<MissionKnowledgeSelectionResponse>,
    hasMission && (isCockpit || isKnowledge),
  );

  const assets = useSafeQuery(
    engagement.assets(scopedEngagementId),
    () => api.listAssets(scopedEngagementId) as Promise<{ assets: Asset[] }>,
    hasEngagement && isAssets,
  );
  const flow = useSafeQuery(
    engagement.flow(scopedEngagementId),
    () => api.flowState(scopedEngagementId) as Promise<FlowStateResponse>,
    hasEngagement && (isCockpit || isAssets || isHost || isReports),
  );
  const webAssessment = useSafeQuery(
    engagement.webAssessment(scopedEngagementId),
    () => api.webAssessment(scopedEngagementId) as Promise<WebAssessmentResponse>,
    hasEngagement && (isAssets || isReports || isSkills),
  );
  const assetGraph = useSafeQuery(
    engagement.assetGraph(scopedEngagementId),
    () => api.assetGraph(scopedEngagementId) as Promise<AssetGraphResponse>,
    hasEngagement && (isAssets || isReports),
  );
  const evidence = useSafeQuery(
    engagement.evidence(scopedEngagementId),
    () => api.evidence(scopedEngagementId) as Promise<{ evidence_refs: EvidenceReference[] }>,
    hasEngagement && (isCockpit || isHost || isReports),
  );
  const frameworkState = useSafeQuery(
    engagement.frameworkState(scopedEngagementId),
    () => api.engagementAgentFrameworkState(scopedEngagementId) as Promise<EngagementAgentFrameworkStateResponse>,
    hasEngagement && (isCockpit || isRuntime),
  );
  const frameworkRuns = useSafeQuery(
    engagement.frameworkRuns(scopedEngagementId),
    () => api.engagementAgentFrameworkRuns(scopedEngagementId) as Promise<EngagementAgentGraphRunHistoryResponse>,
    hasEngagement && (isCockpit || isRuntime),
  );
  const runtime = useSafeQuery(
    engagement.runtime(scopedEngagementId),
    () => api.agentRuntime(scopedEngagementId, true) as Promise<AgentRuntimeSnapshot>,
    hasEngagement && (isCockpit || isRuntime),
  );
  // Project switching can temporarily retain the prior project's selected
  // Runtime session. Validate it against the newly loaded engagement before
  // constructing a cockpit request; otherwise the API correctly returns 400
  // for a conversation id that belongs to another project.
  const runtimeSessions = runtime.data?.sessions || [];
  const scopedRuntimeSessionId = runtimeSessions.some(
    (session) => session.session_id === selectedRuntimeSessionId,
  )
    ? selectedRuntimeSessionId
    : "";
  const scopedRuntimeSessionTaskId = scopedRuntimeSessionId
    && (runtime.data?.tasks || []).some(
      (task) => task.task_id === selectedRuntimeSessionTaskId,
    )
    ? selectedRuntimeSessionTaskId
    : "";
  const runtimeSessionCockpit = useSafeQuery(
    engagement.runtimeSessionCockpit(
      scopedEngagementId,
      scopedRuntimeSessionId,
      scopedRuntimeSessionTaskId,
    ),
    () =>
      api.agentRuntimeSessionCockpit(
        scopedEngagementId,
        scopedRuntimeSessionId,
        scopedRuntimeSessionTaskId,
      ) as Promise<AgentRuntimeSessionCockpitResponse>,
    hasEngagement && Boolean(scopedRuntimeSessionId) && (isCockpit || isRuntime),
  );
  const runtimeDispatchJobs = useSafeQuery(
    engagement.runtimeDispatchJobs(scopedEngagementId),
    () => api.agentRuntimeDispatchJobs(scopedEngagementId) as Promise<AgentRuntimeDispatchJobListResponse>,
    hasEngagement && isRuntime,
  );
  const workerPool = useSafeQuery(
    engagement.runtimeWorkerPool(scopedEngagementId),
    () => api.agentRuntimeWorkerPool(scopedEngagementId) as Promise<AgentRuntimeWorkerPoolStatusResponse>,
    hasEngagement && isRuntime,
  );
  const workerPoolRunners = useSafeQuery(
    engagement.runtimeWorkerPoolRunners(scopedEngagementId),
    () => api.agentRuntimeWorkerPoolRunners(scopedEngagementId) as Promise<AgentRuntimeWorkerPoolRunnerListResponse>,
    hasEngagement && isRuntime,
  );
  const memory = useSafeQuery(
    engagement.conversationMemory(scopedEngagementId),
    () => api.conversationMemory(scopedEngagementId) as Promise<ConversationMemorySnapshot>,
    hasEngagement && isCockpit,
  );
  const hostEvidenceSyncs = useSafeQuery(
    engagement.hostEvidenceSyncs(scopedEngagementId),
    () => api.hostEvidenceSyncs(scopedEngagementId) as Promise<HostRunEvidenceSyncListResponse>,
    hasEngagement && isHost,
  );
  const hostRuns = useSafeQuery(
    engagement.hostRuns(scopedEngagementId),
    () => api.hostRuns(scopedEngagementId) as Promise<{ host_runs: HostRunRecord[] }>,
    hasEngagement && (isAssets || isHost || isReports),
  );
  // Full event lists are heavy for large projects (hundreds of KB to MBs).
  // The cockpit needs them live; the reports audit tab fetches its own bounded
  // event page lazily instead of paying this cost on every report first paint.
  const events = useSafeQuery(
    engagement.events(scopedEngagementId),
    () =>
      api.events(scopedEngagementId, {
        limit: 200,
        latest: true,
        eventTypes: VISIBLE_ACTIVITY_EVENT_TYPES,
      }) as Promise<EventListResponse>,
    hasEngagement && isCockpit,
  );
  const agentActions = useSafeQuery(
    engagement.agentActions(scopedEngagementId),
    () => api.agentActions(scopedEngagementId) as Promise<AgentActionCandidateListResponse>,
    hasEngagement && (isCockpit || isHost),
  );
  const report = useSafeQuery(
    engagement.report(scopedEngagementId, responseLanguage),
    () => api.report(scopedEngagementId, { language: responseLanguage, view: "latest" }) as Promise<ReportResponse>,
    hasEngagement && isReports,
  );
  const operatorIntake = useSafeQuery(
    engagement.operatorIntake(scopedEngagementId),
    () => api.operatorIntakeHistory(scopedEngagementId) as Promise<OperatorIntakeHistoryResponse>,
    hasEngagement && isCockpit,
  );
  const quotas = useSafeQuery(
    engagement.quotas(scopedEngagementId),
    () => api.quotas(scopedEngagementId) as Promise<QuotaStateResponse>,
    hasEngagement && isScope,
  );
  const engagementConversations = useSafeQuery(
    engagement.conversations(scopedEngagementId),
    () => api.engagementAgentConversations(scopedEngagementId) as Promise<AgentConversationListResponse>,
    hasEngagement && needsTaskCatalog,
  );
  const engagementMissions = useSafeQuery(
    engagement.missions(scopedEngagementId),
    () => api.engagementMissions(scopedEngagementId) as Promise<MissionListResponse>,
    hasEngagement && needsTaskCatalog,
  );
  const engagementSkillSelection = useSafeQuery(
    engagement.skillSelection(scopedEngagementId),
    () => api.engagementSkillSelection(scopedEngagementId) as Promise<EngagementSkillSelectionResponse>,
    hasEngagement && (isCockpit || isAssets || isHost || isSkills),
  );
  const mergedConversations = mergeEngagementRows(
    pickList(engagementConversations.data, [], (value) => value?.conversations || []),
    pickList(conversations.data, [], (value) => value?.conversations || []),
    scopedEngagementId,
    "conversation_id",
    "updated_at",
  );
  const mergedMissions = mergeEngagementRows(
    pickList(engagementMissions.data, [], (value) => value?.missions || []),
    pickList(missions.data, [], (value) => value?.missions || []),
    scopedEngagementId,
    "mission_id",
    "updated_at",
  );
  const engagementSkillRefs = blankConversationIntent
    ? EMPTY_QUERY_LIST
    : pickList(engagementSkillSelection.data, [], (value) => value?.skill_refs || []);
  const selectedSkillRefs = blankConversationIntent
    ? EMPTY_QUERY_LIST
    : hasMission
      ? pickList(missionSkillSelection.data, engagementSkillRefs, (value) => value?.skill_refs || [])
      : engagementSkillRefs;
  const resolvedMissionDetail = blankConversationIntent ? null : pickNullable(missionDetail.data, null);
  const resolvedConversationTimeline = blankConversationIntent
    ? null
    : pickNullable(conversationTimeline.data, null);

  return {
    health: pickNullable(health.data, null),
    systemStatus: pickNullable(systemStatus.data, null),
    modelProvider: pickNullable(modelProvider.data, null)?.model_provider ?? null,
    roleProfiles: pickList(modelProvider.data, [], (value) => value?.role_profiles || []),
    modelProviderCapabilities: pickNullable(modelCapabilities.data, null),
    mcpConnectorConfig: pickNullable(mcpConnectors.data, null),
    engagements: pickList(engagements.data, [], (value) => value?.engagements || []),
    engagementCatalogLoaded,
    // Project task counts are derived from the mission catalog; consumers use
    // this to distinguish "no missions" from "catalog not loaded yet".
    missionsLoaded: missions.data !== undefined,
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
    actionRequests: blankConversationIntent
      ? EMPTY_QUERY_LIST
      : resolveActionRequests({
          actionRequests: actionRequests.data,
          timeline: conversationTimeline.data,
          missionDetail: missionDetail.data,
          fallback: [],
        }),
    missionReport: blankConversationIntent ? null : pickNullable(missionReport.data, null),
    selectedSkillRefs,
    selectedKnowledgeRefs: hasMission
      ? pickList(missionKnowledgeSelection.data, [], (value) => value?.knowledge_refs || [])
      : EMPTY_QUERY_LIST,
    assets: blankConversationIntent ? EMPTY_QUERY_LIST : pickList(assets.data, [], (value) => value?.assets || []),
    flowState: blankConversationIntent ? null : pickNullable(flow.data, null),
    webAssessment: blankConversationIntent ? null : pickNullable(webAssessment.data, null),
    assetGraph: blankConversationIntent ? null : pickNullable(assetGraph.data, null),
    evidenceRefs: blankConversationIntent ? EMPTY_QUERY_LIST : pickList(evidence.data, [], (value) => value?.evidence_refs || []),
    agentFrameworkState: blankConversationIntent ? null : pickNullable(frameworkState.data, null),
    agentFrameworkRuns: blankConversationIntent ? EMPTY_QUERY_LIST : pickList(frameworkRuns.data, [], (value) => value?.runs || []),
    agentRuntime: blankConversationIntent ? null : pickNullable(runtime.data, null),
    runtimeSessionCockpit: blankConversationIntent ? null : pickNullable(runtimeSessionCockpit.data, null),
    runtimeDispatchJobs: blankConversationIntent ? EMPTY_QUERY_LIST : pickList(runtimeDispatchJobs.data, [], (value) => value?.jobs || []),
    runtimeWorkerPool: blankConversationIntent ? null : pickNullable(workerPool.data, null),
    runtimeWorkerPoolRunners: blankConversationIntent ? EMPTY_QUERY_LIST : pickList(workerPoolRunners.data, [], (value) => value?.runners || []),
    conversationMemory: blankConversationIntent ? null : pickNullable(memory.data, null),
    hostEvidenceSyncs: blankConversationIntent ? EMPTY_QUERY_LIST : pickList(hostEvidenceSyncs.data, [], (value) => value?.syncs || []),
    hostRuns: blankConversationIntent ? EMPTY_QUERY_LIST : pickList(hostRuns.data, [], (value) => value?.host_runs || []),
    events: blankConversationIntent ? EMPTY_QUERY_LIST : pickList(events.data, [], (value) => value?.events || []),
    agentActions: blankConversationIntent ? EMPTY_QUERY_LIST : pickList(agentActions.data, [], (value) => value?.candidates || []),
    agentActionMetrics: blankConversationIntent ? EMPTY_QUERY_METRICS : pickNullable(agentActions.data, null)?.metrics || EMPTY_QUERY_METRICS,
    engagementReport: blankConversationIntent ? null : pickNullable(report.data, null),
    operatorIntakeHistory: blankConversationIntent ? null : pickNullable(operatorIntake.data, null),
    operatorIntakePlan: blankConversationIntent ? null : pickNullable(operatorIntake.data, null)?.latest_plan || null,
    quotaState: blankConversationIntent ? null : pickNullable(quotas.data, null),
  };
}

function useSafeQuery<T>(
  queryKey: readonly unknown[],
  queryFn: () => Promise<T>,
  enabled = true,
  options: {
    staleTime?: number;
    refetchInterval?: number | false | (() => number | false);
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

/**
 * Poll interval that stops while the tab is in the background.
 *
 * The console refreshes several projections on a timer.  A browser tab that is
 * not visible is usually a leftover page nobody is reading, but it kept
 * requesting everything anyway -- with a dozen tabs open that is a constant,
 * pointless load on the control plane (measured: 15 notification streams and
 * ~50 open connections from one browser).  The interval resumes as soon as the
 * tab is visible again, and React Query refetches on focus.
 */
function backgroundAwareInterval(intervalMs: number) {
  return () =>
    typeof document !== "undefined" && document.visibilityState === "hidden" ? false : intervalMs;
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
