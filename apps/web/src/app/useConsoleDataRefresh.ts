import { useCallback, useRef } from "react";
import { useQueryClient, type QueryClient, type QueryKey } from "@tanstack/react-query";

import { api, getApiBase, setApiBase as persistApiBase } from "../api";
import { compact } from "../ui-format";
import { netsecQueryKeys } from "../product/query-keys";
import { quotaFormFrom } from "../app-support";
import type { useConsoleLocalState } from "./useConsoleLocalState";
import type { useConsoleRemoteState } from "./useConsoleRemoteState";
import type {
  AgentActionCandidateListResponse,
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
  EngagementKnowledgeOnlineSearchResponse,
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
  MissionDetailResponse,
  MissionKnowledgeSelectionResponse,
  MissionListResponse,
  ConversationTimelineResponse,
  ActionRequestListResponse,
  ModelProviderCapabilityCatalog,
  ModelProviderStatusResponse,
  OperatorIntakeHistoryResponse,
  QuotaStateResponse,
  ReadinessResponse,
  ReportResponse,
  SkillDraftSummary,
  SkillEvaluationListResponse,
  SkillSummary,
  SystemStatus,
  ToolAvailability,
  WebAssessmentResponse,
} from "../types";

type LocalConsoleState = ReturnType<typeof useConsoleLocalState>;
type RemoteConsoleState = ReturnType<typeof useConsoleRemoteState>;

export type ConsoleDataRefresh = {
  refreshGlobal: (options?: { attemptApiFallback?: boolean }) => Promise<void>;
  refreshMission: (missionId?: string, conversationId?: string) => Promise<void>;
  refreshEngagement: (
    engagementId?: string,
    options?: { silent?: boolean; includeEvents?: boolean },
  ) => Promise<void>;
};

async function fetchConsoleQuery<T>(
  queryClient: QueryClient,
  queryKey: QueryKey,
  queryFn: () => Promise<T>,
): Promise<T | null> {
  try {
    return await queryClient.fetchQuery({
      queryKey,
      queryFn,
      staleTime: 0,
    });
  } catch {
    queryClient.setQueryData(queryKey, null);
    return null;
  }
}

export function useConsoleDataRefresh({
  currentEngagementId,
  eventFeedTransport,
  localState,
  remoteState,
  responseLanguage,
  t,
  L,
}: {
  currentEngagementId: string;
  eventFeedTransport: string;
  localState: LocalConsoleState;
  remoteState: RemoteConsoleState;
  responseLanguage: string;
  t: (key: string, values?: Record<string, string | number>) => string;
  L: (zh: string, en: string) => string;
}): ConsoleDataRefresh {
  const queryClient = useQueryClient();
  const selectionRef = useRef({
    missionId: localState.selectedMissionId,
    conversationId: localState.selectedConversationId,
    runtimeSessionId: localState.selectedRuntimeSessionId,
  });
  selectionRef.current = {
    missionId: localState.selectedMissionId,
    conversationId: localState.selectedConversationId,
    runtimeSessionId: localState.selectedRuntimeSessionId,
  };
  const missionRefreshSequence = useRef(0);

  const refreshGlobal = useCallback(
    async (options: { attemptApiFallback?: boolean } = {}) => {
      const globalKeys = netsecQueryKeys.global;
      const [
        healthPayload,
        systemStatusPayload,
        modelPayload,
        modelCapabilityPayload,
        mcpConnectorPayload,
        frameworkPayload,
        engagementPayload,
        missionPayload,
        conversationPayload,
        passiveToolPayload,
        webToolPayload,
        catalogPayload,
        indexRunPayload,
        skillPayload,
        draftPayload,
        skillEvalPayload,
      ] = await Promise.all([
        fetchConsoleQuery(queryClient, globalKeys.health, () => api.health() as Promise<HealthStatus>),
        fetchConsoleQuery(queryClient, globalKeys.systemStatus, () => api.systemStatus() as Promise<SystemStatus>),
        fetchConsoleQuery(queryClient, globalKeys.modelProvider, () => api.modelProvider() as Promise<ModelProviderStatusResponse>),
        fetchConsoleQuery(queryClient, globalKeys.modelCapabilities, () => api.modelProviderCapabilities() as Promise<ModelProviderCapabilityCatalog>),
        fetchConsoleQuery(queryClient, globalKeys.mcpConnectors, () => api.mcpConnectors() as Promise<MCPConnectorConfigResponse>),
        fetchConsoleQuery(queryClient, globalKeys.agentFramework, () => api.agentFramework() as Promise<AgentFrameworkOverviewResponse>),
        fetchConsoleQuery(queryClient, globalKeys.engagements, () => api.listEngagements() as Promise<{ engagements: EngagementSummary[] }>),
        fetchConsoleQuery(queryClient, globalKeys.missions, () => api.missions() as Promise<MissionListResponse>),
        fetchConsoleQuery(queryClient, globalKeys.conversations, () => api.agentConversations() as Promise<AgentConversationListResponse>),
        fetchConsoleQuery(queryClient, globalKeys.passiveTools, () => api.passiveDiscoveryTools() as Promise<{ tools: ToolAvailability[] }>),
        fetchConsoleQuery(queryClient, globalKeys.webTools, () => api.webSurfaceTools() as Promise<{ tools: ToolAvailability[] }>),
        fetchConsoleQuery(queryClient, globalKeys.knowledgeCatalog, () => api.knowledgeCatalog() as Promise<{ entries: KnowledgeCatalogEntry[] }>),
        fetchConsoleQuery(queryClient, globalKeys.knowledgeIndexRuns, () => api.knowledgeIndexRuns() as Promise<KnowledgeIndexRunListResponse>),
        fetchConsoleQuery(queryClient, globalKeys.skills, () => api.skills() as Promise<{ skills: SkillSummary[] }>),
        fetchConsoleQuery(queryClient, globalKeys.skillDrafts, () => api.skillDrafts() as Promise<{ drafts: SkillDraftSummary[] }>),
        fetchConsoleQuery(queryClient, globalKeys.skillEvaluations, () => api.skillEvaluations() as Promise<SkillEvaluationListResponse>),
      ]);

      if (!healthPayload && options.attemptApiFallback) {
        const previousBase = getApiBase();
        const fallbackBase = persistApiBase("");
        if (fallbackBase && fallbackBase !== previousBase) {
          localState.setApiBaseState(fallbackBase);
          localState.setApiBaseDraft(fallbackBase);
          localState.setNotice(
            L(`控制面连接失败，已自动回退到 ${fallbackBase}`, `Control Plane connection failed; falling back to ${fallbackBase}`),
          );
          await refreshGlobal({ attemptApiFallback: false });
          return;
        }
      }

      if (healthPayload) {
        remoteState.setHealth(healthPayload);
        if (eventFeedTransport === "websocket" && healthPayload.websocket_supported === false) {
          localState.setEventFeedTransport("sse");
          localState.setEventFeedStatus((current) => ({
            ...current,
            error: "",
          }));
        }
      } else {
        remoteState.setHealth(null);
      }
      remoteState.setSystemStatus(systemStatusPayload || null);
      if (modelPayload) {
        remoteState.setModelProvider(modelPayload.model_provider);
        remoteState.setRoleProfiles(modelPayload.role_profiles || []);
      }
      if (modelCapabilityPayload) remoteState.setModelProviderCapabilities(modelCapabilityPayload);
      if (mcpConnectorPayload) remoteState.setMcpConnectorConfig(mcpConnectorPayload);
      if (frameworkPayload) remoteState.setAgentFramework(frameworkPayload);
      if (engagementPayload) remoteState.setEngagements(engagementPayload.engagements || []);
      if (missionPayload) remoteState.setMissions(missionPayload.missions || []);
      if (conversationPayload) remoteState.setAgentConversations(conversationPayload.conversations || []);
      if (passiveToolPayload) remoteState.setPassiveTools(passiveToolPayload.tools || []);
      if (webToolPayload) remoteState.setWebTools(webToolPayload.tools || []);
      if (catalogPayload) remoteState.setKnowledgeCatalog(catalogPayload.entries || []);
      if (indexRunPayload) remoteState.setKnowledgeIndexRuns(indexRunPayload.index_runs || []);
      if (skillPayload) remoteState.setApprovedSkills(skillPayload.skills || []);
      if (draftPayload) remoteState.setSkillDrafts(draftPayload.drafts || []);
      if (skillEvalPayload) remoteState.setSkillEvaluations(skillEvalPayload.evaluations || []);
    },
    [L, eventFeedTransport, localState, queryClient, remoteState],
  );

  const refreshMission = useCallback(
    async (missionId = localState.selectedMissionId, conversationId = localState.selectedConversationId) => {
      const refreshSequence = ++missionRefreshSequence.current;
      if (!missionId) {
        remoteState.setMissionDetail(null);
        remoteState.setConversationTimeline(null);
        remoteState.setActionRequests([]);
        return;
      }
      const missionKeys = netsecQueryKeys.mission;
      const detail = await fetchConsoleQuery(
        queryClient,
        missionKeys.detail(missionId),
        () => api.missionDetail(missionId) as Promise<MissionDetailResponse>,
      );
      if (!detail || refreshSequence !== missionRefreshSequence.current) return;
      const selectedConversation =
        detail.conversations.find((item) => item.conversation_id === conversationId) ||
        detail.conversations.find((item) => item.conversation_id === detail.mission.primary_conversation_id) ||
        detail.conversations[0] ||
        null;
      remoteState.setMissionDetail(detail);
      localState.setSelectedMissionId(detail.mission.mission_id);
      localState.setCurrentEngagementId(detail.mission.engagement_id);
      localState.setSelectedHostRunId(detail.mission.host_run_ids[0] || "");
      if (!selectedConversation) {
        localState.setSelectedConversationId("");
        remoteState.setConversationTimeline(null);
        remoteState.setActionRequests(detail.action_requests || []);
        return;
      }
      localState.setSelectedConversationId(selectedConversation.conversation_id);
      localState.setSelectedRuntimeSessionId(selectedConversation.runtime_session_id);
      localState.setSelectedRuntimeTaskId(selectedConversation.root_task_id || "");
      const [timeline, actionList, missionReport, skillSelection, knowledgeSelection] = await Promise.all([
        fetchConsoleQuery(
          queryClient,
          netsecQueryKeys.conversation.timeline(selectedConversation.conversation_id),
          () => api.conversationTimeline(selectedConversation.conversation_id) as Promise<ConversationTimelineResponse>,
        ),
        fetchConsoleQuery(
          queryClient,
          netsecQueryKeys.conversation.actionRequests(selectedConversation.conversation_id),
          () => api.conversationActionRequests(selectedConversation.conversation_id) as Promise<ActionRequestListResponse>,
        ),
        fetchConsoleQuery(
          queryClient,
          missionKeys.report(missionId, selectedConversation.conversation_id, responseLanguage),
          () => api.missionReport(missionId, {
            language: responseLanguage,
            conversationId: selectedConversation.conversation_id,
          }) as Promise<ReportResponse>,
        ),
        fetchConsoleQuery(
          queryClient,
          missionKeys.skillSelection(missionId, selectedConversation.conversation_id),
          () => api.missionSkillSelection(missionId, { conversationId: selectedConversation.conversation_id }) as Promise<EngagementSkillSelectionResponse>,
        ),
        fetchConsoleQuery(
          queryClient,
          missionKeys.knowledgeSelection(missionId, selectedConversation.conversation_id),
          () => api.missionKnowledgeSelection(missionId, { conversationId: selectedConversation.conversation_id }) as Promise<MissionKnowledgeSelectionResponse>,
        ),
      ]);
      if (refreshSequence !== missionRefreshSequence.current) return;
      remoteState.setConversationTimeline(timeline || null);
      remoteState.setActionRequests(actionList?.action_requests || timeline?.action_requests || detail.action_requests || []);
      if (missionReport) remoteState.setMissionReport(missionReport);
      if (skillSelection) remoteState.setSelectedSkillRefs(skillSelection.skill_refs || []);
      if (knowledgeSelection) remoteState.setSelectedKnowledgeRefs(knowledgeSelection.knowledge_refs || []);
    },
    [localState, queryClient, remoteState, responseLanguage],
  );

  const refreshEngagement = useCallback(
    async (
      engagementId = currentEngagementId,
      options: { silent?: boolean; includeEvents?: boolean } = {},
    ) => {
      if (!engagementId) {
        return;
      }
      const includeEvents = options.includeEvents !== false;
      if (!options.silent) {
        localState.setBusy(true);
      }
      const engagementCatalog = await fetchConsoleQuery(
        queryClient,
        netsecQueryKeys.global.engagements,
        () => api.listEngagements() as Promise<{ engagements: EngagementSummary[] }>,
      );
      if (
        engagementCatalog &&
        !engagementCatalog.engagements.some((engagement) => engagement.engagement_id === engagementId)
      ) {
        remoteState.resetEngagementWorkspace();
        localState.setCurrentEngagementId("");
        localState.setSelectedMissionId("");
        localState.setSelectedConversationId("");
        localState.setSelectedRuntimeSessionId("");
        localState.setSelectedRuntimeTaskId("");
        localState.setSelectedHostRunId("");
        localState.setNotice(
          L(
            "原任务在当前控制面中不存在，已安全切换到新会话。",
            "The previous mission is not present on this Control Plane; switched safely to a new conversation.",
          ),
        );
        if (!options.silent) {
          localState.setBusy(false);
        }
        return;
      }
      const engagementKeys = netsecQueryKeys.engagement;
      const [
        assetsPayload,
        flowPayload,
        assessmentPayload,
        graphPayload,
        evidencePayload,
        frameworkStatePayload,
        frameworkRunsPayload,
        readinessPayload,
        runtimePayload,
        runtimeDispatchJobPayload,
        runtimeWorkerPoolPayload,
        runtimeWorkerPoolRunnerPayload,
        memoryPayload,
        conformancePayload,
        hostEvidenceSyncPayload,
        hostRunPayload,
        eventPayload,
        agentActionPayload,
        reportPayload,
        operatorIntakePayload,
        skillSelectionPayload,
        quotaPayload,
        conversationPayload,
        missionPayload,
      ] = await Promise.all([
        fetchConsoleQuery(queryClient, engagementKeys.assets(engagementId), () => api.listAssets(engagementId) as Promise<{ assets: Asset[] }>),
        fetchConsoleQuery(queryClient, engagementKeys.flow(engagementId), () => api.flowState(engagementId) as Promise<FlowStateResponse>),
        fetchConsoleQuery(queryClient, engagementKeys.webAssessment(engagementId), () => api.webAssessment(engagementId) as Promise<WebAssessmentResponse>),
        fetchConsoleQuery(queryClient, engagementKeys.assetGraph(engagementId), () => api.assetGraph(engagementId) as Promise<AssetGraphResponse>),
        fetchConsoleQuery(queryClient, engagementKeys.evidence(engagementId), () => api.evidence(engagementId) as Promise<{ evidence_refs: EvidenceReference[] }>),
        fetchConsoleQuery(queryClient, engagementKeys.frameworkState(engagementId), () =>
          api.engagementAgentFrameworkState(engagementId) as Promise<EngagementAgentFrameworkStateResponse>
        ),
        fetchConsoleQuery(queryClient, engagementKeys.frameworkRuns(engagementId), () =>
          api.engagementAgentFrameworkRuns(engagementId) as Promise<EngagementAgentGraphRunHistoryResponse>
        ),
        fetchConsoleQuery(queryClient, engagementKeys.readiness(engagementId), () => api.readiness(engagementId) as Promise<ReadinessResponse>),
        fetchConsoleQuery(queryClient, engagementKeys.runtime(engagementId), () => api.agentRuntime(engagementId) as Promise<AgentRuntimeSnapshot>),
        fetchConsoleQuery(queryClient, engagementKeys.runtimeDispatchJobs(engagementId), () =>
          api.agentRuntimeDispatchJobs(engagementId) as Promise<AgentRuntimeDispatchJobListResponse>
        ),
        fetchConsoleQuery(queryClient, engagementKeys.runtimeWorkerPool(engagementId), () =>
          api.agentRuntimeWorkerPool(engagementId) as Promise<AgentRuntimeWorkerPoolStatusResponse>
        ),
        fetchConsoleQuery(queryClient, engagementKeys.runtimeWorkerPoolRunners(engagementId), () =>
          api.agentRuntimeWorkerPoolRunners(engagementId) as Promise<AgentRuntimeWorkerPoolRunnerListResponse>
        ),
        fetchConsoleQuery(queryClient, engagementKeys.conversationMemory(engagementId), () =>
          api.conversationMemory(engagementId) as Promise<ConversationMemorySnapshot>
        ),
        fetchConsoleQuery(queryClient, engagementKeys.conformance(engagementId), () => api.conformance(engagementId) as Promise<ConformanceReportResponse>),
        fetchConsoleQuery(queryClient, engagementKeys.hostEvidenceSyncs(engagementId), () =>
          api.hostEvidenceSyncs(engagementId) as Promise<HostRunEvidenceSyncListResponse>
        ),
        fetchConsoleQuery(queryClient, engagementKeys.hostRuns(engagementId), () => api.hostRuns(engagementId) as Promise<{ host_runs: HostRunRecord[] }>),
        includeEvents
          ? fetchConsoleQuery(queryClient, engagementKeys.events(engagementId), () => api.events(engagementId) as Promise<EventListResponse>)
          : Promise.resolve(null),
        fetchConsoleQuery(queryClient, engagementKeys.agentActions(engagementId), () =>
          api.agentActions(engagementId) as Promise<AgentActionCandidateListResponse>
        ),
        fetchConsoleQuery(queryClient, engagementKeys.report(engagementId, responseLanguage), () =>
          api.report(engagementId, { language: responseLanguage }) as Promise<ReportResponse>
        ),
        fetchConsoleQuery(queryClient, engagementKeys.operatorIntake(engagementId), () =>
          api.operatorIntakeHistory(engagementId) as Promise<OperatorIntakeHistoryResponse>
        ),
        fetchConsoleQuery(queryClient, engagementKeys.skillSelection(engagementId), () =>
          api.engagementSkillSelection(engagementId) as Promise<EngagementSkillSelectionResponse>
        ),
        fetchConsoleQuery(queryClient, engagementKeys.quotas(engagementId), () => api.quotas(engagementId) as Promise<QuotaStateResponse>),
        fetchConsoleQuery(queryClient, engagementKeys.conversations(engagementId), () =>
          api.engagementAgentConversations(engagementId) as Promise<AgentConversationListResponse>
        ),
        fetchConsoleQuery(queryClient, engagementKeys.missions(engagementId), () =>
          api.engagementMissions(engagementId) as Promise<MissionListResponse>
        ),
      ]);

      if (assetsPayload) remoteState.setAssets(assetsPayload.assets || []);
      if (flowPayload) remoteState.setFlowState(flowPayload);
      if (assessmentPayload) remoteState.setWebAssessment(assessmentPayload);
      if (graphPayload) remoteState.setAssetGraph(graphPayload);
      if (evidencePayload) remoteState.setEvidenceRefs(evidencePayload.evidence_refs || []);
      if (frameworkStatePayload) remoteState.setAgentFrameworkState(frameworkStatePayload);
      if (frameworkRunsPayload) remoteState.setAgentFrameworkRuns(frameworkRunsPayload.runs || []);
      if (readinessPayload) remoteState.setReadiness(readinessPayload);
      if (runtimePayload) remoteState.setAgentRuntime(runtimePayload);
      if (runtimeDispatchJobPayload) remoteState.setRuntimeDispatchJobs(runtimeDispatchJobPayload.jobs || []);
      if (runtimeWorkerPoolPayload) remoteState.setRuntimeWorkerPool(runtimeWorkerPoolPayload);
      if (runtimeWorkerPoolRunnerPayload) remoteState.setRuntimeWorkerPoolRunners(runtimeWorkerPoolRunnerPayload.runners || []);
      if (memoryPayload) remoteState.setConversationMemory(memoryPayload);
      if (conformancePayload) remoteState.setConformance(conformancePayload);
      if (hostEvidenceSyncPayload) remoteState.setHostEvidenceSyncs(hostEvidenceSyncPayload.syncs || []);
      if (hostRunPayload) remoteState.setHostRuns(hostRunPayload.host_runs || []);
      if (eventPayload) {
        remoteState.setEvents(eventPayload.events || []);
        const nextCursor = eventPayload.next_cursor || eventPayload.events[eventPayload.events.length - 1]?.event_id || "";
        localState.setEventCursor(nextCursor);
        localState.setEventFeedStatus((current) => ({
          ...current,
          lastPollAt: new Date().toISOString(),
          lastNewEventCount: eventPayload.event_count,
          totalEventCount: eventPayload.total_event_count,
          hasMore: eventPayload.has_more,
          cursorFound: eventPayload.cursor_found,
          error: "",
        }));
      }
      if (agentActionPayload) {
        remoteState.setAgentActions(agentActionPayload.candidates || []);
        remoteState.setAgentActionMetrics(agentActionPayload.metrics || {});
      }
      if (reportPayload) remoteState.setEngagementReport(reportPayload);
      if (operatorIntakePayload) {
        remoteState.setOperatorIntakeHistory(operatorIntakePayload);
        if (operatorIntakePayload.latest_plan) {
          remoteState.setOperatorIntakePlan(operatorIntakePayload.latest_plan);
          localState.setOperatorIntakeNotice(
            t("cockpit.restored", { planId: compact(operatorIntakePayload.latest_plan.plan_id, 18) }),
          );
        }
      }
      if (skillSelectionPayload) {
        remoteState.setSelectedSkillRefs(skillSelectionPayload.skill_refs || []);
      }
      if (quotaPayload) {
        remoteState.setQuotaState(quotaPayload);
        localState.setQuotaForm((current) => ({ ...current, quotas: quotaFormFrom(quotaPayload.active_quotas) }));
      }
      if (conversationPayload) {
        remoteState.setAgentConversations((current) => [
          ...(conversationPayload.conversations || []),
          ...current.filter((conversation) => conversation.engagement_id !== engagementId),
        ].sort((left, right) => new Date(right.updated_at).getTime() - new Date(left.updated_at).getTime()));
      }
      if (missionPayload) {
        const engagementMissions = missionPayload.missions || [];
        remoteState.setMissions((current) => [
          ...engagementMissions,
          ...current.filter((mission) => mission.engagement_id !== engagementId),
        ].sort((left, right) => new Date(right.updated_at).getTime() - new Date(left.updated_at).getTime()));
        const currentSelection = selectionRef.current;
        const selectedConversationMissionId = conversationPayload?.conversations?.find(
          (conversation) => conversation.conversation_id === currentSelection.conversationId,
        )?.mission_id;
        const preferredMission =
          engagementMissions.find((mission) => mission.mission_id === selectedConversationMissionId) ||
          engagementMissions.find((mission) => mission.primary_conversation_id === currentSelection.conversationId) ||
          engagementMissions.find((mission) => mission.mission_id === currentSelection.missionId) ||
          engagementMissions.find((mission) => mission.primary_conversation_id === currentSelection.runtimeSessionId) ||
          engagementMissions[0];
        if (preferredMission) {
          await refreshMission(preferredMission.mission_id, currentSelection.conversationId);
        }
      }
      if (!options.silent) {
        localState.setBusy(false);
      }
    },
    [L, currentEngagementId, localState, queryClient, refreshMission, remoteState, responseLanguage, t],
  );

  return {
    refreshGlobal,
    refreshMission,
    refreshEngagement,
  };
}
