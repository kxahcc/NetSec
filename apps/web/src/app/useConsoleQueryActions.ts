import type { Dispatch, SetStateAction } from "react";
import { useQueryClient, type QueryKey } from "@tanstack/react-query";

import { netsecQueryKeys } from "../product/query-keys";
import type { useConsoleQueryState } from "./useConsoleQueryState";

type QueryState = ReturnType<typeof useConsoleQueryState>;
type Setter<T> = Dispatch<SetStateAction<T>>;

/** Cache writers used by mutation hooks while they migrate to useMutation. */
export function useConsoleQueryActions({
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
  const queryClient = useQueryClient();
  const global = netsecQueryKeys.global;
  const engagement = netsecQueryKeys.engagement;
  const mission = netsecQueryKeys.mission;
  const conversation = netsecQueryKeys.conversation;

  const setHealth = directSetter<QueryState["health"]>(queryClient, global.health, null);
  const setSystemStatus = directSetter<QueryState["systemStatus"]>(queryClient, global.systemStatus, null);
  const setModelProvider = fieldSetter<QueryState["modelProvider"]>(queryClient, global.modelProvider, "model_provider", null);
  const setRoleProfiles = fieldSetter<QueryState["roleProfiles"]>(queryClient, global.modelProvider, "role_profiles", []);
  const setModelProviderCapabilities = directSetter<QueryState["modelProviderCapabilities"]>(
    queryClient,
    global.modelCapabilities,
    null,
  );
  const setMcpConnectorConfig = directSetter<QueryState["mcpConnectorConfig"]>(queryClient, global.mcpConnectors, null);
  const setEngagements = fieldSetter<QueryState["engagements"]>(queryClient, global.engagements, "engagements", []);
  const setMissions = fieldSetter<QueryState["missions"]>(queryClient, global.missions, "missions", []);
  const setAgentConversations = fieldSetter<QueryState["agentConversations"]>(
    queryClient,
    global.conversations,
    "conversations",
    [],
  );
  const setPassiveTools = fieldSetter<QueryState["passiveTools"]>(queryClient, global.passiveTools, "tools", []);
  const setWebTools = fieldSetter<QueryState["webTools"]>(queryClient, global.webTools, "tools", []);
  const setKnowledgeCatalog = fieldSetter<QueryState["knowledgeCatalog"]>(
    queryClient,
    global.knowledgeCatalog,
    "entries",
    [],
  );
  const setKnowledgeIndexRuns = fieldSetter<QueryState["knowledgeIndexRuns"]>(
    queryClient,
    global.knowledgeIndexRuns,
    "index_runs",
    [],
  );
  const setApprovedSkills = fieldSetter<QueryState["approvedSkills"]>(queryClient, global.skills, "skills", []);
  const setSkillDrafts = fieldSetter<QueryState["skillDrafts"]>(queryClient, global.skillDrafts, "drafts", []);

  const setMissionDetail = selectedMissionId
    ? directSetter<QueryState["missionDetail"]>(queryClient, mission.detail(selectedMissionId), null)
    : noopSetter<QueryState["missionDetail"]>();
  const setConversationTimeline = selectedConversationId
    ? directSetter<QueryState["conversationTimeline"]>(
        queryClient,
        conversation.timeline(selectedConversationId),
        null,
      )
    : noopSetter<QueryState["conversationTimeline"]>();
  const setActionRequests = selectedConversationId
    ? fieldSetter<QueryState["actionRequests"]>(
        queryClient,
        conversation.actionRequests(selectedConversationId),
        "action_requests",
        [],
      )
    : noopSetter<QueryState["actionRequests"]>();
  const setMissionReport = selectedMissionId && selectedConversationId
    ? directSetter<QueryState["missionReport"]>(
        queryClient,
        mission.report(selectedMissionId, selectedConversationId, responseLanguage),
        null,
      )
    : noopSetter<QueryState["missionReport"]>();
  const setSelectedSkillRefs = selectedMissionId
    ? fieldSetter<QueryState["selectedSkillRefs"]>(
        queryClient,
        mission.skillSelection(selectedMissionId, selectedConversationId),
        "skill_refs",
        [],
      )
    : currentEngagementId
      ? fieldSetter<QueryState["selectedSkillRefs"]>(
          queryClient,
          engagement.skillSelection(currentEngagementId),
          "skill_refs",
          [],
        )
      : noopSetter<QueryState["selectedSkillRefs"]>();
  const setSelectedKnowledgeRefs = selectedMissionId
    ? fieldSetter<QueryState["selectedKnowledgeRefs"]>(
        queryClient,
        mission.knowledgeSelection(selectedMissionId, selectedConversationId),
        "knowledge_refs",
        [],
      )
    : noopSetter<QueryState["selectedKnowledgeRefs"]>();

  const engagementSetter = <K extends keyof QueryState>(
    field: K,
    key: QueryKey,
    fallback: QueryState[K],
  ): Setter<QueryState[K]> =>
    currentEngagementId ? directSetter(queryClient, key, fallback) : noopSetter<QueryState[K]>();
  const engagementFieldSetter = <K extends keyof QueryState>(
    field: K,
    key: QueryKey,
    payloadField: string,
    fallback: QueryState[K],
  ): Setter<QueryState[K]> =>
    currentEngagementId
      ? fieldSetter(queryClient, key, payloadField, fallback)
      : noopSetter<QueryState[K]>();

  const setAssets = engagementFieldSetter("assets", engagement.assets(currentEngagementId), "assets", []);
  const setFlowState = engagementSetter("flowState", engagement.flow(currentEngagementId), null);
  const setWebAssessment = engagementSetter("webAssessment", engagement.webAssessment(currentEngagementId), null);
  const setAssetGraph = engagementSetter("assetGraph", engagement.assetGraph(currentEngagementId), null);
  const setEvidenceRefs = engagementFieldSetter(
    "evidenceRefs",
    engagement.evidence(currentEngagementId),
    "evidence_refs",
    [],
  );
  const setAgentFrameworkState = engagementSetter(
    "agentFrameworkState",
    engagement.frameworkState(currentEngagementId),
    null,
  );
  const setAgentFrameworkRuns = engagementFieldSetter(
    "agentFrameworkRuns",
    engagement.frameworkRuns(currentEngagementId),
    "runs",
    [],
  );
  const setAgentRuntime = engagementSetter("agentRuntime", engagement.runtime(currentEngagementId), null);
  const setRuntimeDispatchJobs = engagementFieldSetter(
    "runtimeDispatchJobs",
    engagement.runtimeDispatchJobs(currentEngagementId),
    "jobs",
    [],
  );
  const setRuntimeWorkerPool = engagementSetter(
    "runtimeWorkerPool",
    engagement.runtimeWorkerPool(currentEngagementId),
    null,
  );
  const setRuntimeWorkerPoolRunners = engagementFieldSetter(
    "runtimeWorkerPoolRunners",
    engagement.runtimeWorkerPoolRunners(currentEngagementId),
    "runners",
    [],
  );
  const setConversationMemory = engagementSetter(
    "conversationMemory",
    engagement.conversationMemory(currentEngagementId),
    null,
  );
  const setHostEvidenceSyncs = engagementFieldSetter(
    "hostEvidenceSyncs",
    engagement.hostEvidenceSyncs(currentEngagementId),
    "syncs",
    [],
  );
  const setHostRuns = engagementFieldSetter("hostRuns", engagement.hostRuns(currentEngagementId), "host_runs", []);
  const setEvents = engagementFieldSetter("events", engagement.events(currentEngagementId), "events", []);
  const setAgentActions = engagementFieldSetter(
    "agentActions",
    engagement.agentActions(currentEngagementId),
    "candidates",
    [],
  );
  const setAgentActionMetrics = engagementFieldSetter(
    "agentActionMetrics",
    engagement.agentActions(currentEngagementId),
    "metrics",
    {},
  );
  const setEngagementReport = engagementSetter(
    "engagementReport",
    engagement.report(currentEngagementId, responseLanguage),
    null,
  );
  const setOperatorIntakeHistory = engagementSetter(
    "operatorIntakeHistory",
    engagement.operatorIntake(currentEngagementId),
    null,
  );
  const setQuotaState = engagementSetter("quotaState", engagement.quotas(currentEngagementId), null);

  function resetServerWorkspace() {
    // "New conversation" must clear every engagement-scoped query (runtime,
    // cockpit, missions, conversations, host runs, evidence, etc.), not only
    // the three roots keyed by the previous selection.  Leaving the previous
    // runtime-session cockpit in the cache kept the header/task-status panel
    // showing the previous "测试任务编排" conversation after the reset.
    queryClient.removeQueries({ queryKey: ["netsec", "engagement"] });
    // Mission and conversation projections are keyed independently because
    // they are shared by the task switcher and report views. A blank new
    // conversation must not retain the previous selected task's detail or
    // timeline while those selectors are being cleared.
    queryClient.removeQueries({ queryKey: ["netsec", "mission"] });
    queryClient.removeQueries({ queryKey: ["netsec", "conversation"] });
  }

  return {
    setHealth,
    setSystemStatus,
    setModelProvider,
    setRoleProfiles,
    setModelProviderCapabilities,
    setMcpConnectorConfig,
    setEngagements,
    setMissions,
    setAgentConversations,
    setPassiveTools,
    setWebTools,
    setKnowledgeCatalog,
    setKnowledgeIndexRuns,
    setApprovedSkills,
    setSkillDrafts,
    setMissionDetail,
    setConversationTimeline,
    setActionRequests,
    setMissionReport,
    setSelectedSkillRefs,
    setSelectedKnowledgeRefs,
    setAssets,
    setFlowState,
    setWebAssessment,
    setAssetGraph,
    setEvidenceRefs,
    setAgentFrameworkState,
    setAgentFrameworkRuns,
    setAgentRuntime,
    setRuntimeDispatchJobs,
    setRuntimeWorkerPool,
    setRuntimeWorkerPoolRunners,
    setConversationMemory,
    setHostEvidenceSyncs,
    setHostRuns,
    setEvents,
    setAgentActions,
    setAgentActionMetrics,
    setEngagementReport,
    setOperatorIntakeHistory,
    setQuotaState,
    resetServerWorkspace,
  };
}

function resolveNext<T>(next: SetStateAction<T>, current: T): T {
  return typeof next === "function" ? (next as (value: T) => T)(current) : next;
}

function directSetter<T>(queryClient: ReturnType<typeof useQueryClient>, queryKey: QueryKey, fallback: T): Setter<T> {
  return (next) => {
    queryClient.setQueryData<T>(queryKey, (current) => resolveNext(next, current === undefined ? fallback : current));
  };
}

function fieldSetter<T>(
  queryClient: ReturnType<typeof useQueryClient>,
  queryKey: QueryKey,
  field: string,
  fallback: T,
): Setter<T> {
  return (next) => {
    queryClient.setQueryData<Record<string, unknown>>(queryKey, (current) => {
      const existing = current || {};
      const currentValue = (existing[field] as T | undefined) ?? fallback;
      return { ...existing, [field]: resolveNext(next, currentValue) };
    });
  };
}

function noopSetter<T>(): Setter<T> {
  return () => undefined;
}
