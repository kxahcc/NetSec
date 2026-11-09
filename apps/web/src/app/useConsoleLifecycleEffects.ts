import { useEffect, useRef } from "react";

import { type Locale } from "../i18n";
import type { WorkspaceId } from "../product/workspaces";
import {
  CONVERSATION_STORAGE_KEY,
  RUNTIME_SESSION_STORAGE_KEY,
  STORAGE_KEY,
  preferredRuntimeSession,
  preferredRuntimeTaskId,
} from "../app-support";
import type { useConsoleDerivedState } from "./useConsoleDerivedState";
import type { useConsoleLocalState } from "./useConsoleLocalState";
import type { useConsoleRemoteState } from "./useConsoleRemoteState";

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
type ConsoleLocalState = ReturnType<typeof useConsoleLocalState>;
type ConsoleRemoteState = ReturnType<typeof useConsoleRemoteState>;
type ConsoleDerivedState = ReturnType<typeof useConsoleDerivedState>;

export function useConsoleLifecycleEffects({
  locale,
  activeWorkspace,
  t,
  L,
  localState,
  remoteState,
  derivedState,
  refreshGlobal,
  refreshLocalizedDefaults,
  loadHostRunRecovery,
  loadHostEvidenceSyncDetail,
  resetEventFeedCursor,
}: {
  locale: Locale;
  activeWorkspace: WorkspaceId;
  t: (key: string, params?: Record<string, string | number | boolean>) => string;
  L: Localizer;
  localState: ConsoleLocalState;
  remoteState: ConsoleRemoteState;
  derivedState: ConsoleDerivedState;
  refreshGlobal: (options?: { attemptApiFallback?: boolean }) => Promise<void>;
  refreshLocalizedDefaults: () => void;
  loadHostRunRecovery: (engagementId?: string, runId?: string) => Promise<void>;
  loadHostEvidenceSyncDetail: (engagementId?: string, syncId?: string) => Promise<void>;
  resetEventFeedCursor: () => void;
}) {
  const {
    currentEngagementId,
    setCurrentEngagementId,
    selectedMissionId,
    setSelectedMissionId,
    selectedConversationId,
    setSelectedConversationId,
    blankConversationIntent,
    setSelectedHostRunId,
    selectedHostEvidenceSyncId,
    setSelectedHostEvidenceSyncId,
    selectedHostRunId,
    setRecoveryNotice,
    setEventFeedStatus,
    setSelectedMemoryId,
    setSelectedRuntimeSessionId,
    selectedRuntimeSessionId,
    preferredConversationSessionId,
    selectedRuntimeTaskId,
    setRuntimeSessionForm,
    setSelectedRuntimeTaskId,
    setRuntimeWorkerPoolForm,
    setAgentContextNotice,
    setMemoryNotice,
    setModelForm,
    setRoleModelForm,
    setSelectedMcpConnectorId,
    selectedMcpConnectorId,
    setMcpConnectorForm,
    setSelectedMcpToolName,
  } = localState;
  const {
    assets,
    setSelectedAssetIds,
    hostRuns,
    setHostRunRecovery,
    hostEvidenceSyncs,
    setSelectedHostEvidenceSyncDetail,
    setLastWebProbe,
    setAgentActionRetryPreview,
    setAgentContext,
    setAgentToolCatalog,
    setLastAgentFrameworkRun,
    agentRuntime,
    setLastRuntimeDispatch,
    setLastRuntimeDispatchLoop,
    runtimeWorkerPool,
    setLastRuntimeWorkerPoolTick,
    setWorkerPoolServicePreflight,
    conversationMemory,
    setProposalEvaluation,
    modelProvider,
    agentConversations,
    missions,
    engagements,
    engagementCatalogLoaded,
    engagementConversationsLoaded,
  } = remoteState;
  const {
    hostEvidenceSyncsForSelectedRun,
    selectedMcpConnector,
    selectedRoleProfile,
    mcpConnectors,
    mcpToolSchemas,
  } = derivedState;
  const restoredSelectionChecked = useRef(false);

  useEffect(() => {
    if (typeof window !== "undefined") {
      window.localStorage.setItem(STORAGE_KEY, currentEngagementId);
    }
  }, [currentEngagementId]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    if (selectedConversationId) {
      window.localStorage.setItem(CONVERSATION_STORAGE_KEY, selectedConversationId);
    } else {
      window.localStorage.removeItem(CONVERSATION_STORAGE_KEY);
    }
  }, [selectedConversationId]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    // Persist the Cockpit binding too: restoring the project but not the session
    // made a reload look like a brand-new task even though work was running.
    if (selectedRuntimeSessionId) {
      window.localStorage.setItem(RUNTIME_SESSION_STORAGE_KEY, selectedRuntimeSessionId);
    } else {
      window.localStorage.removeItem(RUNTIME_SESSION_STORAGE_KEY);
    }
  }, [selectedRuntimeSessionId]);

  useEffect(() => {
    if (!engagementCatalogLoaded) return;
    // A "new conversation" intent clears the persisted selection on purpose;
    // do not immediately auto-select the newest project and jump the user
    // back into a paused/old conversation.
    if (blankConversationIntent) return;
    // Keep a valid persisted selection (it may outlive an in-memory control
    // plane restart).  With no selection, or when the stored engagement no
    // longer exists, fall back to the most recent project so report/assets/
    // host/deep-test pages open with data instead of a blank "no task"
    // placeholder.  Pages that need a specific mission resolve it from the
    // mission catalog themselves.
    if (currentEngagementId && engagements.some((engagement) => engagement.engagement_id === currentEngagementId)) return;
    // An empty catalog is not proof that the selected project disappeared: a
    // control-plane restart can briefly answer with no engagements. Falling
    // back to the "newest project" here silently reset the operator's scope and
    // jumped the report / deep-test pages onto another project's ASM/Host
    // mission. Wait for a non-empty catalog instead.
    if (!engagements.length) return;

    setSelectedConversationId("");
    setSelectedMissionId("");
    setSelectedHostRunId("");
    setSelectedRuntimeSessionId("");
    setSelectedRuntimeTaskId("");
    // Prefer the newest project: the default was engagements[0], which is the
    // oldest created project. Old large projects (many events) made the report
    // and dashboard first paint slow (observed: R10-D4 with 7MB event stream).
    const newest =
      engagements.length > 1
        ? engagements.reduce((best, item) =>
            new Date(item.created_at).getTime() > new Date(best.created_at).getTime() ? item : best,
          )
        : engagements[0];
    setCurrentEngagementId(newest?.engagement_id || "");
  }, [
    currentEngagementId,
    engagementCatalogLoaded,
    engagements,
    blankConversationIntent,
    setCurrentEngagementId,
    setSelectedConversationId,
    setSelectedHostRunId,
    setSelectedMissionId,
    setSelectedRuntimeSessionId,
    setSelectedRuntimeTaskId,
  ]);

  useEffect(() => {
    // The report page owns its scope through the task switcher (project vs
    // mission). A lifecycle-driven conversation sync would silently jump the
    // report back to the last mission, so it is disabled there.
    const SCOPE_OWNING_WORKSPACES = new Set(["runtime", "assets", "host", "deeptest", "reports"]);
    if (SCOPE_OWNING_WORKSPACES.has(activeWorkspace)) return;
    if (blankConversationIntent) return;
    const persistedConversation = agentConversations.find(
      (conversation) => conversation.conversation_id === selectedConversationId,
    );
    if (!persistedConversation) {
      // The global conversation catalog is intentionally cached across
      // projects. A just-created task has an authoritative conversation ID
      // before its engagement-scoped catalog finishes its first request, so
      // clearing here would bind the Cockpit back to an unrelated old task.
      if (engagementCatalogLoaded && engagementConversationsLoaded) {
        setSelectedConversationId("");
      }
      return;
    }
    if (
      engagementCatalogLoaded &&
      !engagements.some((engagement) => engagement.engagement_id === persistedConversation.engagement_id)
    ) {
      setSelectedConversationId("");
      return;
    }
    if (persistedConversation.engagement_id !== currentEngagementId) {
      setCurrentEngagementId(persistedConversation.engagement_id);
    }
    if (persistedConversation.mission_id !== selectedMissionId) {
      setSelectedMissionId(persistedConversation.mission_id);
    }
  }, [
    activeWorkspace,
    agentConversations,
    // currentEngagementId intentionally omitted: this sync should only follow a newly selected conversation, not revert a manual project selection.
    engagementCatalogLoaded,
    engagementConversationsLoaded,
    engagements,
    selectedConversationId,
    selectedMissionId,
    setCurrentEngagementId,
    setSelectedMissionId,
  ]);

  useEffect(() => {
    setSelectedAssetIds((current) => current.filter((assetId) => assets.some((asset) => asset.asset_id === assetId)));
  }, [assets]);

  useEffect(() => {
    if (!hostRuns.length) {
      setSelectedHostRunId("");
      setHostRunRecovery(null);
      setRecoveryNotice(L("generated.prepareOrSelectAHostRunToInspectRecoveryState"));
      return;
    }
    const activeSession = agentRuntime?.sessions?.find((session) => session.session_id === selectedRuntimeSessionId);
    const activeMission = missions.find((mission) => mission.mission_id === selectedMissionId) || null;
    const missionHostRuns = activeMission?.mission_type === "host_pentest"
      ? hostRuns.filter((run) => activeMission.host_run_ids.includes(run.run_id))
      : [];
    setSelectedHostRunId((current) => {
      if (activeSession) {
        const sessionHostRunId = String(activeSession.host_run_id || "");
        if (sessionHostRunId && hostRuns.some((run) => run.run_id === sessionHostRunId)) {
          return sessionHostRunId;
        }
        if (activeSession.agent_role !== "host_pentest") {
          if (activeWorkspace !== "host") return "";
        }
      }
      if (current && hostRuns.some((run) => run.run_id === current)) {
        return current;
      }
      if (activeWorkspace === "host") {
        return missionHostRuns[0]?.run_id || hostRuns[0]?.run_id || "";
      }
      return "";
    });
  }, [activeWorkspace, agentRuntime?.sessions, hostRuns, missions, selectedMissionId, selectedRuntimeSessionId]);

  useEffect(() => {
    if (!hostEvidenceSyncsForSelectedRun.length) {
      setSelectedHostEvidenceSyncId("");
      return;
    }
    setSelectedHostEvidenceSyncId((current) =>
      hostEvidenceSyncsForSelectedRun.some((sync) => sync.sync_id === current)
        ? current
        : hostEvidenceSyncsForSelectedRun[0]?.sync_id || "",
    );
  }, [hostEvidenceSyncsForSelectedRun]);

  useEffect(() => {
    if (!currentEngagementId || !selectedHostEvidenceSyncId) {
      setSelectedHostEvidenceSyncDetail(null);
      return;
    }
    void loadHostEvidenceSyncDetail(currentEngagementId, selectedHostEvidenceSyncId);
  }, [currentEngagementId, selectedHostEvidenceSyncId]);

  useEffect(() => {
    void refreshGlobal({ attemptApiFallback: true });
  }, []);

  useEffect(() => {
    refreshLocalizedDefaults();
  }, [locale]);

  useEffect(() => {
    if (currentEngagementId) {
      setLastWebProbe(null);
      setAgentActionRetryPreview(null);
      setAgentContext(null);
      setAgentToolCatalog(null);
      setLastAgentFrameworkRun(null);
      setLastRuntimeDispatch(null);
      setLastRuntimeDispatchLoop(null);
      setLastRuntimeWorkerPoolTick(null);
      setWorkerPoolServicePreflight(null);
      resetEventFeedCursor();
      setEventFeedStatus({
        lastPollAt: "",
        lastNewEventCount: 0,
        totalEventCount: 0,
        hasMore: false,
        cursorFound: true,
        error: "",
      });
      setSelectedMemoryId("");
      setSelectedRuntimeSessionId(preferredConversationSessionId || selectedConversationId || "");
      setRuntimeSessionForm({ reason: "", includeChildTasks: true, workerPoolControl: "unchanged" });
      setProposalEvaluation(null);
      setAgentContextNotice(t("notice.guidance"));
      setMemoryNotice(t("notice.memory"));
    }
  }, [currentEngagementId]);

  useEffect(() => {
    if (!agentRuntime?.tasks?.length) {
      setSelectedRuntimeTaskId("");
      return;
    }
    setSelectedRuntimeTaskId((current) => {
      return preferredRuntimeTaskId(agentRuntime, current, selectedRuntimeSessionId);
    });
  }, [agentRuntime, selectedRuntimeSessionId]);

  useEffect(() => {
    if (blankConversationIntent) {
      setSelectedRuntimeSessionId("");
      setSelectedRuntimeTaskId("");
      return;
    }
    if (!currentEngagementId) {
      setSelectedRuntimeSessionId("");
      setSelectedRuntimeTaskId("");
      return;
    }
    if (!agentRuntime?.sessions?.length) {
      setSelectedRuntimeSessionId("");
      return;
    }
    const selectedConversationSessionId = agentConversations.find(
      (conversation) => conversation.conversation_id === selectedConversationId,
    )?.session_id;
    const authoritativeSessionId = preferredConversationSessionId || selectedConversationSessionId || selectedConversationId;
    if (
      authoritativeSessionId &&
      agentRuntime.sessions.some((session) => session.session_id === authoritativeSessionId)
    ) {
      setSelectedRuntimeSessionId(authoritativeSessionId);
      setSelectedRuntimeTaskId((current) => preferredRuntimeTaskId(agentRuntime, current, authoritativeSessionId));
      if (preferredConversationSessionId) {
        localState.setPreferredConversationSessionId("");
      }
      return;
    }
    // During persisted Conversation hydration the selected Conversation is the
    // product authority. Do not briefly bind the Cockpit to the supervisor or
    // another Mission while its Runtime session is still loading.
    if (selectedConversationId) {
      // ...but never keep a session id that belongs to another engagement.
      // Opening a Mission from the Task Center used to leave the previous
      // project's (often paused) Host session bound, so the conversation view
      // showed "paused" for a completed ASM mission.
      setSelectedRuntimeSessionId((current) =>
        current && agentRuntime.sessions.some((session) => session.session_id === current) ? current : "",
      );
      setSelectedRuntimeTaskId((current) =>
        current && agentRuntime.tasks?.some((task) => task.task_id === current) ? current : "",
      );
      return;
    }
    setSelectedRuntimeSessionId((current) => {
      const currentSession = agentRuntime.sessions.find((session) => session.session_id === current);
      if (currentSession && ["failed", "cancelled"].includes(currentSession.status)) {
        const latestCompletedHost = agentRuntime.sessions
          .filter(
            (session) =>
              session.agent_role === "host_pentest" &&
              ["completed", "succeeded"].includes(session.status) &&
              Boolean(session.host_run_id) &&
              (!currentSession.context_fingerprint ||
                session.context_fingerprint === currentSession.context_fingerprint),
          )
          .sort((left, right) => right.updated_at.localeCompare(left.updated_at))[0];
        if (latestCompletedHost) return latestCompletedHost.session_id;
      }
      if (currentSession) {
        return current;
      }
      const selectedTaskSession = agentRuntime.tasks.find((task) => task.task_id === selectedRuntimeTaskId)?.session_id;
      if (selectedTaskSession && agentRuntime.sessions.some((session) => session.session_id === selectedTaskSession)) {
        return selectedTaskSession;
      }
      return preferredRuntimeSession(agentRuntime)?.session_id || agentRuntime.sessions[0]?.session_id || "";
    });
  }, [
    agentRuntime,
    agentConversations,
    preferredConversationSessionId,
    selectedConversationId,
    selectedRuntimeTaskId,
    currentEngagementId,
    blankConversationIntent,
  ]);

  useEffect(() => {
    if (restoredSelectionChecked.current || !agentRuntime?.sessions?.length) {
      return;
    }
    restoredSelectionChecked.current = true;
    const selected = agentRuntime.sessions.find(
      (session) => session.session_id === selectedRuntimeSessionId,
    );
    if (!selected || !["failed", "cancelled"].includes(selected.status)) {
      return;
    }
    const latestCompletedHost = agentRuntime.sessions
      .filter(
        (session) =>
          session.agent_role === "host_pentest" &&
          ["completed", "succeeded"].includes(session.status) &&
          (!selected.context_fingerprint ||
            session.context_fingerprint === selected.context_fingerprint),
      )
      .sort((left, right) => right.updated_at.localeCompare(left.updated_at))[0];
    if (latestCompletedHost) {
      setSelectedConversationId(latestCompletedHost.conversation_id);
      setSelectedRuntimeSessionId(latestCompletedHost.session_id);
      setSelectedRuntimeTaskId(latestCompletedHost.root_task_id);
    }
  }, [
    agentRuntime?.sessions,
    selectedRuntimeSessionId,
    setSelectedConversationId,
    setSelectedRuntimeSessionId,
    setSelectedRuntimeTaskId,
  ]);

  useEffect(() => {
    if (!conversationMemory?.items?.length && !conversationMemory?.retained_items?.length) {
      setSelectedMemoryId("");
      return;
    }
    const memoryItems = conversationMemory.retained_items.length ? conversationMemory.retained_items : conversationMemory.items;
    setSelectedMemoryId((current) => {
      if (current && memoryItems.some((item) => item.memory_id === current)) {
        return current;
      }
      return memoryItems[0]?.memory_id || "";
    });
  }, [conversationMemory]);

  useEffect(() => {
    if (!runtimeWorkerPool) {
      return;
    }
    setRuntimeWorkerPoolForm((current) => ({
      ...current,
      enabled: runtimeWorkerPool.policy.enabled,
      paused: runtimeWorkerPool.policy.paused,
      autoReapExpiredLeases: runtimeWorkerPool.policy.auto_reap_expired_leases,
      tickIntervalSeconds: String(runtimeWorkerPool.policy.tick_interval_seconds),
      notes: runtimeWorkerPool.policy.notes || current.notes,
    }));
  }, [runtimeWorkerPool]);

  useEffect(() => {
    const selectedRunBelongsToEngagement = hostRuns.some(
      (run) => run.run_id === selectedHostRunId && run.engagement_id === currentEngagementId,
    );
    if (currentEngagementId && selectedHostRunId && selectedRunBelongsToEngagement) {
      void loadHostRunRecovery(currentEngagementId, selectedHostRunId);
    }
  }, [currentEngagementId, hostRuns, selectedHostRunId]);

  useEffect(() => {
    if (!modelProvider) {
      return;
    }
    setModelForm((current) => ({
      ...current,
      provider: modelProvider.provider || current.provider,
      backend: modelProvider.backend || current.backend,
      model: modelProvider.model || current.model,
      baseUrl: modelProvider.base_url || "",
      apiPath: modelProvider.api_path || "",
      authEnv: modelProvider.auth_env || current.authEnv,
    }));
  }, [modelProvider]);

  useEffect(() => {
    if (!selectedRoleProfile) {
      return;
    }
    setRoleModelForm({
      inheritDefault: selectedRoleProfile.inherit_default,
      provider: selectedRoleProfile.profile_provider || "",
      backend: selectedRoleProfile.profile_backend || "",
      model: selectedRoleProfile.profile_model || "",
      baseUrl: selectedRoleProfile.profile_base_url || "",
      apiPath: selectedRoleProfile.profile_api_path || "",
      authEnv: selectedRoleProfile.profile_auth_env || "",
      apiKey: "",
      clearApiKey: false,
      temperature: selectedRoleProfile.temperature === null ? "" : String(selectedRoleProfile.temperature),
      maxContextTokens: selectedRoleProfile.max_context_tokens === null ? "" : String(selectedRoleProfile.max_context_tokens),
      maxOutputTokens: selectedRoleProfile.max_output_tokens === null ? "" : String(selectedRoleProfile.max_output_tokens),
      perRunTokenBudget: selectedRoleProfile.per_run_token_budget === null ? "" : String(selectedRoleProfile.per_run_token_budget),
      maxToolCalls: selectedRoleProfile.max_tool_calls === null ? "" : String(selectedRoleProfile.max_tool_calls),
      fallbackChainJson: JSON.stringify(selectedRoleProfile.fallback_routes || [], null, 2),
      notes: selectedRoleProfile.notes || "",
    });
  }, [selectedRoleProfile]);

  useEffect(() => {
    if (!mcpConnectors.length) {
      setSelectedMcpConnectorId("");
      return;
    }
    setSelectedMcpConnectorId((current) =>
      current && mcpConnectors.some((connector) => connector.server_id === current)
        ? current
        : mcpConnectors[0]?.server_id || "",
    );
  }, [mcpConnectors]);

  useEffect(() => {
    if (!selectedMcpConnector) {
      return;
    }
    setMcpConnectorForm({
      serverId: selectedMcpConnector.server_id,
      enabled: selectedMcpConnector.enabled,
        transport: selectedMcpConnector.transport,
        commandJson: JSON.stringify(selectedMcpConnector.command || [], null, 2),
        url: selectedMcpConnector.url || "",
        riskLevel: selectedMcpConnector.risk_level,
      promptHint: selectedMcpConnector.prompt_hint || "",
      notes: selectedMcpConnector.notes || "",
      approvalStatus: selectedMcpConnector.approval_status,
    });
  }, [selectedMcpConnector]);

  useEffect(() => {
    if (!selectedMcpConnectorId || !mcpToolSchemas.length) {
      setSelectedMcpToolName("");
      return;
    }
    const connectorSchemas = mcpToolSchemas.filter((schema) => schema.server_id === selectedMcpConnectorId);
    setSelectedMcpToolName((current) =>
      current && connectorSchemas.some((schema) => schema.tool_name === current)
        ? current
        : connectorSchemas[0]?.tool_name || "",
    );
  }, [mcpToolSchemas, selectedMcpConnectorId]);

  // Keep the sync list visible in dependency-aware builds; hostEvidenceSyncs
  // invalidates derived hostEvidenceSyncsForSelectedRun.
  void hostEvidenceSyncs;
}
