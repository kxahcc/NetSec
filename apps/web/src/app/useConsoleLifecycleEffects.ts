import { useEffect, useRef } from "react";

import { api } from "../api";
import { type Locale } from "../i18n";
import {
  CONVERSATION_STORAGE_KEY,
  STORAGE_KEY,
  exampleArgumentsFromJsonSchema,
  preferredRuntimeSession,
  preferredRuntimeTaskId,
} from "../app-support";
import type { AgentRuntimeSessionCockpitResponse } from "../types";
import type { useConsoleDerivedState } from "./useConsoleDerivedState";
import type { useConsoleLocalState } from "./useConsoleLocalState";
import type { useConsoleRemoteState } from "./useConsoleRemoteState";

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
type ConsoleLocalState = ReturnType<typeof useConsoleLocalState>;
type ConsoleRemoteState = ReturnType<typeof useConsoleRemoteState>;
type ConsoleDerivedState = ReturnType<typeof useConsoleDerivedState>;

export function useConsoleLifecycleEffects({
  locale,
  t,
  L,
  localState,
  remoteState,
  derivedState,
  refreshGlobal,
  refreshEngagement,
  refreshLocalizedDefaults,
  loadHostRunRecovery,
  loadHostEvidenceSyncDetail,
  resetEventFeedCursor,
}: {
  locale: Locale;
  t: (key: string, params?: Record<string, string | number | boolean>) => string;
  L: Localizer;
  localState: ConsoleLocalState;
  remoteState: ConsoleRemoteState;
  derivedState: ConsoleDerivedState;
  refreshGlobal: (options?: { attemptApiFallback?: boolean }) => Promise<void>;
  refreshEngagement: (engagementId?: string, options?: { silent?: boolean; includeEvents?: boolean }) => Promise<void>;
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
    setRuntimeNotice,
    setAgentContextNotice,
    setMemoryNotice,
    setModelForm,
    setRoleModelForm,
    setSelectedMcpConnectorId,
    selectedMcpConnectorId,
    setMcpConnectorForm,
    setSelectedMcpToolName,
    setMcpToolSchemaForm,
    setMcpToolCallForm,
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
    setAgentFrameworkState,
    setAgentFrameworkRuns,
    setLastAgentFrameworkRun,
    setAgentRuntime,
    agentRuntime,
    setLastRuntimeDispatch,
    setLastRuntimeDispatchLoop,
    setRuntimeDispatchJobs,
    setRuntimeWorkerPool,
    runtimeWorkerPool,
    setLastRuntimeWorkerPoolTick,
    setWorkerPoolServicePreflight,
    setConversationMemory,
    conversationMemory,
    setQuotaState,
    setEvents,
    setRuntimeSessionCockpit,
    setProposalEvaluation,
    modelProvider,
    agentConversations,
  } = remoteState;
  const {
    hostEvidenceSyncsForSelectedRun,
    selectedRuntimeSessionTaskId,
    selectedMcpConnector,
    selectedRoleProfile,
    mcpConnectors,
    mcpToolSchemas,
    selectedMcpToolSchema,
  } = derivedState;
  const localeHydrated = useRef(false);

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
    if (!selectedConversationId) return;
    const persistedConversation = agentConversations.find(
      (conversation) => conversation.conversation_id === selectedConversationId,
    );
    if (!persistedConversation) return;
    if (persistedConversation.engagement_id !== currentEngagementId) {
      setCurrentEngagementId(persistedConversation.engagement_id);
    }
    if (persistedConversation.mission_id !== selectedMissionId) {
      setSelectedMissionId(persistedConversation.mission_id);
    }
  }, [
    agentConversations,
    currentEngagementId,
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
    setSelectedHostRunId((current) => {
      if (activeSession) {
        const sessionHostRunId = String(activeSession.host_run_id || "");
        if (sessionHostRunId && hostRuns.some((run) => run.run_id === sessionHostRunId)) {
          return sessionHostRunId;
        }
        if (activeSession.agent_role !== "host_pentest") {
          return "";
        }
      }
      if (current && hostRuns.some((run) => run.run_id === current)) {
        return current;
      }
      return "";
    });
  }, [agentRuntime?.sessions, hostRuns, selectedRuntimeSessionId]);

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
    if (!localeHydrated.current) {
      localeHydrated.current = true;
      return;
    }
    if (currentEngagementId) {
      void refreshEngagement(currentEngagementId, { silent: true, includeEvents: false });
    }
  }, [locale]);

  useEffect(() => {
    if (currentEngagementId) {
      setLastWebProbe(null);
      setAgentActionRetryPreview(null);
      setAgentContext(null);
      setAgentToolCatalog(null);
      setAgentFrameworkState(null);
      setAgentFrameworkRuns([]);
      setLastAgentFrameworkRun(null);
      setAgentRuntime(null);
      setLastRuntimeDispatch(null);
      setLastRuntimeDispatchLoop(null);
      setRuntimeDispatchJobs([]);
      setRuntimeWorkerPool(null);
      setLastRuntimeWorkerPoolTick(null);
      setWorkerPoolServicePreflight(null);
      setConversationMemory(null);
      setQuotaState(null);
      setEvents([]);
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
      setRuntimeSessionCockpit(null);
      setRuntimeSessionForm({ reason: "", includeChildTasks: true, workerPoolControl: "unchanged" });
      setProposalEvaluation(null);
      setAgentContextNotice(t("notice.guidance"));
      setMemoryNotice(t("notice.memory"));
      // Conversation restoration is background hydration. It must not lock
      // Human Gates or the composer through the shared action busy state.
      void refreshEngagement(currentEngagementId, { silent: true });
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
    if (!agentRuntime?.sessions?.length) {
      setSelectedRuntimeSessionId("");
      setRuntimeSessionCockpit(null);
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
      return;
    }
    setSelectedRuntimeSessionId((current) => {
      if (current && agentRuntime.sessions.some((session) => session.session_id === current)) {
        return current;
      }
      const selectedTaskSession = agentRuntime.tasks.find((task) => task.task_id === selectedRuntimeTaskId)?.session_id;
      if (selectedTaskSession && agentRuntime.sessions.some((session) => session.session_id === selectedTaskSession)) {
        return selectedTaskSession;
      }
      return preferredRuntimeSession(agentRuntime)?.session_id || agentRuntime.sessions[0]?.session_id || "";
    });
  }, [agentRuntime, agentConversations, preferredConversationSessionId, selectedConversationId, selectedRuntimeTaskId]);

  useEffect(() => {
    if (!currentEngagementId || !selectedRuntimeSessionId) {
      setRuntimeSessionCockpit(null);
      return;
    }
    let cancelled = false;
    const taskId = selectedRuntimeSessionTaskId;
    void api
      .agentRuntimeSessionCockpit(currentEngagementId, selectedRuntimeSessionId, taskId)
      .then((payload) => {
        if (cancelled) {
          return;
        }
        const cockpit = payload as AgentRuntimeSessionCockpitResponse;
        setRuntimeSessionCockpit(cockpit);
        setAgentRuntime(cockpit.snapshot);
        setSelectedRuntimeTaskId(cockpit.focus_task.task.task_id);
      })
      .catch((error) => {
        if (!cancelled) {
          const message = error instanceof Error ? error.message : String(error);
          setRuntimeNotice(L("generated.sessionCockpitUnavailable", { value1: message }));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [currentEngagementId, selectedRuntimeSessionId, selectedRuntimeSessionTaskId]);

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
    if (currentEngagementId && selectedHostRunId) {
      void loadHostRunRecovery(currentEngagementId, selectedHostRunId);
    }
  }, [currentEngagementId, selectedHostRunId]);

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
      allowedAgentRoles: selectedMcpConnector.allowed_agent_roles.join(", "),
      phases: selectedMcpConnector.phases.join(", "),
      riskLevel: selectedMcpConnector.risk_level,
      promptHint: selectedMcpConnector.prompt_hint || "",
      notes: selectedMcpConnector.notes || "",
      exposeToLlm: selectedMcpConnector.expose_to_llm,
      requireSchemaReview: selectedMcpConnector.require_schema_review,
      schemaReviewStatus: selectedMcpConnector.schema_review_status,
      approvedToolNames: selectedMcpConnector.approved_tool_names.join(", "),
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

  useEffect(() => {
    if (!selectedMcpToolSchema) {
      return;
    }
    setMcpToolSchemaForm({
      toolName: selectedMcpToolSchema.tool_name,
      title: selectedMcpToolSchema.title || selectedMcpToolSchema.tool_name,
      description: selectedMcpToolSchema.description || "",
      inputSchemaJson: JSON.stringify(selectedMcpToolSchema.input_schema || {}, null, 2),
      outputSchemaJson: JSON.stringify(selectedMcpToolSchema.output_schema || {}, null, 2),
      allowedAgentRoles: selectedMcpToolSchema.allowed_agent_roles.join(", "),
      phases: selectedMcpToolSchema.phases.join(", "),
      riskLevel: selectedMcpToolSchema.risk_level,
      reviewStatus: selectedMcpToolSchema.review_status,
      exposeToLlm: selectedMcpToolSchema.expose_to_llm,
      requiresHumanGate: selectedMcpToolSchema.requires_human_gate,
      requiresPolicyDecision: selectedMcpToolSchema.requires_policy_decision,
      notes: selectedMcpToolSchema.notes || "",
    });
    setMcpToolCallForm((current) => ({
      ...current,
      argumentsJson: exampleArgumentsFromJsonSchema(selectedMcpToolSchema.input_schema || {}),
    }));
  }, [selectedMcpToolSchema]);

  // Keep the sync list visible in dependency-aware builds; hostEvidenceSyncs
  // invalidates derived hostEvidenceSyncsForSelectedRun.
  void hostEvidenceSyncs;
}
