import { useEffect, useRef } from "react";

import type { Locale } from "../i18n";
import type { WorkspaceId } from "../product/workspaces";
import { useConsoleDerivedState } from "./useConsoleDerivedState";
import { useConsoleLocalState } from "./useConsoleLocalState";
import { useConsoleRemoteState } from "./useConsoleRemoteState";

export function useConsoleStateGraph({
  locale,
  t,
  activeWorkspace,
}: {
  locale: Locale;
  t: (key: string, params?: Record<string, string | number | boolean>) => string;
  activeWorkspace: WorkspaceId;
}) {
  const localState = useConsoleLocalState({ t });
  const remoteState = useConsoleRemoteState({
    currentEngagementId: localState.currentEngagementId,
    blankConversationIntent: localState.blankConversationIntent,
    selectedMissionId: localState.selectedMissionId,
    selectedConversationId: localState.selectedConversationId,
    responseLanguage: locale,
    activeWorkspace,
    selectedRuntimeSessionId: localState.selectedRuntimeSessionId,
    selectedRuntimeSessionTaskId: "",
  });
  // Populate the default model form from the loaded provider exactly once.
  // The form is initialized with hard-coded placeholder values (a long-standing
  // gap that made the settings page show "not configured" until a save); after
  // the first provider load we fill the real saved route and global budgets.
  const modelFormSynced = useRef(false);
  useEffect(() => {
    const provider = remoteState.modelProvider;
    if (!provider || modelFormSynced.current) return;
    modelFormSynced.current = true;
    localState.setModelForm({
      provider: provider.provider,
      backend: provider.backend,
      model: provider.model,
      baseUrl: provider.base_url ?? "",
      apiPath: provider.api_path ?? "",
      authEnv: provider.auth_env ?? "",
      apiKey: "",
      globalUncachedTokenBudget: provider.global_uncached_token_budget
        ? String(provider.global_uncached_token_budget)
        : "",
      globalCostBudgetUsd: provider.global_cost_budget_usd
        ? String(provider.global_cost_budget_usd)
        : "",
    });
  }, [remoteState.modelProvider, localState.setModelForm]);

  const derivedState = useConsoleDerivedState({
    assets: remoteState.assets,
    selectedAssetIds: remoteState.selectedAssetIds,
    engagements: remoteState.engagements,
    currentEngagementId: localState.currentEngagementId,
    quotaState: remoteState.quotaState,
    roleProfiles: remoteState.roleProfiles,
    selectedModelRole: localState.selectedModelRole,
    mcpConnectorConfig: remoteState.mcpConnectorConfig,
    selectedMcpConnectorId: localState.selectedMcpConnectorId,
    selectedMcpToolName: localState.selectedMcpToolName,
    modelProvider: remoteState.modelProvider,
    hostRuns: remoteState.hostRuns,
    selectedHostRunId: localState.selectedHostRunId,
    hostTargetLoopState: remoteState.hostTargetLoopState,
    evidenceRefs: remoteState.evidenceRefs,
    hostEvidenceSyncs: remoteState.hostEvidenceSyncs,
    selectedHostEvidenceSyncId: localState.selectedHostEvidenceSyncId,
    selectedHostEvidenceSyncDetail: remoteState.selectedHostEvidenceSyncDetail,
    hostRunRecovery: remoteState.hostRunRecovery,
    hostEvidenceArtifactSearch: localState.hostEvidenceArtifactSearch,
    hostEvidenceArtifactScope: localState.hostEvidenceArtifactScope,
    webAssessment: remoteState.webAssessment,
    agentToolCatalog: remoteState.agentToolCatalog,
    agentContext: remoteState.agentContext,
    agentRuntime: remoteState.agentRuntime,
    selectedRuntimeTaskId: localState.selectedRuntimeTaskId,
    selectedRuntimeSessionId: localState.selectedRuntimeSessionId,
    conversationMemory: remoteState.conversationMemory,
    selectedMemoryId: localState.selectedMemoryId,
    passiveTools: remoteState.passiveTools,
    webTools: remoteState.webTools,
  });

  return {
    localState,
    remoteState,
    derivedState,
  };
}
