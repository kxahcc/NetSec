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
    selectedMissionId: localState.selectedMissionId,
    selectedConversationId: localState.selectedConversationId,
    responseLanguage: locale,
    activeWorkspace,
    selectedRuntimeSessionId: localState.selectedRuntimeSessionId,
    selectedRuntimeSessionTaskId: localState.selectedRuntimeTaskId,
  });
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
    hostStageState: remoteState.hostStageState,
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
