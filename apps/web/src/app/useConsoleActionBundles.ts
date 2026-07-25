import type { QueryClient } from "@tanstack/react-query";

import { useActionFeedback } from "../product/feedback";
import type { Locale } from "../i18n";
import { useAgentActionQueueActions } from "./useAgentActionQueueActions";
import { useAgentFrameworkActions } from "./useAgentFrameworkActions";
import { useAgentSupportActions } from "./useAgentSupportActions";
import { useAssetHostActions } from "./useAssetHostActions";
import type { useConsoleDerivedState } from "./useConsoleDerivedState";
import type { useConsoleLabels } from "./useConsoleLabels";
import type { useConsoleLocalState } from "./useConsoleLocalState";
import type { useConsoleRemoteState } from "./useConsoleRemoteState";
import { useEngagementWorkflowActions } from "./useEngagementWorkflowActions";
import { useHostRecoveryActions } from "./useHostRecoveryActions";
import { useKnowledgeActions } from "./useKnowledgeActions";
import { useRuntimeActions } from "./useRuntimeActions";
import type { useRunAction } from "./useRunAction";
import { useSettingsActions } from "./useSettingsActions";
import { useSkillActions } from "./useSkillActions";

type Localizer = (zh: string, en: string) => string;
type ConsoleLocalState = ReturnType<typeof useConsoleLocalState>;
type ConsoleRemoteState = ReturnType<typeof useConsoleRemoteState>;
type ConsoleDerivedState = ReturnType<typeof useConsoleDerivedState>;
type ConsoleLabels = ReturnType<typeof useConsoleLabels>;
type RunAction = ReturnType<typeof useRunAction>;
type Feedback = ReturnType<typeof useActionFeedback>;

export function useConsoleActionBundles({
  L,
  locale,
  responseLanguage,
  t,
  queryClient,
  feedback,
  localState,
  remoteState,
  derivedState,
  labels,
  runAction,
  refreshGlobal,
  refreshMission,
  refreshEngagement,
  setActiveWorkspace,
}: {
  L: Localizer;
  locale: Locale;
  responseLanguage: string;
  t: (key: string, params?: Record<string, string | number | boolean>) => string;
  queryClient: QueryClient;
  feedback: Feedback;
  localState: ConsoleLocalState;
  remoteState: ConsoleRemoteState;
  derivedState: ConsoleDerivedState;
  labels: ConsoleLabels;
  runAction: RunAction;
  refreshGlobal: (options?: { attemptApiFallback?: boolean }) => Promise<void>;
  refreshMission: (missionId?: string, conversationId?: string) => Promise<void>;
  refreshEngagement: (engagementId?: string, options?: { silent?: boolean; includeEvents?: boolean }) => Promise<void>;
  setActiveWorkspace: (workspace: "cockpit" | "assets" | "host" | "reports" | "knowledge" | "skills" | "settings" | "scope" | "validation" | "runtime") => void;
}) {
  const hostRecoveryActions = useHostRecoveryActions({
    L,
    currentEngagementId: localState.currentEngagementId,
    selectedHostRunId: localState.selectedHostRunId,
    selectedHostEvidenceSyncId: localState.selectedHostEvidenceSyncId,
    recoveryCheckpointInput: localState.recoveryCheckpointInput,
    setNotice: localState.setNotice,
    setRecoveryNotice: localState.setRecoveryNotice,
    setHostRunRecovery: remoteState.setHostRunRecovery,
    setHostStageState: remoteState.setHostStageState,
    setLastHostStageRun: remoteState.setLastHostStageRun,
    setSelectedHostEvidenceSyncDetail: remoteState.setSelectedHostEvidenceSyncDetail,
    setSelectedHostEvidenceSyncId: localState.setSelectedHostEvidenceSyncId,
    setHostEvidenceSyncs: remoteState.setHostEvidenceSyncs,
    setEvents: remoteState.setEvents,
    setEvidenceRefs: remoteState.setEvidenceRefs,
    setRecoveryCheckpointInput: localState.setRecoveryCheckpointInput,
    setHostRuns: remoteState.setHostRuns,
    refreshGlobal,
    refreshEngagement,
  });

  const engagementWorkflowActions = useEngagementWorkflowActions({
    L,
    locale,
    responseLanguage,
    t,
    queryClient,
    localState,
    remoteState,
    runAction,
    intakeStartPhaseLabel: labels.intakeStartPhaseLabel,
    refreshGlobal,
    refreshMission,
    refreshEngagement,
    loadHostRunRecovery: hostRecoveryActions.loadHostRunRecovery,
    setActiveWorkspace,
  });

  const agentFrameworkActions = useAgentFrameworkActions({
    currentEngagementId: localState.currentEngagementId,
    form: localState.agentFrameworkRunForm,
    L,
    setLastAgentFrameworkRun: remoteState.setLastAgentFrameworkRun,
    setAgentFrameworkState: remoteState.setAgentFrameworkState,
    setAgentFrameworkNotice: localState.setAgentFrameworkNotice,
    refreshEngagement,
  });

  const runtimeActions = useRuntimeActions({
    currentEngagementId: localState.currentEngagementId,
    selectedAssetIds: remoteState.selectedAssetIds,
    selectedHostRunId: localState.selectedHostRunId,
    selectedRuntimeTaskId: localState.selectedRuntimeTaskId,
    selectedConversationId: localState.selectedConversationId,
    selectedRuntimeTask: derivedState.selectedRuntimeTask,
    selectedRuntimeSessionId: localState.selectedRuntimeSessionId,
    selectedRuntimeSession: derivedState.selectedRuntimeSession,
    selectedRuntimeSessionTaskId: derivedState.selectedRuntimeSessionTaskId,
    flowCurrentPhase: remoteState.flowState?.current_phase || null,
    runtimeCurrentPhase: remoteState.agentRuntime?.current_phase || null,
    runtimeTaskDraft: localState.runtimeTaskDraft,
    runtimeTaskUpdate: localState.runtimeTaskUpdate,
    runtimeLeaseForm: localState.runtimeLeaseForm,
    runtimeWorkerReportForm: localState.runtimeWorkerReportForm,
    runtimePlanForm: localState.runtimePlanForm,
    runtimeClaimForm: localState.runtimeClaimForm,
    runtimeSchedulerForm: localState.runtimeSchedulerForm,
    runtimeDispatchForm: localState.runtimeDispatchForm,
    runtimeWorkerPoolForm: localState.runtimeWorkerPoolForm,
    workerPoolPreflightForm: localState.workerPoolPreflightForm,
    runtimeSessionForm: localState.runtimeSessionForm,
    L,
    setNotice: localState.setNotice,
    setRuntimeNotice: localState.setRuntimeNotice,
    setRecoveryNotice: localState.setRecoveryNotice,
    setAgentRuntime: remoteState.setAgentRuntime,
    setSelectedRuntimeTaskId: localState.setSelectedRuntimeTaskId,
    setSelectedConversationId: localState.setSelectedConversationId,
    setSelectedRuntimeSessionId: localState.setSelectedRuntimeSessionId,
    setRuntimeTaskDraft: localState.setRuntimeTaskDraft,
    setRuntimeTaskUpdate: localState.setRuntimeTaskUpdate,
    setRuntimeLeaseForm: localState.setRuntimeLeaseForm,
    setRuntimeWorkerPool: remoteState.setRuntimeWorkerPool,
    setLastRuntimeDispatch: remoteState.setLastRuntimeDispatch,
    setLastRuntimeDispatchLoop: remoteState.setLastRuntimeDispatchLoop,
    setLastRuntimeWorkerPoolTick: remoteState.setLastRuntimeWorkerPoolTick,
    setWorkerPoolServicePreflight: remoteState.setWorkerPoolServicePreflight,
    setRuntimeSessionCockpit: remoteState.setRuntimeSessionCockpit,
    setLastRuntimeTaskExecutionEnvelope: remoteState.setLastRuntimeTaskExecutionEnvelope,
    setLastRuntimeTaskToolLoop: remoteState.setLastRuntimeTaskToolLoop,
    refreshEngagement,
    refreshMission,
    refreshGlobal,
  });

  const knowledgeActions = useKnowledgeActions({
    L,
    currentEngagementId: localState.currentEngagementId,
    selectedMissionId: localState.selectedMissionId,
    selectedConversationId: localState.selectedConversationId,
    selectedKnowledgeRefs: remoteState.selectedKnowledgeRefs,
    knowledgeForm: localState.knowledgeForm,
    knowledgeOnlineForm: localState.knowledgeOnlineForm,
    selectedAssets: derivedState.selectedAssets,
    assetForm: localState.assetForm,
    webAssessment: remoteState.webAssessment,
    setKnowledgeHits: remoteState.setKnowledgeHits,
    setSelectedKnowledgeRefs: remoteState.setSelectedKnowledgeRefs,
    setKnowledgeCatalog: remoteState.setKnowledgeCatalog,
    setKnowledgeIndexRuns: remoteState.setKnowledgeIndexRuns,
    setLastOnlineSearch: remoteState.setLastOnlineSearch,
    setKnowledgeVersionState: localState.setKnowledgeVersionState,
    setKnowledgeNotice: localState.setKnowledgeNotice,
  });

  const skillActions = useSkillActions({
    L,
    currentEngagementId: localState.currentEngagementId,
    selectedAssets: derivedState.selectedAssets,
    assetForm: localState.assetForm,
    engagementForm: localState.engagementForm,
    webAssessment: remoteState.webAssessment,
    skillForm: localState.skillForm,
    skillLifecycleForm: localState.skillLifecycleForm,
    setSkillLifecycleForm: localState.setSkillLifecycleForm,
    approvedSkills: remoteState.approvedSkills,
    skillDrafts: remoteState.skillDrafts,
    setSkillRecommendations: remoteState.setSkillRecommendations,
    setSkillDrafts: remoteState.setSkillDrafts,
    setSkillEvaluations: remoteState.setSkillEvaluations,
    setLastSkillExport: remoteState.setLastSkillExport,
    setSkillVersionState: remoteState.setSkillVersionState,
    setSkillNotice: localState.setSkillNotice,
    refreshGlobal,
  });

  const agentActionQueueActions = useAgentActionQueueActions({
    L,
    currentEngagementId: localState.currentEngagementId,
    setNotice: localState.setNotice,
    setLastWebProbe: remoteState.setLastWebProbe,
    setAgentActionRetryPreview: remoteState.setAgentActionRetryPreview,
    setSelectedHostRunId: localState.setSelectedHostRunId,
    setRecoveryCheckpointInput: localState.setRecoveryCheckpointInput,
    setHostRuns: remoteState.setHostRuns,
    setHostRunRecovery: remoteState.setHostRunRecovery,
    setSelectedHostEvidenceSyncDetail: remoteState.setSelectedHostEvidenceSyncDetail,
    setSelectedHostEvidenceSyncId: localState.setSelectedHostEvidenceSyncId,
    setAgentRuntime: remoteState.setAgentRuntime,
    setSelectedRuntimeTaskId: localState.setSelectedRuntimeTaskId,
    focusRuntimeTask: runtimeActions.focusRuntimeTask,
    loadHostRunRecovery: hostRecoveryActions.loadHostRunRecovery,
    afterMutation: engagementWorkflowActions.afterMutation,
  });

  const assetHostActions = useAssetHostActions({
    L,
    currentEngagementId: localState.currentEngagementId,
    selectedAssetIds: remoteState.selectedAssetIds,
    selectedSkillRefs: remoteState.selectedSkillRefs,
    selectedHostRunId: localState.selectedHostRunId,
    actionRequests: remoteState.actionRequests,
    decideActionRequest: engagementWorkflowActions.decideActionRequest,
    assetForm: localState.assetForm,
    passiveForm: localState.passiveForm,
    probeForm: localState.probeForm,
    setLastWebProbe: remoteState.setLastWebProbe,
    setHandoffPreview: localState.setHandoffPreview,
    setSelectedHostRunId: localState.setSelectedHostRunId,
    setHostRuns: remoteState.setHostRuns,
    setHostRunRecovery: remoteState.setHostRunRecovery,
    setHostStageState: remoteState.setHostStageState,
    setLastHostStageRun: remoteState.setLastHostStageRun,
    setRecoveryNotice: localState.setRecoveryNotice,
    setActiveWorkspace,
    refreshEngagement,
    afterMutation: engagementWorkflowActions.afterMutation,
    notifySuccess: (message) => feedback.success(message),
  });

  const agentSupportActions = useAgentSupportActions({
    L,
    currentEngagementId: localState.currentEngagementId,
    selectedMissionId: localState.selectedMissionId,
    selectedConversationId: localState.selectedConversationId,
    selectedGraphRunId:
      remoteState.missionDetail?.conversations.find(
        (conversation) => conversation.conversation_id === localState.selectedConversationId,
      )?.active_graph_run_id ||
      remoteState.missionDetail?.mission.active_graph_run_id ||
      "",
    selectedHostRunId: localState.selectedHostRunId,
    selectedAssetIds: remoteState.selectedAssetIds,
    selectedMemoryItem: derivedState.selectedMemoryItem,
    agentAutonomyOverride: localState.agentAutonomyOverride,
    responseLanguage,
    proposalForm: localState.proposalForm,
    memoryForm: localState.memoryForm,
    engagementForm: localState.engagementForm,
    assetForm: localState.assetForm,
    probeForm: localState.probeForm,
    flowState: remoteState.flowState,
    setAgentContext: remoteState.setAgentContext,
    setAgentToolCatalog: remoteState.setAgentToolCatalog,
    setAgentContextNotice: localState.setAgentContextNotice,
    setResourceReadBusyUri: localState.setResourceReadBusyUri,
    setResourceReadResult: remoteState.setResourceReadResult,
    setProposalEvaluation: remoteState.setProposalEvaluation,
    setSelectedMemoryId: localState.setSelectedMemoryId,
    setMemoryForm: localState.setMemoryForm,
    setConversationMemory: remoteState.setConversationMemory,
    setMemoryNotice: localState.setMemoryNotice,
    setFlowEval: remoteState.setFlowEval,
    setNotice: localState.setNotice,
    refreshEngagement,
  });

  const settingsActions = useSettingsActions({
    L,
    selectedModelRole: localState.selectedModelRole,
    modelForm: localState.modelForm,
    setModelForm: localState.setModelForm,
    roleModelForm: localState.roleModelForm,
    setRoleModelForm: localState.setRoleModelForm,
    setModelProvider: remoteState.setModelProvider,
    setRoleProfiles: remoteState.setRoleProfiles,
    setModelProviderCapabilities: remoteState.setModelProviderCapabilities,
    setModelProviderCheck: remoteState.setModelProviderCheck,
    selectedMcpConnectorId: localState.selectedMcpConnectorId,
    setSelectedMcpConnectorId: localState.setSelectedMcpConnectorId,
    selectedMcpToolName: localState.selectedMcpToolName,
    setSelectedMcpToolName: localState.setSelectedMcpToolName,
    mcpConnectorForm: localState.mcpConnectorForm,
    mcpProbeForm: localState.mcpProbeForm,
    mcpToolSchemaForm: localState.mcpToolSchemaForm,
    mcpToolCallForm: localState.mcpToolCallForm,
    setMcpConnectorConfig: remoteState.setMcpConnectorConfig,
    setMcpProbeResult: remoteState.setMcpProbeResult,
    setMcpToolCallResult: remoteState.setMcpToolCallResult,
    currentEngagementId: localState.currentEngagementId,
    selectedAssetIds: remoteState.selectedAssetIds,
    setNotice: localState.setNotice,
    shortStatusLabel: labels.shortStatusLabel,
    inspectAgentToolCatalog: agentSupportActions.inspectAgentToolCatalog,
    refreshEngagement,
  });

  const workspaceActions = {
    ...hostRecoveryActions,
    ...engagementWorkflowActions,
    ...agentFrameworkActions,
    ...runtimeActions,
    ...knowledgeActions,
    ...skillActions,
    ...agentActionQueueActions,
    ...assetHostActions,
    ...agentSupportActions,
    ...settingsActions,
  };

  return {
    hostRecoveryActions,
    engagementWorkflowActions,
    agentFrameworkActions,
    runtimeActions,
    knowledgeActions,
    skillActions,
    agentActionQueueActions,
    assetHostActions,
    agentSupportActions,
    settingsActions,
    workspaceActions,
  };
}
