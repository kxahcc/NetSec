import { useQueryClient } from "@tanstack/react-query";
import { Suspense, useEffect } from "react";

import { useI18n } from "../i18n";
import { useConsoleStateGraph } from "./useConsoleStateGraph";
import { useEngagementEventFeed } from "./useEngagementEventFeed";
import { useConsoleLabels } from "./useConsoleLabels";
import { useConsoleDataRefresh } from "./useConsoleDataRefresh";
import { useConsoleActionBundles } from "./useConsoleActionBundles";
import { useConsoleLifecycleEffects } from "./useConsoleLifecycleEffects";
import { useRunAction } from "./useRunAction";
import { useGlobalNotifications } from "./useGlobalNotifications";
import { AppLayout } from "./layout";
import { useActionFeedback } from "../product/feedback";
import { useWorkspaceNavigation } from "../product/workspace-navigation";
import { AppWorkspaceRouter } from "./routes";
import { AuthGate } from "../features/auth/AuthGate";
import { createConsoleWorkspaceElements } from "./consoleWorkspaceElements";
import { WORKSPACE_ITEMS } from "../app-support";

export default function App() {
  const { locale, responseLanguage, t, L } = useI18n();
  useGlobalNotifications();
  const feedback = useActionFeedback();
  const queryClient = useQueryClient();
  const { activeWorkspace, activeWorkspaceItem, setActiveWorkspace } = useWorkspaceNavigation();
  useEffect(() => {
    const handler = () => setActiveWorkspace("settings");
    window.addEventListener("netsec:open-user-management", handler);
    return () => window.removeEventListener("netsec:open-user-management", handler);
  }, [setActiveWorkspace]);
  const labels = useConsoleLabels(t);
  const { localState, remoteState, derivedState } = useConsoleStateGraph({ locale, t, activeWorkspace });
  const {
    currentEngagementId,
    busy,
    eventCursor,
    eventFeedTransport,
    liveEventsEnabled,
    setBusy,
    setEventCursor,
    setEventFeedStatus,
    setNotice,
  } = localState;
  const { agentRuntime, health, modelProvider, operatorIntakeHistory, operatorIntakePlan, setEvents } = remoteState;
  const { hostModelReady } = derivedState;

  const { refreshGlobal, refreshMission, refreshEngagement } = useConsoleDataRefresh({
    currentEngagementId,
    eventFeedTransport,
    localState,
    remoteState,
    responseLanguage,
    t,
    L,
  });
  const runAction = useRunAction({
    feedback,
    t,
    setBusy,
    setNotice,
  });

  const {
    hostRecoveryActions,
    engagementWorkflowActions,
    workspaceActions,
  } = useConsoleActionBundles({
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
  });
  const { loadHostRunRecovery, loadHostEvidenceSyncDetail, syncHostRunEvidence, prepareResumeHostRun } =
    hostRecoveryActions;
  const {
    saveApiBase,
    planOperatorIntake,
    commitOperatorIntake,
    createEngagement,
    selectExistingEngagement,
    adjustEngagementQuotas,
    toggleAsset,
    toggleSkill,
    refreshLocalizedDefaults,
    startNewConversation,
    selectConversation,
    selectMission,
    archiveConversation,
    deleteConversation,
  } = engagementWorkflowActions;

  // The reports workspace reads audit events lazily inside its audit tab;
  // subscribing to the live event stream there pulled multi-MB payloads for
  // large projects on every first paint.  Cockpit/assets/host keep live events.
  const eventFeedEngagementId =
    activeWorkspace !== "reports" &&
    remoteState.engagements.some((engagement) => engagement.engagement_id === currentEngagementId)
      ? currentEngagementId
      : "";
  const selectedProductConversation = remoteState.missionDetail?.conversations.find(
    (conversation) => conversation.conversation_id === localState.selectedConversationId,
  );
  const engagementEventFeed = useEngagementEventFeed({
    engagementId: eventFeedEngagementId,
    enabled: liveEventsEnabled,
    transport: eventFeedTransport,
    eventCursor,
    selectedMissionId: localState.selectedMissionId,
    selectedConversationId: localState.selectedConversationId,
    aggregateMissionEvents: selectedProductConversation?.conversation_type === "primary",
    productConversationIds: (remoteState.missionDetail?.conversations || []).map(
      (conversation) => conversation.conversation_id,
    ),
    setEventCursor,
    setEvents,
    setEventFeedStatus,
  });
  useConsoleLifecycleEffects({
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
    resetEventFeedCursor: engagementEventFeed.resetEventFeedCursor,
  });

  const workspaceElements = createConsoleWorkspaceElements({
    ...localState,
    ...remoteState,
    ...derivedState,
    ...labels,
    ...workspaceActions,
    ...engagementEventFeed,
    selectedSkillRefs: currentEngagementId ? remoteState.selectedSkillRefs : localState.pendingSkillRefs,
    L,
    t,
    locale,
    responseLanguage,
    runAction,
    setActiveWorkspace,
    saveApiBase,
    refreshGlobal,
    refreshMission,
    refreshEngagement,
    selectMission,
    planOperatorIntake,
    commitOperatorIntake,
    createEngagement,
    selectExistingEngagement,
    adjustEngagementQuotas,
    toggleAsset,
    toggleSkill,
    loadHostRunRecovery,
    syncHostRunEvidence,
    prepareResumeHostRun,
  });

  // The shell describes the product default route. Role-specific routes are
  // shown in the active task/context rail; preferring the Host profile here
  // made every Stage 1 conversation look as if it used the Host model.
  const shellModelLabel = modelProvider ? `${modelProvider.model}` : "";
  const shellEngagementLabel =
    currentEngagementId &&
    ((agentRuntime?.tasks?.length || 0) > 0 ||
      (agentRuntime?.sessions?.length || 0) > 0 ||
      Boolean(operatorIntakeHistory?.conversation_tail?.length) ||
      Boolean(operatorIntakePlan))
      ? currentEngagementId
      : "";

  return (
    <AuthGate>
    <AppLayout
      locale={locale}
      t={t}
      health={health}
      modelLabel={shellModelLabel}
      modelReady={hostModelReady}
      currentEngagementId={shellEngagementLabel}
      loading={busy}
      activeWorkspace={activeWorkspace}
      activeWorkspaceItem={activeWorkspaceItem}
      workspaces={WORKSPACE_ITEMS}
      onWorkspaceChange={setActiveWorkspace}
      conversations={remoteState.agentConversations}
      activeConversationId={localState.selectedConversationId}
      onCreateConversation={startNewConversation}
      onSelectConversation={(conversation) =>
        void runAction(() => selectConversation(conversation), L("generated.switchConversationFailed"))
      }
      onArchiveConversation={(conversation) =>
        void runAction(() => archiveConversation(conversation), L("generated.archiveConversationFailed"))
      }
      onDeleteConversation={(conversation) =>
        void runAction(() => deleteConversation(conversation), L("generated.deleteConversationFailed"))
      }
      onRefresh={() =>
        currentEngagementId
          ? void runAction(() => refreshEngagement(currentEngagementId), L("generated.refreshEngagementFailed"))
          : void runAction(refreshGlobal, L("generated.refreshSystemStatusFailed"))
      }
    >
      <Suspense
        fallback={
          <section className="panel span-12 workspace-loading-panel">
            <div className="workspace-loading-card">
              <span className="loading-dot" />
              <p>{L("generated.loadingWorkspace")}</p>
            </div>
          </section>
        }
      >
        <AppWorkspaceRouter elements={workspaceElements} />
      </Suspense>
    </AppLayout>
    </AuthGate>
    );
}
