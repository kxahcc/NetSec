import { useIsFetching, useQueryClient } from "@tanstack/react-query";
import { Suspense } from "react";

import { useI18n } from "../i18n";
import { useConsoleStateGraph } from "./useConsoleStateGraph";
import { useEngagementEventFeed } from "./useEngagementEventFeed";
import { useConsoleLabels } from "./useConsoleLabels";
import { useConsoleDataRefresh } from "./useConsoleDataRefresh";
import { useConsoleActionBundles } from "./useConsoleActionBundles";
import { useConsoleLifecycleEffects } from "./useConsoleLifecycleEffects";
import { useRunAction } from "./useRunAction";
import { AppLayout } from "./layout";
import { useActionFeedback } from "../product/feedback";
import { useWorkspaceNavigation } from "../product/workspace-navigation";
import { AppWorkspaceRouter } from "./routes";
import { createConsoleWorkspaceElements } from "./consoleWorkspaceElements";
import { WORKSPACE_ITEMS } from "../app-support";

export default function App() {
  const { locale, responseLanguage, t } = useI18n();
  const feedback = useActionFeedback();
  const queryClient = useQueryClient();
  const fetchingCount = useIsFetching();
  const { activeWorkspace, activeWorkspaceItem, setActiveWorkspace } = useWorkspaceNavigation();
  const labels = useConsoleLabels(locale);
  const { localState, remoteState, derivedState } = useConsoleStateGraph({ locale, t });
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
  const { hostModelProfile, hostModelReady } = derivedState;

  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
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
    locale,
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
  } = engagementWorkflowActions;

  const engagementEventFeed = useEngagementEventFeed({
    engagementId: currentEngagementId,
    enabled: liveEventsEnabled,
    transport: eventFeedTransport,
    eventCursor,
    setEventCursor,
    setEvents,
    setEventFeedStatus,
    refreshEngagement,
  });
  useConsoleLifecycleEffects({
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
    resetEventFeedCursor: engagementEventFeed.resetEventFeedCursor,
  });

  const workspaceElements = createConsoleWorkspaceElements({
    ...localState,
    ...remoteState,
    ...derivedState,
    ...labels,
    ...workspaceActions,
    ...engagementEventFeed,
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

  const shellModelLabel = hostModelProfile
    ? `${hostModelProfile.provider}/${hostModelProfile.model}`
    : modelProvider
      ? `${modelProvider.provider}/${modelProvider.model}`
      : "";
  const shellEngagementLabel =
    currentEngagementId &&
    ((agentRuntime?.tasks?.length || 0) > 0 ||
      (agentRuntime?.sessions?.length || 0) > 0 ||
      Boolean(operatorIntakeHistory?.conversation_tail?.length) ||
      Boolean(operatorIntakePlan))
      ? currentEngagementId
      : "";

  return (
    <AppLayout
      locale={locale}
      t={t}
      health={health}
      modelLabel={shellModelLabel}
      modelReady={hostModelReady}
      currentEngagementId={shellEngagementLabel}
      loading={busy || fetchingCount > 0}
      activeWorkspace={activeWorkspace}
      activeWorkspaceItem={activeWorkspaceItem}
      workspaces={WORKSPACE_ITEMS}
      onWorkspaceChange={setActiveWorkspace}
      conversations={remoteState.agentConversations}
      activeConversationId={localState.selectedConversationId}
      onCreateConversation={startNewConversation}
      onSelectConversation={(conversation) =>
        void runAction(() => selectConversation(conversation), L("切换会话失败", "Switch conversation failed"))
      }
      onArchiveConversation={(conversation) =>
        void runAction(() => archiveConversation(conversation), L("归档会话失败", "Archive conversation failed"))
      }
      onRefresh={() =>
        currentEngagementId
          ? void runAction(() => refreshEngagement(currentEngagementId), L("刷新当前任务失败", "Refresh engagement failed"))
          : void runAction(refreshGlobal, L("刷新系统状态失败", "Refresh system status failed"))
      }
    >
      <Suspense
        fallback={
          <section className="panel span-12 workspace-loading-panel">
            <div className="workspace-loading-card">
              <span className="loading-dot" />
              <p>{L("正在载入工作区…", "Loading workspace…")}</p>
            </div>
          </section>
        }
      >
        <AppWorkspaceRouter elements={workspaceElements} />
      </Suspense>
    </AppLayout>
  );
}
