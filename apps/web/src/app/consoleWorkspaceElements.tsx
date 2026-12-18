import type { AppWorkspaceRouteElements } from "./routes";
import { api } from "../api";
import { runtimeV3RunIdForTask } from "../components/runtime-v3-run-panel";
import type { WorkspaceId } from "../product/workspaces";
import type { Locale } from "../i18n";
import { conversationRecordProductTitle } from "../product/mission-presentation";
import type { RunAction } from "./useRunAction";
import type { useAgentActionQueueActions } from "./useAgentActionQueueActions";
import type { useAgentFrameworkActions } from "./useAgentFrameworkActions";
import type { useAgentSupportActions } from "./useAgentSupportActions";
import type { useAssetHostActions } from "./useAssetHostActions";
import type { useConsoleDerivedState } from "./useConsoleDerivedState";
import type { useConsoleLabels } from "./useConsoleLabels";
import type { useConsoleLocalState } from "./useConsoleLocalState";
import type { useConsoleRemoteState } from "./useConsoleRemoteState";
import type { useEngagementWorkflowActions } from "./useEngagementWorkflowActions";
import type { useEngagementEventFeed } from "./useEngagementEventFeed";
import type { useHostRecoveryActions } from "./useHostRecoveryActions";
import type { useKnowledgeActions } from "./useKnowledgeActions";
import type { useSettingsActions } from "./useSettingsActions";
import type { useSkillActions } from "./useSkillActions";
import {
  AgentCockpitPage,
  AssetsPage,
  KnowledgePage,
  ReportsPage,
  RuntimeV3AnalyticsPage,
  ScopePage,
  SettingsPage,
  SkillsPage,
  TaskCenterPage,
} from "./lazyWorkspacePages";
import {
  KNOWLEDGE_STATUSES,
  QUOTA_KEYS,
  QUOTA_LABEL_KEYS,
  RISK_MODES,
} from "../app-support";

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

type ConsoleLocalState = ReturnType<typeof useConsoleLocalState>;
type ConsoleRemoteState = ReturnType<typeof useConsoleRemoteState>;
type ConsoleDerivedState = ReturnType<typeof useConsoleDerivedState>;
type ConsoleLabels = ReturnType<typeof useConsoleLabels>;
type EngagementWorkflowActions = ReturnType<typeof useEngagementWorkflowActions>;
type HostRecoveryActions = ReturnType<typeof useHostRecoveryActions>;
type AgentFrameworkActions = ReturnType<typeof useAgentFrameworkActions>;
type KnowledgeActions = ReturnType<typeof useKnowledgeActions>;
type SkillActions = ReturnType<typeof useSkillActions>;
type AgentActionQueueActions = ReturnType<typeof useAgentActionQueueActions>;
type AssetHostActions = ReturnType<typeof useAssetHostActions>;
type AgentSupportActions = ReturnType<typeof useAgentSupportActions>;
type SettingsActions = ReturnType<typeof useSettingsActions>;
type EngagementEventFeed = ReturnType<typeof useEngagementEventFeed>;

export type ConsoleWorkspaceElementsContext = ConsoleLocalState &
  ConsoleRemoteState &
  ConsoleDerivedState &
  ConsoleLabels &
  EngagementWorkflowActions &
  HostRecoveryActions &
  AgentFrameworkActions &
  KnowledgeActions &
  SkillActions &
  AgentActionQueueActions &
  AssetHostActions &
  AgentSupportActions &
  SettingsActions &
  EngagementEventFeed & {
  L: Localizer;
  t: (key: string) => string;
  locale: Locale;
  responseLanguage: string;
  runAction: RunAction;
  setActiveWorkspace: (workspace: WorkspaceId) => void;
  taskCenterProjectFilter: string;
  setTaskCenterProjectFilter: (value: string) => void;
  refreshGlobal: (options?: { attemptApiFallback?: boolean }) => Promise<void>;
  refreshMission: (missionId?: string, conversationId?: string) => Promise<void>;
  refreshEngagement: (engagementId?: string, options?: { silent?: boolean; includeEvents?: boolean }) => Promise<void>;
};

export function createConsoleWorkspaceElements(ctx: ConsoleWorkspaceElementsContext): AppWorkspaceRouteElements {
  const openWorkspace = (workspace: string) => ctx.setActiveWorkspace(workspace as WorkspaceId);
  const {
    L,
    t,
    locale,
    runAction,
  } = ctx;
  const catalogConversation = ctx.agentConversations.find(
    (item) => item.conversation_id === ctx.selectedConversationId,
  ) || null;
  const activeMission = ctx.blankConversationIntent
    ? null
    : ctx.missionDetail?.mission ||
      ctx.missions.find((item) => item.mission_id === ctx.selectedMissionId) ||
      ctx.missions.find((item) => item.mission_id === catalogConversation?.mission_id) ||
      null;
  const activeConversation = ctx.blankConversationIntent
    ? null
    : ctx.missionDetail?.conversations.find((item) => item.conversation_id === ctx.selectedConversationId) || null;
  const activeConversationBranchOrdinal = activeConversation?.conversation_type === "branch"
    ? Math.max(
        1,
        (ctx.missionDetail?.conversations || [])
          .filter((item) => item.conversation_type === "branch")
          .sort((left, right) => new Date(left.created_at).getTime() - new Date(right.created_at).getTime())
          .findIndex((item) => item.conversation_id === activeConversation.conversation_id) + 1,
      )
    : 1;
  const activeConversationDisplayTitle = activeMission && activeConversation
    ? conversationRecordProductTitle(activeConversation, activeMission, L, activeConversationBranchOrdinal)
    : "";
  return {
    settings: (
      <SettingsPage
        L={L}
        t={t}
        locale={locale}
        health={ctx.health}
        systemStatus={ctx.systemStatus}
        apiBase={ctx.apiBase}
        apiBaseDraft={ctx.apiBaseDraft}
        setApiBaseDraft={ctx.setApiBaseDraft}
        saveApiBase={ctx.saveApiBase}
        modelProvider={ctx.modelProvider}
        modelProviderCapabilities={ctx.modelProviderCapabilities}
        modelProviderCheck={ctx.modelProviderCheck}
        modelForm={ctx.modelForm}
        setModelForm={ctx.setModelForm}
        roleProfiles={ctx.roleProfiles}
        selectedModelRole={ctx.selectedModelRole}
        setSelectedModelRole={ctx.setSelectedModelRole}
        selectedRoleProfile={ctx.selectedRoleProfile}
        roleModelForm={ctx.roleModelForm}
        setRoleModelForm={ctx.setRoleModelForm}
        riskModes={RISK_MODES}
        riskModeLabel={ctx.riskModeLabel}
        engagementForm={ctx.engagementForm}
        setEngagementForm={ctx.setEngagementForm}
        currentEngagementId={ctx.currentEngagementId}
        intakeForm={ctx.intakeForm}
        setIntakeForm={ctx.setIntakeForm}
        mcpConnectorConfig={ctx.mcpConnectorConfig}
        mcpConnectors={ctx.mcpConnectors}
        selectedMcpConnectorId={ctx.selectedMcpConnectorId}
        setSelectedMcpConnectorId={ctx.setSelectedMcpConnectorId}
        mcpConnectorForm={ctx.mcpConnectorForm}
        setMcpConnectorForm={ctx.setMcpConnectorForm}
        mcpProbeResult={ctx.mcpProbeResult}
        mcpToolSchemas={ctx.mcpToolSchemas}
        selectedMcpToolName={ctx.selectedMcpToolName}
        setSelectedMcpToolName={ctx.setSelectedMcpToolName}
        knowledgeCatalog={ctx.knowledgeCatalog}
        knowledgeHits={ctx.knowledgeHits}
        knowledgeIndexRuns={ctx.knowledgeIndexRuns}
        passiveTools={ctx.passiveTools}
        webTools={ctx.webTools}
        runAction={runAction}
        refreshGlobal={ctx.refreshGlobal}
        saveModelProvider={ctx.saveModelProvider}
        checkModelProvider={ctx.checkModelProvider}
        saveRoleModelProfile={ctx.saveRoleModelProfile}
        saveMcpConnector={ctx.saveMcpConnector}
        probeMcpConnector={ctx.probeMcpConnector}
        deleteMcpConnector={ctx.deleteMcpConnector}
        reindexKnowledge={ctx.reindexKnowledge}
        onOpenWorkspace={openWorkspace}
      />
    ),
    cockpit: (
      <AgentCockpitPage
        promptValue={ctx.intakeForm.message}
        onPromptChange={(message) => ctx.setIntakeForm({
          ...ctx.intakeForm,
          message,
          explicitTargets: activeMission ? ctx.intakeForm.explicitTargets : [],
        })}
        targetOverrides={ctx.intakeForm.explicitTargets}
        onTargetOverridesChange={(explicitTargets) => ctx.setIntakeForm({ ...ctx.intakeForm, explicitTargets })}
        onPlan={() => runAction(ctx.planOperatorIntake, {
          loading: L("cockpit.action.planning"),
          failure: t("error.planIntake"),
        })}
        onCommit={() => runAction(ctx.commitOperatorIntake, {
          loading: L("cockpit.action.creating"),
          failure: t("error.commitIntake"),
        })}
        canCommit={Boolean(
          ctx.modelProvider?.configured &&
          ctx.intakeForm.message.trim() &&
          (!ctx.operatorIntakePlan || !ctx.operatorIntakePlan.blockers.length),
        )}
        busy={ctx.busy}
        notice={ctx.operatorIntakeNotice}
        modelConfigured={Boolean(ctx.modelProvider?.configured)}
        modelLabel={
          ctx.modelProvider?.configured ? `${ctx.modelProvider.model}` : L("generated.notConfigured")
        }
        accessLabel={ctx.riskModeLabel(ctx.intakeForm.riskMode)}
        currentEngagementId={ctx.currentEngagementId}
        blankConversationIntent={ctx.blankConversationIntent}
        plan={ctx.operatorIntakePlan}
        history={ctx.operatorIntakeHistory}
        runtime={ctx.agentRuntime}
        agentGraphRuns={ctx.agentFrameworkRuns}
        latestAgentGraphRun={ctx.agentFrameworkRuns[0] || null}
        selectedRuntimeTask={ctx.selectedRuntimeTask}
        selectedRuntimeSession={ctx.selectedRuntimeSession}
        cockpit={ctx.runtimeSessionCockpit}
        toolLoop={ctx.lastRuntimeTaskToolLoop}
        actionRequests={ctx.actionRequests}
        agentActions={ctx.agentActions}
        mission={activeMission}
        conversation={activeConversation}
        flowState={ctx.flowState}
        conversationDisplayTitle={activeConversationDisplayTitle}
        planningStream={ctx.planningStream}
        restoringConversation={Boolean(
          !ctx.blankConversationIntent &&
          ctx.engagementCatalogLoaded &&
          ctx.currentEngagementId &&
          ctx.selectedConversationId &&
          (!ctx.missionDetail || !activeConversation),
        )}
        events={ctx.conversationTimeline?.events || []}
        onOpenWorkspace={openWorkspace}
        onPrepareHandoff={(assetIds) =>
          runAction(
            () => ctx.prepareHostRuns(assetIds),
            L("generated.prepareHostRunsFailed"),
          )
        }
        onRefresh={() =>
          ctx.currentEngagementId
            ? runAction(() => ctx.refreshEngagement(ctx.currentEngagementId), {
                loading: L("cockpit.action.refreshing"),
                failure: L("generated.refreshEngagementFailed.a71dd421"),
              })
            : ctx.setNotice(t("notice.intake"))
        }
        onLoadCockpit={() => undefined}
        onLoadEnvelope={() => undefined}
        onDecideActionRequest={(request, decision) =>
          runAction(() => ctx.decideActionRequest(request, decision), L("generated.humanReviewFailed"))
        }
        onRetryAgentAction={(action) =>
          runAction(
            async () => {
              if (action.action_type === "inspect_host_runtime") {
                await ctx.focusHostAgentAction(action);
                openWorkspace("host");
                return;
              }
              ctx.setNotice(L("error.retryAgentAction"));
            },
            action.action_type === "inspect_host_runtime"
              ? L("agent.repair.openHostEvidenceFailed")
              : L("error.retryAgentAction"),
          )
        }
        onRejectAgentAction={(action) =>
          ctx.setNotice(L("error.rejectAgentAction"))
        }
        onPause={() => undefined}
        onContinue={() => undefined}
        onFork={() => undefined}
        onAdjustTargets={() => {
          const plan = ctx.operatorIntakePlan;
          const targets = plan?.targets.map((target) => target.value) || ctx.intakeForm.explicitTargets;
          ctx.startAdjustedConversation(targets, plan?.normalized_goal || ctx.intakeForm.message);
        }}
        advancedSlot={null}
        debugSlot={null}
      />
    ),
    scope: (
      <ScopePage
        L={L}
        t={t}
        currentEngagementId={ctx.currentEngagementId}
        activeEngagement={ctx.activeEngagement}
        engagementForm={ctx.engagementForm}
        setEngagementForm={ctx.setEngagementForm}
        engagements={ctx.engagements}
        missions={ctx.missions}
        riskModes={RISK_MODES}
        riskModeLabel={ctx.riskModeLabel}
        quotaState={ctx.quotaState}
        quotaForm={ctx.quotaForm}
        setQuotaForm={ctx.setQuotaForm}
        quotaKeys={QUOTA_KEYS}
        quotaLabelKeys={QUOTA_LABEL_KEYS}
        baselineQuotas={ctx.baselineQuotas}
        displayedQuotas={ctx.displayedQuotas}
        notice={ctx.notice}
        runAction={runAction}
        onBackToCockpit={() => ctx.setActiveWorkspace("cockpit")}
        onOpenTasks={(engagementId) => {
          if (engagementId) {
            ctx.setTaskCenterProjectFilter("");
            void ctx.selectEngagementInPlace(engagementId).catch(() => undefined);
          }
          openWorkspace("runtime");
        }}
        onRefresh={() => ctx.currentEngagementId && runAction(() => ctx.refreshEngagement(ctx.currentEngagementId), L("generated.refreshEngagementFailed.a71dd421"))}
        selectExistingEngagement={ctx.selectExistingEngagement}
        createEngagement={ctx.createEngagement}
        createDemoEngagement={ctx.createDemoEngagement}
        adjustEngagementQuotas={ctx.adjustEngagementQuotas}
      />
    ),
    runtime: (
      <TaskCenterPage
        engagementId={ctx.currentEngagementId}
        engagements={ctx.engagements}
        projectFilter={ctx.taskCenterProjectFilter}
        onProjectFilterChange={ctx.setTaskCenterProjectFilter}
        onSelectEngagement={ctx.selectEngagementInPlace}
        riskModeLabel={ctx.riskModeLabel}
        onRefresh={() => runAction(ctx.refreshGlobal, L("generated.refreshMissionsFailed"))}
        onOpenCockpit={() => ctx.setActiveWorkspace("cockpit")}
        onOpenWorkspace={openWorkspace}
      />
    ),
    assets: (
      <AssetsPage
        engagementId={ctx.currentEngagementId}
        engagements={ctx.engagements}
        linkedRunId={runtimeV3RunIdForTask(ctx.selectedRuntimeTask)}
        onSelectEngagement={ctx.selectEngagementInPlace}
        onOpenWorkspace={openWorkspace}
      />
    ),
    analytics: (
      <RuntimeV3AnalyticsPage
        engagementId={ctx.currentEngagementId}
        engagements={ctx.engagements}
        onSelectEngagement={ctx.selectEngagementInPlace}
        onOpenWorkspace={openWorkspace}
      />
    ),
    knowledge: (
      <KnowledgePage
        L={L}
        t={t}
        sourceCount={ctx.knowledgeCatalog.length}
        indexRunCount={ctx.knowledgeIndexRuns.length}
        onlineResultCount={ctx.lastOnlineSearch?.search?.results?.length || 0}
        missionAvailable={Boolean(ctx.selectedMissionId)}
        onRefresh={() => runAction(ctx.refreshKnowledgeCatalog, L("generated.refreshKnowledgeFailed"))}
        gatewayProps={{
          knowledgeForm: ctx.knowledgeForm,
          setKnowledgeForm: ctx.setKnowledgeForm,
          knowledgeOnlineForm: ctx.knowledgeOnlineForm,
          setKnowledgeOnlineForm: ctx.setKnowledgeOnlineForm,
          runAction,
          searchKnowledge: ctx.searchKnowledge,
          runOnlineKnowledgeSearch: ctx.runOnlineKnowledgeSearch,
          lastOnlineSearch: ctx.lastOnlineSearch,
          knowledgeNotice: ctx.knowledgeNotice,
          knowledgeHits: ctx.knowledgeHits,
          selectedKnowledgeRefs: ctx.selectedKnowledgeRefs,
          toggleKnowledgeForMission: ctx.toggleKnowledgeForMission,
          knowledgeIndexRuns: ctx.knowledgeIndexRuns,
        }}
        catalogProps={{
          knowledgeForm: ctx.knowledgeForm,
          setKnowledgeForm: ctx.setKnowledgeForm,
          knowledgeStatuses: KNOWLEDGE_STATUSES,
          runAction,
          importKnowledgeSource: ctx.importKnowledgeSource,
          refreshKnowledgeCatalog: ctx.refreshKnowledgeCatalog,
          reindexKnowledge: ctx.reindexKnowledge,
          updateKnowledgeStatus: ctx.updateKnowledgeStatus,
          loadKnowledgeVersions: ctx.loadKnowledgeVersions,
          diffKnowledgeAgainstCurrent: ctx.diffKnowledgeAgainstCurrent,
          rollbackKnowledgeSource: ctx.rollbackKnowledgeSource,
          knowledgeCatalog: ctx.knowledgeCatalog,
          knowledgeVersionState: ctx.knowledgeVersionState,
        }}
      />
    ),
    skills: (
      <SkillsPage
        L={L}
        pluginCount={ctx.approvedSkills.filter((skill) => skill.kind === "plugin").length}
        experienceCount={ctx.approvedSkills.filter((skill) => skill.kind === "experience").length}
        draftCount={ctx.skillDrafts.length}
        selectedCount={ctx.selectedSkillRefs.length}
        skillBoardProps={{
          runAction,
          skillNotice: ctx.skillNotice,
          skills: ctx.approvedSkills,
          drafts: ctx.skillDrafts,
          selectedSkillRefs: ctx.selectedSkillRefs,
          selectionMode: ctx.currentEngagementId ? "current_mission" : "new_task",
          toggleSkill: ctx.toggleSkill,
          createSkillPlugin: ctx.createSkillPlugin,
          setSkillEnabled: ctx.setSkillEnabled,
          loadSkillDetail: ctx.loadSkillDetail,
          loadSkillResource: ctx.loadSkillResource,
          reviewSkillDraft: ctx.reviewSkillDraft,
          refresh: ctx.refreshSkillCatalog,
          recommendSkills: ctx.recommendSkills,
          skillRecommendations: ctx.skillRecommendations,
          searchSkills: ctx.searchSkills,
          skillLibraryTotal: ctx.skillLibraryTotal,
          onOpenCockpit: () => openWorkspace("cockpit"),
        }}
      />
    ),
    reports: (
      <ReportsPage
        liveEventsEnabled={ctx.liveEventsEnabled}
        engagements={ctx.engagements}
        currentEngagementId={ctx.currentEngagementId}
        onSelectEngagement={ctx.selectEngagementInPlace}
        onOpenWorkspace={openWorkspace}
        onRefresh={() => ctx.currentEngagementId && runAction(() => ctx.refreshEngagement(ctx.currentEngagementId), L("generated.refreshReportFailed"))}
      />
    ),
  };
}
