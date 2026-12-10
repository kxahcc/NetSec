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
import type { useRuntimeActions } from "./useRuntimeActions";
import type { useSettingsActions } from "./useSettingsActions";
import type { useSkillActions } from "./useSkillActions";
import {
  AgentCockpitPage,
  AssetsPage,
  DeepTestPage,
  HostPage,
  KnowledgePage,
  ReportsPage,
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
  TERMINAL_HOST_RUN_STATUSES,
  hostRunTargetLabel,
  latestRecapHeadline,
  llmBudgetTone,
  llmRouteLabel,
  memoryNames,
  objectArrayValue,
  stringArrayValue,
  targetLabel,
  tokenText,
} from "../app-support";

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

type ConsoleLocalState = ReturnType<typeof useConsoleLocalState>;
type ConsoleRemoteState = ReturnType<typeof useConsoleRemoteState>;
type ConsoleDerivedState = ReturnType<typeof useConsoleDerivedState>;
type ConsoleLabels = ReturnType<typeof useConsoleLabels>;
type EngagementWorkflowActions = ReturnType<typeof useEngagementWorkflowActions>;
type HostRecoveryActions = ReturnType<typeof useHostRecoveryActions>;
type AgentFrameworkActions = ReturnType<typeof useAgentFrameworkActions>;
type RuntimeActions = ReturnType<typeof useRuntimeActions>;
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
  RuntimeActions &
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
  const activeMissionEvidence = activeMission
    ? ctx.evidenceRefs.filter((item) => activeMission.evidence_refs.includes(item.evidence_id) || item.mission_id === activeMission.mission_id)
    : ctx.evidenceRefs;
  const activeConversationEvents = ctx.conversationTimeline?.events || [];
  const activeMissionHostRuns = activeMission?.mission_type === "host_pentest"
    ? ctx.hostRuns.filter((run) => activeMission.host_run_ids.includes(run.run_id))
    : [];
  const latestHostMission =
    activeMission?.mission_type === "host_pentest"
      ? activeMission
      : [...ctx.missions]
          .filter((mission) => mission.mission_type === "host_pentest" && mission.host_run_ids.length)
          .sort((left, right) => {
            const leftRunIds = new Set(left.host_run_ids);
            const rightRunIds = new Set(right.host_run_ids);
            const leftUpdated = Math.max(
              0,
              ...ctx.hostRuns
                .filter((run) => leftRunIds.has(run.run_id))
                .map((run) => new Date(String(run.updated_at || run.created_at || "")).getTime()),
            );
            const rightUpdated = Math.max(
              0,
              ...ctx.hostRuns
                .filter((run) => rightRunIds.has(run.run_id))
                .map((run) => new Date(String(run.updated_at || run.created_at || "")).getTime()),
            );
            return rightUpdated - leftUpdated;
          })[0] || null;
  const hostScopeMission = latestHostMission || activeMission;
  const hostScopeMissionId = hostScopeMission?.mission_id || ctx.selectedMissionId;
  const hostScopeHostRuns =
    hostScopeMission?.mission_type === "host_pentest"
      ? ctx.hostRuns.filter((run) =>
          hostScopeMission.host_run_ids.includes(run.run_id),
        )
      : activeMissionHostRuns;
  const selectedHostLoopState =
    ctx.hostTargetLoopState?.state &&
    ctx.selectedHostRun?.run_id === ctx.hostTargetLoopState.state.host_run_id
      ? ctx.hostTargetLoopState
      : null;
  const pendingHostActionGateIds = ctx.actionRequests
    .filter(
      (request) =>
        ["proposed", "waiting_user", "failed"].includes(request.status) &&
        Boolean(request.host_run_id) &&
        request.host_run_id === ctx.selectedHostRunId,
    )
    .map((request) => request.gate_type);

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
        workerPoolServicePreflight={ctx.workerPoolServicePreflight}
        runWorkerPoolServicePreflight={ctx.runWorkerPoolServicePreflight}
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
        onLoadCockpit={() => runAction(() => ctx.loadSelectedRuntimeSessionCockpit(), L("generated.loadSessionFailed"))}
        onLoadEnvelope={(taskId) =>
          taskId && runAction(() => ctx.loadRuntimeTaskExecutionEnvelope(taskId), L("generated.loadExecutionSummaryFailed"))
        }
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
              await ctx.retryRuntimeTaskFromAction(action);
            },
            action.action_type === "inspect_host_runtime"
              ? L("agent.repair.openHostEvidenceFailed")
              : L("error.retryAgentAction"),
          )
        }
        onRejectAgentAction={(action) =>
          runAction(() => ctx.decideAgentAction(action, "reject"), L("error.rejectAgentAction"))
        }
        onPause={() => runAction(() => ctx.controlSelectedRuntimeSession("pause"), L("generated.pauseSessionFailed"))}
        onContinue={(message) =>
          runAction(
            () => ctx.controlSelectedRuntimeSession("continue", "", message || ""),
            {
              loading: L("cockpit.action.continuing"),
              failure: L("generated.continueTaskFailed"),
            },
          )
        }
        onFork={(taskId) => runAction(() => ctx.controlSelectedRuntimeSession("fork", taskId), L("generated.forkSessionFailed"))}
        onTick={() => runAction(ctx.tickRuntimeWorkerPool, L("generated.advancedMaintenanceTickFailed"))}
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
        missionsLoaded={ctx.missionsLoaded}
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
            ctx.setTaskCenterProjectFilter(engagementId);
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
        L={L}
        t={t}
        engagements={ctx.engagements}
        missions={ctx.missions}
        missionDetail={ctx.missionDetail}
        selectedMissionId={ctx.selectedMissionId}
        selectedConversationId={ctx.selectedConversationId}
        engagementCatalogLoaded={ctx.engagementCatalogLoaded}
        missionsLoaded={ctx.missionsLoaded}
        actionRequests={ctx.actionRequests}
        agentGraphRuns={ctx.agentFrameworkRuns}
        latestAgentGraphRun={ctx.agentFrameworkRuns[0] || null}
        selectedRuntimeTask={ctx.selectedRuntimeTask}
        selectedRuntimeSession={ctx.selectedRuntimeSession}
        projectFilter={ctx.taskCenterProjectFilter}
        onProjectFilterChange={ctx.setTaskCenterProjectFilter}
        onSelectEngagement={ctx.selectEngagementInPlace}
        riskModeLabel={ctx.riskModeLabel}
        onRefresh={() => runAction(ctx.refreshGlobal, L("generated.refreshMissionsFailed"))}
        onOpenCockpit={() => ctx.setActiveWorkspace("cockpit")}
        onSelectMission={ctx.selectMission}
        onSelectConversation={(conversation) => {
          const mission = ctx.missions.find((item) => item.mission_id === conversation.mission_id);
          if (!mission) throw new Error(L("generated.conversationMissionNotFound"));
          return ctx.selectMission(mission, conversation.conversation_id);
        }}
        onOpenWorkspace={openWorkspace}
        onOpenReport={async (mission) => {
          await ctx.selectMission(mission);
          openWorkspace("reports");
        }}
        onPauseSession={() => ctx.controlSelectedRuntimeSession("pause")}
        onContinueSession={() => ctx.controlSelectedRuntimeSession("continue")}
        onForkSession={(taskId) => ctx.controlSelectedRuntimeSession("fork", taskId)}
        // A mission card pauses or continues *its own* session: the id is resolved here,
        // where the runtime snapshot lives, so the card never has to know the id format
        // and the action can never land on whichever session happens to be selected.
        onControlMissionSession={(mission, action) => {
          const conversationId = String(mission.primary_conversation_id || "");
          const session = (ctx.agentRuntime?.sessions || []).find(
            (item) =>
              item.conversation_id === conversationId ||
              item.session_id === conversationId,
          );
          if (!session) {
            return Promise.reject(
              new Error(`no runtime session is bound to mission ${mission.mission_id}`),
            );
          }
          return ctx.controlSelectedRuntimeSession(action, "", "", session.session_id);
        }}
        // The project the operator is looking at is not always the project the console has
        // selected (the task center filters the catalog by project), so acting on the
        // action's own argument is the only correct behaviour: the earlier "only if it is
        // the current engagement" guard turned the button into a silent no-op for every
        // other row. The refresh reloads the project catalog, which is where the badge and
        // this button's label come from.
        onControlProjectLifecycle={(engagementId, action) =>
          runAction(
            async () => {
              await (action === "cancel"
                ? api.cancelEngagementLifecycle(engagementId, {
                    actor_id: "operator",
                    reason: "cancelled from the task centre",
                  })
                : api.restoreEngagementLifecycle(engagementId, {
                    actor_id: "operator",
                    reason: "restored from the task centre",
                  }));
              await ctx.refreshEngagement(engagementId);
            },
            action === "cancel"
              ? L("generated.cancelProjectFailed")
              : L("generated.restoreProjectFailed"),
          )
        }
        runAction={runAction}
        sessionCockpitProps={{
          cockpit: ctx.runtimeSessionCockpit,
          selectedRuntimeSession: ctx.selectedRuntimeSession,
          selectedRuntimeSessionId: ctx.selectedRuntimeSessionId,
          setNotice: ctx.setRuntimeNotice,
          runAction,
          loadSelectedRuntimeSessionCockpit: ctx.loadSelectedRuntimeSessionCockpit,
          setSelectedRuntimeTaskId: ctx.setSelectedRuntimeTaskId,
          focusRuntimeTask: ctx.focusRuntimeTask,
          onOpenWorkspace: openWorkspace,
          loadRuntimeTaskExecutionEnvelope: ctx.loadRuntimeTaskExecutionEnvelope,
          controlSelectedRuntimeSession: ctx.controlSelectedRuntimeSession,
          tickRuntimeWorkerPool: ctx.tickRuntimeWorkerPool,
        }}
      />
    ),
    assets: (
      <AssetsPage
        L={L}
        t={t}
        engagementId={ctx.currentEngagementId}
        assets={ctx.assets}
        assetGraph={ctx.assetGraph}
        selectedAssetIds={ctx.selectedAssetIds}
        webAssessment={ctx.webAssessment}
        flowState={ctx.flowState}
        lastWebProbe={ctx.lastWebProbe}
        hostRuns={ctx.hostRuns}
        notice={ctx.notice}
        assetForm={ctx.assetForm}
        setAssetForm={ctx.setAssetForm}
        onRefresh={() => ctx.currentEngagementId && runAction(() => ctx.refreshEngagement(ctx.currentEngagementId), L("generated.refreshAssetsFailed"))}
        onOpenHost={() => openWorkspace("runtime")}
        onOpenReports={() => openWorkspace("reports")}
        selectedMissionId={ctx.selectedMissionId}
        onSelectMission={(mission) => ctx.selectMissionInPlace(mission as never)}
        onSelectEngagement={ctx.selectEngagementInPlace}
        runAction={runAction}
        toggleAsset={ctx.toggleAsset}
        selectAssets={ctx.selectAssets}
        runPassiveDiscovery={ctx.runPassiveDiscovery}
        approveSelectedAssets={ctx.approveSelectedAssets}
        rejectSelectedAssets={ctx.rejectSelectedAssets}
        approveAllCandidates={ctx.approveAllCandidates}
        approveAsset={ctx.approveAsset}
        rejectAsset={ctx.rejectAsset}
        probeAsset={ctx.probeAsset}
        runWebSurfaceProbe={ctx.runWebSurfaceProbe}
        prepareHostRuns={ctx.prepareHostRuns}
        ingestCandidateAsset={ctx.ingestCandidateAsset}
      />
    ),
    deeptest: (
      <DeepTestPage
        L={L}
        engagementId={ctx.currentEngagementId}
        runAction={runAction}
        selectedMissionId={ctx.selectedMissionId}
        missions={ctx.missions}
        onSelectMission={(mission) => ctx.selectMissionInPlace(mission as never)}
        onSelectEngagement={ctx.selectEngagementInPlace}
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
    host: (
      <HostPage
        L={L}
        t={t}
        hostRunCount={hostScopeHostRuns.length}
        evidenceCount={activeMissionEvidence.length}
        evidenceSyncCount={ctx.hostEvidenceSyncs.length}
        hostModelReady={ctx.hostModelReady}
        canCreateFromAssets={Boolean(
          ctx.selectedAssetIds.length && !ctx.hostRuns.some((run) => ["prepared", "running"].includes(run.status)),
        )}
        onCreateFromAssets={() => runAction(ctx.prepareHostRuns, L("generated.prepareHostRunsFailed"))}
        onOpenCockpit={() => openWorkspace("cockpit")}
        onOpenSettings={() => openWorkspace("settings")}
        onOpenReports={() => openWorkspace("reports")}
        selectedMissionId={hostScopeMissionId}
        engagementId={ctx.currentEngagementId}
        runtimeV3RunId={runtimeV3RunIdForTask(ctx.selectedRuntimeTask)}
        onSelectMission={(mission) => ctx.selectMissionInPlace(mission as never)}
        onSelectEngagement={ctx.selectEngagementInPlace}
        onRefresh={() =>
          ctx.currentEngagementId &&
          runAction(async () => {
            await ctx.refreshEngagement(ctx.currentEngagementId);
            if (ctx.selectedHostRunId) {
              await ctx.loadHostRunRecovery(ctx.currentEngagementId, ctx.selectedHostRunId);
            }
          }, L("generated.refreshHostFailed"))
        }
        hostEvidenceProps={{
          selectedHostRun: ctx.selectedHostRun,
          artifacts: ctx.selectedHostEvidenceArtifacts,
          artifactCounts: ctx.selectedHostEvidenceArtifactCounts,
          hostEvidenceSyncs: ctx.hostEvidenceSyncs,
          selectedSyncId: ctx.selectedHostEvidenceSyncId,
          setSelectedSyncId: ctx.setSelectedHostEvidenceSyncId,
          selectedSyncDetail: ctx.selectedHostEvidenceSyncDetail,
          syncHostRunEvidence: ctx.syncHostRunEvidence,
          runAction,
        }}
        runRecoveryProps={{
          hostRunRecovery: ctx.hostRunRecovery,
          hostRunTargetLabel,
          tokenText,
          llmBudgetTone,
          llmRouteLabel,
          latestRecapHeadline,
          memoryNames,
          recoveryCheckpointInput: ctx.recoveryCheckpointInput,
          setRecoveryCheckpointInput: ctx.setRecoveryCheckpointInput,
          prepareResumeHostRun: ctx.prepareResumeHostRun,
          syncHostRunEvidence: ctx.syncHostRunEvidence,
          selectedHostRun: ctx.selectedHostRun,
          selectedHostRunId: ctx.selectedHostRunId,
          cancelHostRun: ctx.cancelHostRun,
          TERMINAL_HOST_RUN_STATUSES,
          recoveryNotice: ctx.recoveryNotice,
          runAction,
        }}
        coverageGaps={selectedHostLoopState?.state.coverage_gaps || {}}
        domainLedger={selectedHostLoopState?.state.domain_ledger}
        coverageDebt={selectedHostLoopState?.state.coverage_debt || []}
        coverageStateAvailable={Boolean(selectedHostLoopState?.state)}
      />
    ),
    reports: (
      <ReportsPage
        L={L}
        t={t}
        evidenceCount={(ctx.reportScope === "engagement" ? ctx.evidenceRefs : activeMissionEvidence).length}
        evidenceRefs={ctx.reportScope === "engagement" ? ctx.evidenceRefs : activeMissionEvidence}
        allEvidenceRefs={ctx.evidenceRefs}
        eventCount={Number(
          (ctx.reportScope === "engagement" ? ctx.engagementReport : ctx.missionReport)
            ?.metrics?.event_count ??
            (ctx.reportScope === "engagement" ? ctx.events : activeConversationEvents).length,
        )}
        reportStatus={
          (ctx.reportScope === "engagement" ? ctx.engagementReport : ctx.missionReport)?.lifecycle_status || null
        }
        canDistillSkill={activeMissionEvidence.length > 0}
        liveEventsEnabled={ctx.liveEventsEnabled}
        missions={ctx.missions}
        selectedMissionId={ctx.selectedMissionId}
        currentEngagementId={ctx.currentEngagementId}
        onSelectMission={(mission) => ctx.selectMissionInPlace(mission as never)}
        onSelectEngagement={ctx.selectEngagementInPlace}
        selectedConversationId={ctx.selectedConversationId}
        responseLanguage={ctx.responseLanguage}
        reportScope={ctx.reportScope}
        onReportScopeChange={ctx.setReportScope}
        onSelectReport={(mission) =>
          runAction(async () => {
            await ctx.refreshMission(mission.mission_id, mission.primary_conversation_id);
          }, L("generated.switchReportFailed"))
        }
        onOpenWorkspace={openWorkspace}
        onDistillSkill={() =>
          runAction(async () => {
            await ctx.generateSkillDraft();
            openWorkspace("skills");
          }, L("generated.generateSkillDraftFailed"))
        }
        onRefresh={() => ctx.currentEngagementId && runAction(() => ctx.refreshEngagement(ctx.currentEngagementId), L("generated.refreshReportFailed"))}
        reportProps={{
          report: ctx.reportScope === "engagement" ? ctx.engagementReport : ctx.missionReport,
          responseLanguage: ctx.responseLanguage,
        }}
        auditEventsProps={{
          events: ctx.reportScope === "engagement" ? ctx.events : activeConversationEvents,
          eventFeedStatus: ctx.eventFeedStatus,
          liveEventsEnabled: ctx.liveEventsEnabled,
          setLiveEventsEnabled: ctx.setLiveEventsEnabled,
          eventFeedTransport: ctx.eventFeedTransport,
          setEventFeedTransport: ctx.setEventFeedTransport,
          eventStreamConnected: ctx.eventStreamConnected,
          eventCursor: ctx.eventCursor,
          currentEngagementId: ctx.currentEngagementId,
          runAction,
          pollEngagementEvents: ctx.pollEngagementEvents,
        }}
      />
    ),
  };
}
