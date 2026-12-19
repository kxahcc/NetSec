import type { AppWorkspaceRouteElements } from "./routes";
import { api } from "../api";
import { runtimeV3RunIdForTask } from "../components/runtime-v3-run-panel";
import type { WorkspaceId } from "../product/workspaces";
import type { Locale } from "../i18n";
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
  AgentChatPage,
  AssetsPage,
  KnowledgePage,
  ProfessionalModePage,
  ProjectManagementPage,
  ProjectTasksPage,
  ReportsPage,
  RuntimeV3AnalyticsPage,
  SettingsPage,
  SkillsPage,
} from "./lazyWorkspacePages";
import { KNOWLEDGE_STATUSES } from "../app-support";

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
  refreshGlobal: (options?: { attemptApiFallback?: boolean }) => Promise<void>;
  refreshMission: (missionId?: string, conversationId?: string) => Promise<void>;
  refreshEngagement: (engagementId?: string, options?: { silent?: boolean; includeEvents?: boolean }) => Promise<void>;
};

export function createConsoleWorkspaceElements(ctx: ConsoleWorkspaceElementsContext): AppWorkspaceRouteElements {
  const openWorkspace = (workspace: WorkspaceId) => ctx.setActiveWorkspace(workspace);
  const {
    L,
    t,
    locale,
    runAction,
  } = ctx;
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
        runtimeV3ModelRoles={ctx.runtimeV3ModelRoles}
        selectedModelRole={ctx.selectedModelRole}
        setSelectedModelRole={ctx.setSelectedModelRole}
        selectedRoleProfile={ctx.selectedRoleProfile}
        roleModelForm={ctx.roleModelForm}
        setRoleModelForm={ctx.setRoleModelForm}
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
    agent_chat: (
      <AgentChatPage
        currentProjectId={ctx.currentEngagementId}
        onSelectProject={ctx.selectExistingEngagement}
        onOpenWorkspace={openWorkspace}
      />
    ),
    projects: (
      <ProjectManagementPage
        currentProjectId={ctx.currentEngagementId}
        onSelectProject={ctx.selectExistingEngagement}
        onOpenWorkspace={openWorkspace}
      />
    ),
    professional: (
      <ProfessionalModePage
        currentProjectId={ctx.currentEngagementId}
        onSelectProject={ctx.selectExistingEngagement}
        onOpenWorkspace={openWorkspace}
      />
    ),
    project_tasks: (
      <ProjectTasksPage
        currentProjectId={ctx.currentEngagementId}
        onSelectProject={ctx.selectExistingEngagement}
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
          onOpenAgentChat: () => openWorkspace("agent_chat"),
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
