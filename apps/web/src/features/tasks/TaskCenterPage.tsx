import {
  BranchesOutlined,
  CheckCircleOutlined,
  DeleteOutlined,
  EditOutlined,
  FileTextOutlined,
  FolderOpenOutlined,
  InboxOutlined,
  MessageOutlined,
  PauseOutlined,
  PlayCircleOutlined,
} from "@ant-design/icons";
import { Button, Card, Flex, Input, Modal, Select, Space, Tag, Tooltip, Typography, message } from "antd";
import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "../../api";
import type { ComponentProps } from "react";

import { GraphRuntimeTraceCard } from "../../components/graph-runtime-trace-card";
import { statusLabel } from "../../components/agent-conversation-labels";
import { useAuth } from "../auth/auth-context";
import { SessionCockpitCard } from "../../components/session-cockpit";
import { AdvancedSection, WorkspaceOverview } from "../../components/product-workspace";
import {
  RuntimeV3RunPanel,
  runtimeV3RunIdForTask,
} from "../../components/runtime-v3-run-panel";
import { Badge, Empty, Panel } from "../../components/ui";
import type {
  ActionRequest,
  AgentRuntimeSession,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeTask,
  EngagementAgentGraphRunHistoryRecord,
  EngagementSummary,
  Mission,
  MissionDetailResponse,
  ConversationRecord,
} from "../../types";
import { compact, runtimeTaskTone } from "../../ui-format";
import { formatTime, phaseLabel } from "./task-center-support";
import type { RunAction, WorkspaceTarget } from "./task-center-support";
import { getSessionControlCapabilities, hasLiveTaskExecution } from "../cockpit/session-control-capabilities";
import {
  conversationRecordProductTitle,
  missionProductObjective,
  missionProductTitle,
} from "../../product/mission-presentation";
import { projectDisplayTitle, projectTargetLabel } from "../../product/project-presentation";
import { projectStatus, projectStatusLabel } from "../../product/project-status";
import {
  STAGE_PREFIX,
  splitStageTitle,
  stagePrefixForMissionType,
  stripStagePrefix,
} from "../../product/stage-labels";
import { netsecQueryKeys } from "../../product/query-keys";

const { Text, Title } = Typography;
type SessionCockpitCardProps = ComponentProps<typeof SessionCockpitCard>;

interface TaskCenterPageProps {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t: (key: string) => string;
  engagements: EngagementSummary[];
  missions: Mission[];
  missionDetail: MissionDetailResponse | null;
  selectedMissionId: string;
  selectedConversationId: string;
  actionRequests: ActionRequest[];
  selectedRuntimeSession: AgentRuntimeSession | null;
  selectedRuntimeTask: AgentRuntimeTask | null;
  agentGraphRuns: EngagementAgentGraphRunHistoryRecord[];
  latestAgentGraphRun: EngagementAgentGraphRunHistoryRecord | null;
  projectFilter: string;
  onProjectFilterChange: (value: string) => void;
  onSelectEngagement: (engagementId: string) => void;
  riskModeLabel: (mode?: string | null) => string;
  onRefresh: () => void;
  onOpenCockpit: () => void;
  onSelectMission: (mission: Mission, conversationId?: string) => Promise<unknown> | unknown;
  onSelectConversation: (conversation: ConversationRecord) => Promise<unknown> | unknown;
  onOpenWorkspace: (workspace: WorkspaceTarget) => void;
  onOpenReport: (mission: Mission) => Promise<unknown> | unknown;
  onPauseSession: () => Promise<unknown> | unknown;
  onContinueSession: () => Promise<unknown> | unknown;
  onForkSession: (taskId?: string) => Promise<unknown> | unknown;
  /** Pause or continue one mission's own session (the card never guesses which). */
  onControlMissionSession: (
    mission: Mission,
    action: "pause" | "continue",
  ) => Promise<unknown> | unknown;
  /** Cancel or restore the whole project (its conversations stop and stay stopped). */
  onControlProjectLifecycle: (
    engagementId: string,
    action: "cancel" | "restore",
  ) => Promise<unknown> | unknown;
  runAction: RunAction;
  sessionCockpitProps: SessionCockpitCardProps;
  /** False until the project catalog has answered at least once; avoids
   *  rendering an authoritative-looking empty state during a control-plane
   *  restart or the first load. */
  engagementCatalogLoaded?: boolean;
  /** False until the mission catalog has answered; project task counts depend
   *  on it. */
  missionsLoaded?: boolean;
}

export function TaskCenterPage({
  L,
  t,
  engagements,
  missions,
  missionDetail,
  selectedMissionId,
  selectedConversationId,
  actionRequests,
  selectedRuntimeSession,
  selectedRuntimeTask,
  agentGraphRuns,
  latestAgentGraphRun,
  projectFilter,
  onProjectFilterChange,
  onSelectEngagement,
  riskModeLabel,
  onRefresh,
  onOpenCockpit,
  onSelectMission,
  onSelectConversation,
  onOpenWorkspace,
  onOpenReport,
  onPauseSession,
  onContinueSession,
  onForkSession,
  onControlMissionSession,
  onControlProjectLifecycle,
  runAction,
  sessionCockpitProps,
  engagementCatalogLoaded = true,
  missionsLoaded = true,
}: TaskCenterPageProps) {
  const queryClient = useQueryClient();
  const [missionTypeFilter, setMissionTypeFilter] = useState<"all" | "web_asset" | "host_pentest" | "proj">("all");
  const [missionStatusFilter, setMissionStatusFilter] = useState<string>("all");
  const [projectSearch, setProjectSearch] = useState("");
  const [projectSort, setProjectSort] = useState<"latest" | "oldest" | "name_asc" | "name_desc">("latest");
  const [projectVisibleLimit, setProjectVisibleLimit] = useState(40);
  const [missionSearch, setMissionSearch] = useState("");
  const [missionSort, setMissionSort] = useState<"latest" | "oldest" | "name_asc" | "name_desc">("latest");
  // Project and mission catalogs load independently; while either has not
  // answered yet the page must say it is still syncing instead of rendering
  // "0 任务 / 暂无项目", which reads as real state and made operators think
  // their projects had disappeared after a control-plane restart.
  const catalogSyncing = !engagementCatalogLoaded || !missionsLoaded;
  const projectSearchText = projectSearch.trim().toLowerCase();
  const missionSearchText = missionSearch.trim().toLowerCase();
  const hasProjectFilter = Boolean(projectSearchText)
    || missionTypeFilter !== "all"
    || missionStatusFilter !== "all";
  const leftProjects = engagements.filter((project) => {
    if (missionTypeFilter !== "all" && missionTypeFilter !== "proj") {
      if (
        !missions.some(
          (mission) => mission.engagement_id === project.engagement_id && mission.mission_type === missionTypeFilter,
        )
      ) {
        return false;
      }
    }
    // Progress screening is project-level: it filters the project list by the
    // aggregate project status, not the missions inside the active project.
    if (missionStatusFilter !== "all") {
      const projectMissions = missions.filter((mission) => mission.engagement_id === project.engagement_id);
      if (projectStatus(projectMissions, project) !== missionStatusFilter) return false;
    }
    if (
      projectSearchText &&
      ![
        projectDisplayTitle(project),
        projectTargetLabel(project),
        project.engagement_id,
      ].some((value) => value.toLowerCase().includes(projectSearchText))
    ) {
      return false;
    }
    return true;
  }).sort((left, right) => {
    if (projectSort === "name_asc" || projectSort === "name_desc") {
      const compared = projectDisplayTitle(left).localeCompare(projectDisplayTitle(right), undefined, { numeric: true });
      return projectSort === "name_asc" ? compared : -compared;
    }
    const projectActivity = (project: EngagementSummary) => {
      const projectMissions = missions.filter((mission) => mission.engagement_id === project.engagement_id);
      return Math.max(
        new Date(project.created_at).getTime(),
        ...projectMissions.map((mission) => new Date(mission.updated_at).getTime()),
      );
    };
    const compared = projectActivity(left) - projectActivity(right);
    return projectSort === "latest" ? -compared : compared;
  });
  const activeProjectId = projectFilter !== "all" ? projectFilter : leftProjects[0]?.engagement_id || "";
  const activeProjectIndex = leftProjects.findIndex((project) => project.engagement_id === activeProjectId);
  const visibleProjectLimit = Math.max(projectVisibleLimit, activeProjectIndex + 1);
  const visibleProjects = leftProjects.slice(0, visibleProjectLimit);
  const activeProject = engagements.find((engagement) => engagement.engagement_id === activeProjectId) || null;
  const activeProjectAllMissions = activeProject
    ? missions.filter((mission) => mission.engagement_id === activeProject.engagement_id)
    : [];
  const activeProjectMissions = activeProject
    ? missions.filter(
        (mission) =>
          mission.engagement_id === activeProject.engagement_id &&
          (missionTypeFilter === "all" || missionTypeFilter === "proj" || mission.mission_type === missionTypeFilter) &&
          (missionStatusFilter === "all" || mission.status === missionStatusFilter),
      )
      .filter((mission) => {
        if (!missionSearchText) return true;
        return [
          missionProductTitle(mission, L),
          missionProductObjective(mission, L),
          mission.mission_id,
        ].some((value) => value.toLowerCase().includes(missionSearchText));
      })
      .sort((left, right) => {
        if (missionSort === "name_asc" || missionSort === "name_desc") {
          const compared = missionProductTitle(left, L).localeCompare(
            missionProductTitle(right, L),
            undefined,
            { numeric: true },
          );
          return missionSort === "name_asc" ? compared : -compared;
        }
        const compared = new Date(left.updated_at).getTime() - new Date(right.updated_at).getTime();
        return missionSort === "latest" ? -compared : compared;
      })
    : [];

  const { user: currentUser } = useAuth();
  const isAdmin = !currentUser || currentUser.role === "admin";
  const selectedMission = missions.find((item) => item.mission_id === selectedMissionId) || null;
  const selectedMissionPendingRequests = (missionDetail?.action_requests || actionRequests).filter((item) =>
    ["proposed", "waiting_user", "failed"].includes(item.status),
  );
  const selectedConversation = missionDetail?.conversations.find(
    (item) => item.conversation_id === selectedConversationId,
  ) || null;
  const selectedConversationPendingRequests = selectedMissionPendingRequests.filter(
    (item) => item.conversation_id === selectedConversationId,
  );
  const branchOrdinalById = new Map<string, number>();
  missionDetail?.conversations
    .filter((conversation) => conversation.conversation_type === "branch")
    .sort((left, right) => new Date(left.created_at).getTime() - new Date(right.created_at).getTime())
    .forEach((conversation, index) => branchOrdinalById.set(conversation.conversation_id, index + 1));
  const runningCount = missions.filter((item) => item.status === "running").length;
  const waitingCount = missions.filter((item) => item.status === "waiting_user").length;
  const currentOperations = new Set(
    sessionCockpitProps.cockpit?.available_operations.filter((item) => item.enabled).map((item) => item.operation_id) || [],
  );
  const cockpitTasks = sessionCockpitProps.cockpit
    ? [sessionCockpitProps.cockpit.focus_task.task, ...sessionCockpitProps.cockpit.child_tasks]
    : [];
  const hasLiveExecution = cockpitTasks.some((task) =>
    hasLiveTaskExecution(
      task,
      task.task_id === sessionCockpitProps.cockpit?.focus_task.task.task_id
        ? sessionCockpitProps.cockpit.focus_task.has_active_lease
        : false,
    ),
  );
  const baseControls = getSessionControlCapabilities(selectedRuntimeSession, [...currentOperations]);
  const controls = {
    ...baseControls,
    canContinue: baseControls.canContinue && !hasLiveExecution,
  };

  function openProject(engagement: EngagementSummary, workspace: WorkspaceTarget) {
    void runAction(async () => {
      onSelectEngagement(engagement.engagement_id);
      onOpenWorkspace(workspace);
    }, L("generated.openProjectFailed"));
  }

  function handleRenameProject(engagement: EngagementSummary) {
    const currentTitle = stripProjectPrefix(engagement.scope_snapshot?.title?.trim() || "");
    Modal.confirm({
      title: L("scope.renameProject"),
      content: (
        <Space.Compact style={{ width: "100%" }}>
          <Input disabled value={`${STAGE_PREFIX.project} ·`} style={{ width: 92 }} />
          <Input defaultValue={currentTitle} placeholder={L("scope.projectName")} maxLength={200} id="task-project-rename-input" />
        </Space.Compact>
      ),
      okText: L("generated.confirmAction"),
      cancelText: L("common.cancel"),
      onOk: async () => {
        const input = document.getElementById("task-project-rename-input") as HTMLInputElement | null;
        const nextTitle = stripProjectPrefix(input?.value?.trim() || "");
        if (!nextTitle) return;
        await api.renameEngagement(engagement.engagement_id, nextTitle);
        await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.engagements });
        onRefresh();
      },
    });
  }

  function handleRenameMission(mission: Mission) {
    const full = missionProductTitle(mission, L);
    const { prefix, rest } = splitStageTitle(full);
    Modal.confirm({
      title: L("generated.renameConversation"),
      content: (
        <>
          <Typography.Paragraph type="secondary" style={{ marginBottom: 8 }}>
            {L("generated.renamePrefixLocked")}
          </Typography.Paragraph>
          <Space.Compact style={{ width: "100%" }}>
            <Input disabled value={prefix ? `${prefix} ·` : ""} style={{ width: prefix ? 92 : 0 }} />
            <Input defaultValue={rest} maxLength={200} id="task-mission-rename-input" />
          </Space.Compact>
        </>
      ),
      okText: L("generated.confirmAction"),
      cancelText: L("common.cancel"),
      onOk: async () => {
        const input = document.getElementById("task-mission-rename-input") as HTMLInputElement | null;
        const nextRest = input?.value?.trim();
        if (!nextRest || !mission.primary_conversation_id) return;
        const nextTitle = prefix ? `${prefix} · ${nextRest}` : nextRest;
        await api.renameConversation(mission.primary_conversation_id, nextTitle);
        await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.engagements });
        onRefresh();
      },
    });
  }

  function handleArchiveMission(mission: Mission) {
    if (!mission.primary_conversation_id) return;
    Modal.confirm({
      // The action was always an archive -- it calls the archive endpoint and the
      // conversation is restorable from Settings.  It was labelled "delete" with a danger
      // style, which told the reader the wrong thing about what would happen.
      title: L("generated.archiveConversation"),
      content: L("generated.archiveConversationConfirm", {
        value1: missionProductTitle(mission, L),
      }),
      okText: L("generated.archiveConversation"),
      cancelText: L("generated.cancel.68f563da"),
      onOk: async () => {
        await api.archiveConversation(mission.primary_conversation_id);
        await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.engagements });
        onRefresh();
      },
    });
  }

  function handleDeleteProject(engagement: EngagementSummary) {
    Modal.confirm({
      title: L("generated.deleteProjectConfirmTitle"),
      content: `${engagement.engagement_id} (${projectDisplayTitle(engagement)})`,
      okButtonProps: { danger: true },
      okText: L("generated.delete"),
      cancelText: L("generated.cancel.68f563da"),
      onOk: () => handleDeleteProjectConfirmed(engagement),
    });
  }

  function handleCancelProject(engagement: EngagementSummary) {
    // Cancelling is the broadest stop this console offers: it pauses every conversation of
    // the project and holds them until the project is restored, so it asks first -- the same
    // courtesy deleting and archiving already give.
    Modal.confirm({
      title: L("generated.cancelProjectConfirmTitle"),
      content: L("generated.cancelProjectConfirmBody"),
      okText: L("generated.cancelProject"),
      cancelText: L("generated.cancel.68f563da"),
      onOk: () =>
        runAction(
          () => onControlProjectLifecycle(engagement.engagement_id, "cancel"),
          L("generated.cancelProjectFailed"),
        ),
    });
  }

  function handleDeleteProjectConfirmed(engagement: EngagementSummary) {
    const queryKey = netsecQueryKeys.global.engagements;
    queryClient.setQueryData<{ engagements?: EngagementSummary[] }>(queryKey, (current) => ({
      engagements: (current?.engagements || []).filter((item) => item.engagement_id !== engagement.engagement_id),
    }));
    void api.deleteEngagement(engagement.engagement_id)
      .catch(() => message.error(L("generated.deleteConversationFailed")))
      .finally(() => {
        void queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.engagements });
        onRefresh();
      });
  }

  return (
    <>
      <WorkspaceOverview
        eyebrow={L("generated.taskCenter.7e683e3d")}
        title={L("generated.agentMissions")}
        description={L("generated.eachItemIsAnIndependentAgentMissionWithPauseResumeForkAnd")}
        metrics={[
          { label: L("generated.missions"), value: catalogSyncing ? "—" : String(missions.length) },
          { label: L("generated.projects"), value: catalogSyncing ? "—" : String(engagements.length) },
          { label: L("generated.running"), value: catalogSyncing ? "—" : String(runningCount) },
          { label: L("generated.needsReview.a45e4822"), value: catalogSyncing ? "—" : String(waitingCount) },
          {
            label: L("generated.currentGates"),
            value: catalogSyncing ? "—" : String(selectedMissionPendingRequests.length),
          },
        ]}
        actions={
          <Space>
            <Button onClick={onRefresh}>{t("common.refresh")}</Button>
            <Button type="primary" icon={<MessageOutlined />} onClick={onOpenCockpit}>
              {selectedMission ? L("generated.openConversation.a62df364") : L("generated.newAgentConversation")}
            </Button>
          </Space>
        }
      />

      <Panel title={L("generated.missions.66e29b68")} eyebrow={L("generated.userFacingObjectives")} span="span-12">
        <Space style={{ marginBottom: 12 }} wrap>
          <Select
            size="small"
            style={{ width: 140 }}
            value={missionTypeFilter}
            onChange={setMissionTypeFilter}
            options={[
              { value: "all", label: L("generated.allTypes") },
              { value: "web_asset", label: STAGE_PREFIX.recon },
              { value: "host_pentest", label: STAGE_PREFIX.host },
              { value: "proj", label: STAGE_PREFIX.project },
            ]}
          />
          <Select
            size="small"
            style={{ width: 140 }}
            value={missionStatusFilter}
            onChange={setMissionStatusFilter}
            options={[
              { value: "all", label: L("generated.allProgress") },
              { value: "running", label: L("generated.running") },
              { value: "waiting_user", label: L("generated.needsReview.a45e4822") },
              { value: "paused", label: L("settings.status.paused") },
              { value: "budget_exhausted", label: L("generated.budgetExhausted") },
              { value: "completed", label: L("generated.completed") },
              { value: "failed", label: L("generated.failed") },
              { value: "not_started", label: L("settings.status.not_started") },
            ]}
          />
          <Input
            size="small"
            allowClear
            style={{ width: 190 }}
            placeholder={L("task.searchProjects")}
            value={projectSearch}
            onChange={(event) => setProjectSearch(event.target.value)}
          />
          <Select
            size="small"
            style={{ width: 138 }}
            value={projectSort}
            onChange={setProjectSort}
            options={[
              { value: "latest", label: L("task.sortLatestActivity") },
              { value: "oldest", label: L("task.sortOldestActivity") },
              { value: "name_asc", label: L("task.sortNameAsc") },
              { value: "name_desc", label: L("task.sortNameDesc") },
            ]}
          />
          <Input
            size="small"
            allowClear
            style={{ width: 190 }}
            placeholder={L("task.searchMissions")}
            value={missionSearch}
            onChange={(event) => setMissionSearch(event.target.value)}
          />
          <Select
            size="small"
            style={{ width: 138 }}
            value={missionSort}
            onChange={setMissionSort}
            options={[
              { value: "latest", label: L("task.sortLatestActivity") },
              { value: "oldest", label: L("task.sortOldestActivity") },
              { value: "name_asc", label: L("task.sortNameAsc") },
              { value: "name_desc", label: L("task.sortNameDesc") },
            ]}
          />
        </Space>
        <div className="task-center-panes">
          <div className="task-center-projects">
            <Text strong className="task-center-pane-title">{L("generated.projects")}</Text>
            {leftProjects.length ? (
              <div className="task-center-project-nav" role="list">
                {visibleProjects.map((project) => {
                  const active = project.engagement_id === activeProjectId;
                  const projectMissions = missions.filter((mission) => mission.engagement_id === project.engagement_id);
                  return (
                    <button
                      key={project.engagement_id}
                      type="button"
                      role="listitem"
                      className={`task-center-project-nav-item ${active ? "active" : ""}`}
                      onClick={() => onProjectFilterChange(project.engagement_id)}
                    >
                      <span className="task-center-project-nav-name">{projectDisplayTitle(project)}</span>
                      <span className="task-center-project-nav-meta">{projectTargetLabel(project)}</span>
                      <span className="task-center-project-nav-status">
                        <Badge tone={runtimeTaskTone(projectStatus(projectMissions, project))}>
                          {projectStatusLabel(projectStatus(projectMissions, project), L)}
                        </Badge>
                        <span> · {projectMissions.length} {L("generated.missions")}</span>
                      </span>
                    </button>
                  );
                })}
                {leftProjects.length > visibleProjectLimit ? (
                  <Button
                    type="link"
                    onClick={() => setProjectVisibleLimit((current) => current + 40)}
                  >
                    {t("common.loadMore")}
                  </Button>
                ) : null}
              </div>
            ) : (
              <Empty>
                {catalogSyncing
                  ? L("generated.syncingProjectCatalog")
                  : hasProjectFilter
                    ? L("scope.noMatchingProjects")
                    : L("generated.noProjectsYet")}
              </Empty>
            )}
          </div>
          <div className="task-center-detail">
            {activeProject ? (
              <>
                <Card size="small" className="project-card mission-card task-center-project-summary">
                  <Flex className="mission-card-layout" justify="space-between" align="center" gap={16} wrap>
                    <div style={{ minWidth: 0, flex: "1 1 auto" }}>
                      <Title level={5} style={{ marginBottom: 4 }}>{projectDisplayTitle(activeProject)}</Title>
                      <Space size={6} wrap>
                        <Badge tone="proj">Proj</Badge>
                        <Tooltip title={activeProject.engagement_id}>
                          <Text type="secondary" style={{ cursor: "help" }}>{projectTargetLabel(activeProject)}</Text>
                        </Tooltip>
                      </Space>
                      <Space size={12} wrap className="mission-card-meta" style={{ marginTop: 6 }}>
                        <Badge tone={runtimeTaskTone(projectStatus(activeProjectAllMissions, activeProject))}>
                          {projectStatusLabel(projectStatus(activeProjectAllMissions, activeProject), L)}
                        </Badge>
                        <Badge tone="neutral">{riskModeLabel(activeProject.scope_snapshot?.risk_mode)}</Badge>
                        {Boolean(activeProject.scope_snapshot?.benchmark_mode) ? <Badge tone="warn">Benchmark</Badge> : null}
                        <Text type="secondary">{L("scope.projectCreatedAt")}: {formatTime(activeProject.created_at)}</Text>
                      </Space>
                    </div>
                    <Space className="mission-card-actions" wrap>
                      <Button icon={<FileTextOutlined />} onClick={() => openProject(activeProject, "reports")}>
                        {L("generated.openProjectReport")}
                      </Button>
                      <Button icon={<EditOutlined />} onClick={() => handleRenameProject(activeProject)}>
                        {L("scope.renameProject")}
                      </Button>
                      <Button danger icon={<DeleteOutlined />} onClick={() => handleDeleteProject(activeProject)}>
                        {L("scope.deleteProject")}
                      </Button>
                      {/* The project-level stop and its way back.  Cancelling pauses every
                          conversation of the project and blocks resuming until restore --
                          a different level from a conversation's own pause. */}
                      {activeProject.cancelled ? (
                        <Button
                          icon={<PlayCircleOutlined />}
                          onClick={() =>
                            runAction(
                              () => onControlProjectLifecycle(activeProject.engagement_id, "restore"),
                              L("generated.restoreProjectFailed"),
                            )
                          }
                        >
                          {L("generated.restoreProject")}
                        </Button>
                      ) : (
                        <Button
                          icon={<PauseOutlined />}
                          onClick={() => handleCancelProject(activeProject)}
                        >
                          {L("generated.cancelProject")}
                        </Button>
                      )}
                    </Space>
                  </Flex>
                </Card>
                <div className="mission-list task-center-mission-list" role="list">
                  {activeProjectMissions.length ? (
                    activeProjectMissions.map((mission) => {
                      const selected = mission.mission_id === selectedMissionId;
                      const displayMission = selected && missionDetail?.mission
                        ? missionDetail.mission
                        : mission;
                      const missionPending = selected
                        ? selectedMissionPendingRequests.length
                        : mission.status === "waiting_user"
                          ? 1
                          : 0;
                      const resultWorkspace: WorkspaceTarget = mission.mission_type === "host_pentest" ? "host" : "assets";
                      const missionTargetSession = selected ? sessionCockpitProps.cockpit?.target_session : null;
                      const missionEvidenceCount = missionTargetSession?.host_run_id
                        && mission.host_run_ids.includes(missionTargetSession.host_run_id)
                        ? (missionTargetSession.evidence_count ?? missionTargetSession.evidence.length)
                        : displayMission.evidence_refs.length;
                      return (
                        <div className="mission-list-item" role="listitem" key={mission.mission_id}>
                          <Card className={`mission-card ${selected ? "selected" : ""}`} size="small">
                            <Flex className="mission-card-layout" justify="space-between" align="center" gap={20}>
                              <Button
                                type="text"
                                className="mission-card-main"
                                onClick={() => runAction(() => onSelectMission(mission), L("generated.switchMissionFailed"))}
                              >
                                <Flex align="center" gap={10} wrap>
                                  {/* A long target URL in the title used to wrap at an arbitrary
                                      point, leaving one orphan character on its own line. Two
                                      lines with a tooltip keeps the row tidy without hiding the
                                      value the title carries. */}
                                  <Tooltip title={missionProductTitle(mission, L)}>
                                    <Title level={5} className="mission-card-title">
                                      {compact(missionProductTitle(mission, L), 96)}
                                    </Title>
                                  </Tooltip>
                                  <Badge tone={runtimeTaskTone(mission.status)}>{statusLabel(mission.status, L)}</Badge>
                                  <Badge tone={mission.mission_type === "host_pentest" ? "host" : "asm"}>
                                    {stagePrefixForMissionType(mission.mission_type)}
                                  </Badge>
                                </Flex>
                                <Text type="secondary">{compact(missionProductObjective(mission, L), 180)}</Text>
                                <Space size={14} wrap className="mission-card-meta">
                                  <Text type="secondary">{formatTime(mission.updated_at)}</Text>
                                  <Text type="secondary">{L("generated.evidence.04705257", { value1: missionEvidenceCount })}</Text>
                                  <Tooltip title={L("generated.loadedSkillsHint")}>
                                    <Text type="secondary">{L("generated.loadedSkills", { value1: displayMission.skill_refs.length })}</Text>
                                  </Tooltip>
                                  {missionPending ? <Text type="warning">{L("generated.awaitingReview", { value1: missionPending })}</Text> : null}
                                </Space>
                              </Button>
                              <Space className="mission-card-actions" wrap>
                                <Button
                                  type="primary"
                                  icon={<MessageOutlined />}
                                  onClick={() => runAction(async () => {
                                    await onSelectMission(mission);
                                    onOpenCockpit();
                                  }, L("generated.openMissionFailed"))}
                                >
                                  {L("generated.conversation")}
                                </Button>
                                <Button icon={mission.mission_type === "host_pentest" ? <PlayCircleOutlined /> : undefined} onClick={() => {
                                  void runAction(async () => {
                                    await onSelectMission(mission);
                                    onOpenWorkspace(resultWorkspace);
                                  }, L("generated.openStageResultFailed"));
                                }}>
                                  {L("generated.results")}
                                </Button>
                                <Button icon={<FileTextOutlined />} onClick={() => runAction(() => onOpenReport(mission), L("generated.openReportViewFailed"))}>
                                  {L("generated.reportView")}
                                </Button>
                                <Button icon={<EditOutlined />} onClick={() => handleRenameMission(mission)}>
                                  {L("generated.renameConversation")}
                                </Button>
                                {(() => {
                                  // The card pauses or continues *its own* session -- the same
                                  // action as the right-rail control and the composer button.
                                  // A finished mission has nothing to pause, so the control stays
                                  // visible and disabled rather than disappearing.
                                  const status = String(mission.status || "").toLowerCase();
                                  const pausable = ["running", "waiting_user"].includes(status);
                                  // A cancelled project pauses every conversation and holds them
                                  // there: the operator restores the project first.  Leaving this
                                  // button live would only produce a rejected request, so it keeps
                                  // the action it would perform ("resume") and explains why it
                                  // cannot run right now.
                                  const resumable = status === "paused";
                                  const blockedByProjectCancel = resumable && Boolean(activeProject.cancelled);
                                  return (
                                    <Tooltip title={blockedByProjectCancel ? L("generated.projectCancelledResumeBlocked") : undefined}>
                                      <Button
                                        icon={resumable ? <PlayCircleOutlined /> : <PauseOutlined />}
                                        disabled={(!pausable && !resumable) || blockedByProjectCancel}
                                        onClick={() =>
                                          runAction(
                                            () =>
                                              onControlMissionSession(
                                                mission,
                                                resumable ? "continue" : "pause",
                                              ),
                                            resumable
                                              ? L("generated.continueMissionFailed")
                                              : L("generated.pauseMissionFailed"),
                                          )
                                        }
                                      >
                                        {resumable ? L("generated.resume") : L("generated.pause")}
                                      </Button>
                                    </Tooltip>
                                  );
                                })()}
                                <Button icon={<InboxOutlined />} onClick={() => handleArchiveMission(mission)}>
                                  {L("generated.archiveConversation")}
                                </Button>
                              </Space>
                            </Flex>
                          </Card>
                        </div>
                      );
                    })
                  ) : (
                    <Empty>
                      {activeProjectAllMissions.length
                        ? L("task.noMatchingMissions")
                        : L("generated.noMissionsYetEnterAnAuthorizedDomainUrlCidrIpOrPort")}
                    </Empty>
                  )}
                </div>
              </>
            ) : (
              <Empty>{L("generated.selectProjectToViewTasks")}</Empty>
            )}
          </div>
        </div>
      </Panel>
      {selectedMission && missionDetail ? (
        <Panel title={L("generated.currentMission")} eyebrow={phaseLabel(selectedMission.mission_type, L)} span="span-12">
          <Flex className="mission-focus" vertical gap={16}>
            <Flex justify="space-between" align="center" gap={16} wrap>
              <div>
                <Title level={4}>{missionProductTitle(selectedMission, L)}</Title>
                <Text type="secondary">{missionProductObjective(selectedMission, L)}</Text>
                <Space size={8} wrap className="mission-focus-statuses">
                  <Badge tone={runtimeTaskTone(selectedMission.status)}>
                    {L("generated.mission")}: {statusLabel(selectedMission.status, L)}
                  </Badge>
                  {selectedConversation ? (
                    <Badge tone={runtimeTaskTone(selectedConversation.status)}>
                      {L("generated.conversation")}: {statusLabel(selectedConversation.status, L)}
                    </Badge>
                  ) : null}
                </Space>
              </div>
              <Space wrap>
                {selectedConversationPendingRequests.length ? (
                  <Button type="primary" icon={<MessageOutlined />} onClick={onOpenCockpit}>
                    {L("generated.reviewHumanGate")}
                  </Button>
                ) : controls.canContinue ? (
                  <Button type="primary" icon={<PlayCircleOutlined />} onClick={() => runAction(onContinueSession, L("generated.continueMissionFailed"))}>{L("generated.continue.e52f972c")}</Button>
                ) : (
                  <Button icon={<PauseOutlined />} disabled={!controls.canPause} onClick={() => runAction(onPauseSession, L("generated.pauseMissionFailed"))}>{L("generated.pause")}</Button>
                )}
                <Button icon={<BranchesOutlined />} disabled={!controls.canFork} onClick={() => runAction(() => onForkSession(selectedRuntimeSession?.root_task_id), L("generated.forkMissionFailed"))}>{L("generated.forkCheckpoint")}</Button>
              </Space>
            </Flex>

            {missionDetail.conversations.length > 1 ? (
              <div className="mission-conversation-branches">
                <Text strong>{L("generated.conversationBranches")}</Text>
                <Space wrap>
                  {missionDetail.conversations.map((conversation) => (
                    <Button
                      key={conversation.conversation_id}
                      type={conversation.conversation_id === selectedConversationId ? "primary" : "default"}
                      icon={conversation.conversation_type === "branch" ? <BranchesOutlined /> : <MessageOutlined />}
                      onClick={() => runAction(() => onSelectConversation(conversation), L("generated.switchBranchFailed"))}
                    >
                      {compact(
                        conversationRecordProductTitle(
                          conversation,
                          selectedMission,
                          L,
                          branchOrdinalById.get(conversation.conversation_id) || 1,
                        ),
                        40,
                      )}
                    </Button>
                  ))}
                </Space>
              </div>
            ) : null}
          </Flex>
        </Panel>
      ) : null}

      {isAdmin ? (
      <AdvancedSection
        title={L("generated.developerDiagnostics")}
        description={`${L("runtime.diagnostics.intro")} ${L("generated.inspectRawLanggraphCheckpointsRuntimeSchedulingAndSessionRecoveryState")}`}
        className="span-12 runtime-advanced-section"
      >
        <GraphRuntimeTraceCard L={L} latestRun={latestAgentGraphRun} runs={agentGraphRuns} onOpenGates={onOpenCockpit} />
        <SessionCockpitCard {...sessionCockpitProps} />
      </AdvancedSection>
      ) : null}
      <RuntimeV3RunPanel runId={runtimeV3RunIdForTask(selectedRuntimeTask)} />
    </>
  );
}

function stripProjectPrefix(value: string): string {
  // One implementation for every prefix the platform stores (Proj/Recon/Host
  // and their historical spellings) so a rename never doubles or drops one.
  return stripStagePrefix(value);
}
