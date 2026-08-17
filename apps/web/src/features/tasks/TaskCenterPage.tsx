import { BranchesOutlined, FileTextOutlined, MessageOutlined, PauseOutlined, PlayCircleOutlined } from "@ant-design/icons";
import { Button, Card, Flex, Select, Space, Typography } from "antd";
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../api";
import type { ComponentProps } from "react";

import { GraphRuntimeTraceCard } from "../../components/graph-runtime-trace-card";
import { useAuth } from "../auth/auth-context";
import { SessionCockpitCard } from "../../components/session-cockpit";
import { AdvancedSection, WorkspaceOverview } from "../../components/product-workspace";
import { Badge, Empty, Panel } from "../../components/ui";
import type {
  ActionRequest,
  AgentRuntimeSession,
  AgentRuntimeSessionCockpitResponse,
  EngagementAgentGraphRunHistoryRecord,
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

const { Text, Title } = Typography;
type SessionCockpitCardProps = ComponentProps<typeof SessionCockpitCard>;

interface TaskCenterPageProps {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t: (key: string) => string;
  missions: Mission[];
  missionDetail: MissionDetailResponse | null;
  selectedMissionId: string;
  selectedConversationId: string;
  actionRequests: ActionRequest[];
  selectedRuntimeSession: AgentRuntimeSession | null;
  agentGraphRuns: EngagementAgentGraphRunHistoryRecord[];
  latestAgentGraphRun: EngagementAgentGraphRunHistoryRecord | null;
  onRefresh: () => void;
  onOpenCockpit: () => void;
  onSelectMission: (mission: Mission, conversationId?: string) => Promise<unknown> | unknown;
  onSelectConversation: (conversation: ConversationRecord) => Promise<unknown> | unknown;
  onOpenWorkspace: (workspace: WorkspaceTarget) => void;
  onOpenReport: (mission: Mission) => Promise<unknown> | unknown;
  onPauseSession: () => Promise<unknown> | unknown;
  onContinueSession: () => Promise<unknown> | unknown;
  onForkSession: (taskId?: string) => Promise<unknown> | unknown;
  runAction: RunAction;
  shortStatusLabel: (status?: string) => string;
  sessionCockpitProps: SessionCockpitCardProps;
}

export function TaskCenterPage({
  L,
  t,
  missions,
  missionDetail,
  selectedMissionId,
  selectedConversationId,
  actionRequests,
  selectedRuntimeSession,
  agentGraphRuns,
  latestAgentGraphRun,
  onRefresh,
  onOpenCockpit,
  onSelectMission,
  onSelectConversation,
  onOpenWorkspace,
  onOpenReport,
  onPauseSession,
  onContinueSession,
  onForkSession,
  runAction,
  shortStatusLabel,
  sessionCockpitProps,
}: TaskCenterPageProps) {
  const [missionTypeFilter, setMissionTypeFilter] = useState<"all" | "web_asset" | "host_pentest">("all");
  const [missionStatusFilter, setMissionStatusFilter] = useState<string>("all");
  const { data: engagementsData } = useQuery({
    queryKey: ["netsec", "engagements"],
    queryFn: () => api.listEngagements() as Promise<{ engagements?: { engagement_id: string; scope_snapshot?: { allowed_roots?: string[] } }[] }>,
    staleTime: 30_000,
  });
  const engagements = engagementsData?.engagements || [];
  const projectByEngagement = new Map<string, string>(
    engagements.map((item: { engagement_id: string; scope_snapshot?: { allowed_roots?: string[] } }) => {
      const roots = item.scope_snapshot?.allowed_roots || [];
      const target = roots.length ? roots[0].replace(/^https?:\/\//, "").replace(/\/$/, "") : item.engagement_id;
      return [item.engagement_id, `Proj ? ${target}`] as const;
    }),
  );
  const filteredMissions = missions.filter((mission) => {
    if (missionTypeFilter !== "all" && mission.mission_type !== missionTypeFilter) return false;
    if (missionStatusFilter !== "all" && mission.status !== missionStatusFilter) return false;
    return true;
  });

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

  return (
    <>
      <WorkspaceOverview
        eyebrow={L("generated.taskCenter.7e683e3d")}
        title={L("generated.agentMissions")}
        description={L("generated.eachItemIsAnIndependentAgentMissionWithPauseResumeForkAnd")}
        metrics={[
          { label: L("generated.missions"), value: String(missions.length) },
          { label: L("generated.running"), value: String(runningCount) },
          { label: L("generated.needsReview.a45e4822"), value: String(waitingCount) },
          { label: L("generated.currentGates"), value: String(selectedMissionPendingRequests.length) },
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
              { value: "web_asset", label: `ASM` },
              { value: "host_pentest", label: `Host` },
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
              { value: "completed", label: L("generated.completed") },
              { value: "failed", label: L("generated.failed") },
            ]}
          />
        </Space>
        {filteredMissions.length ? (
          <div className="mission-list" role="list">
            {filteredMissions.map((mission) => {
              const selected = mission.mission_id === selectedMissionId;
              const missionPending = selected
                ? selectedMissionPendingRequests.length
                : mission.status === "waiting_user"
                  ? 1
                  : 0;
              const resultWorkspace: WorkspaceTarget = mission.mission_type === "host_pentest" ? "host" : "assets";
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
                          <Title level={5}>{compact(missionProductTitle(mission, L), 96)}</Title>
                          <Badge tone={runtimeTaskTone(mission.status)}>{shortStatusLabel(mission.status)}</Badge>
                          <Badge tone={mission.mission_type === "host_pentest" ? "ready" : "neutral"}>
                            {mission.mission_type === "host_pentest" ? L("generated.hostPentest") : L("generated.assetsWeb")}
                          </Badge>
                          {projectByEngagement.get(mission.engagement_id) ? (
                            <Badge tone="processing">{String(projectByEngagement.get(mission.engagement_id))}</Badge>
                          ) : null}
                        </Flex>
                        <Text type="secondary">{compact(missionProductObjective(mission, L), 180)}</Text>
                        <Space size={14} wrap className="mission-card-meta">
                          <Text type="secondary">{formatTime(mission.updated_at)}</Text>
                          <Text type="secondary">{L("generated.evidence.04705257", { value1: mission.evidence_refs.length })}</Text>
                          <Text type="secondary">{L("generated.skills.2d0474f0", { value1: mission.skill_refs.length })}</Text>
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
                        <Button icon={<FileTextOutlined />} disabled={!mission.report_id} onClick={() => runAction(() => onOpenReport(mission), L("generated.openReportViewFailed"))}>
                          {L("generated.reportView")}
                        </Button>
                      </Space>
                    </Flex>
                  </Card>
                </div>
              );
            })}
          </div>
        ) : (
          <Empty>{L("generated.noMissionsYetEnterAnAuthorizedDomainUrlCidrIpOrPort")}</Empty>
        )}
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
                    {L("generated.mission")}: {shortStatusLabel(selectedMission.status)}
                  </Badge>
                  {selectedConversation ? (
                    <Badge tone={runtimeTaskTone(selectedConversation.status)}>
                      {L("generated.conversation")}: {shortStatusLabel(selectedConversation.status)}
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
      <AdvancedSection title={L("generated.developerDiagnostics")} description={L("generated.inspectRawLanggraphCheckpointsRuntimeSchedulingAndSessionRecoveryState")} className="span-12 runtime-advanced-section">
        <GraphRuntimeTraceCard L={L} latestRun={latestAgentGraphRun} runs={agentGraphRuns} onOpenGates={onOpenCockpit} />
        <SessionCockpitCard {...sessionCockpitProps} />
      </AdvancedSection>
      ) : null}
    </>
  );
}
