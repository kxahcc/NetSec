import { BranchesOutlined, FileTextOutlined, MessageOutlined, PauseOutlined, PlayCircleOutlined } from "@ant-design/icons";
import { Button, Card, Flex, List, Space, Typography } from "antd";
import type { ComponentProps } from "react";

import { GraphRuntimeTraceCard } from "../../components/graph-runtime-trace-card";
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
import { getSessionControlCapabilities } from "../cockpit/session-control-capabilities";
import {
  conversationRecordProductTitle,
  missionProductObjective,
  missionProductTitle,
} from "../../product/mission-presentation";

const { Text, Title } = Typography;
type SessionCockpitCardProps = ComponentProps<typeof SessionCockpitCard>;

interface TaskCenterPageProps {
  L: (zh: string, en: string) => string;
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
  const selectedMission = missions.find((item) => item.mission_id === selectedMissionId) || null;
  const pendingRequests = actionRequests.filter((item) => ["proposed", "waiting_user", "failed"].includes(item.status));
  const selectedMissionPendingRequests = (missionDetail?.action_requests || actionRequests).filter((item) =>
    ["proposed", "waiting_user", "failed"].includes(item.status),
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
  const controls = getSessionControlCapabilities(selectedRuntimeSession, [...currentOperations]);

  return (
    <>
      <WorkspaceOverview
        eyebrow={L("任务中心", "Task center")}
        title={L("Agent 测试任务", "Agent missions")}
        description={L(
          "每个条目都是一个可独立暂停、恢复、分叉和生成报告的 Agent 任务。Stage 1 与每个 Host 目标分别管理。",
          "Each item is an independent Agent mission with pause, resume, fork and report lifecycle. Stage 1 and every Host target are managed separately.",
        )}
        metrics={[
          { label: L("任务", "Missions"), value: String(missions.length) },
          { label: L("运行中", "Running"), value: String(runningCount) },
          { label: L("待确认", "Needs review"), value: String(waitingCount) },
          { label: L("当前任务确认", "Current gates"), value: String(selectedMissionPendingRequests.length) },
        ]}
        actions={
          <Space>
            <Button onClick={onRefresh}>{t("common.refresh")}</Button>
            <Button type="primary" icon={<MessageOutlined />} onClick={onOpenCockpit}>
              {selectedMission ? L("打开当前会话", "Open conversation") : L("新建 Agent 会话", "New Agent conversation")}
            </Button>
          </Space>
        }
      />

      <Panel title={L("任务列表", "Missions")} eyebrow={L("面向用户的执行目标", "User-facing objectives")} span="span-12">
        {missions.length ? (
          <List
            className="mission-list"
            dataSource={missions}
            rowKey="mission_id"
            renderItem={(mission) => {
              const selected = mission.mission_id === selectedMissionId;
              const missionPending = selected
                ? selectedMissionPendingRequests.length
                : mission.status === "waiting_user"
                  ? 1
                  : 0;
              const resultWorkspace: WorkspaceTarget = mission.mission_type === "host_pentest" ? "host" : "assets";
              return (
                <List.Item className="mission-list-item">
                  <Card className={`mission-card ${selected ? "selected" : ""}`} size="small">
                    <Flex className="mission-card-layout" justify="space-between" align="center" gap={20}>
                      <Button
                        type="text"
                        className="mission-card-main"
                        onClick={() => runAction(() => onSelectMission(mission), L("切换任务失败", "Switch mission failed"))}
                      >
                        <Flex align="center" gap={10} wrap>
                          <Title level={5}>{compact(missionProductTitle(mission, L), 96)}</Title>
                          <Badge tone={runtimeTaskTone(mission.status)}>{shortStatusLabel(mission.status)}</Badge>
                          <Badge tone={mission.mission_type === "host_pentest" ? "ready" : "neutral"}>
                            {mission.mission_type === "host_pentest" ? L("Host 深测", "Host pentest") : L("资产与 Web", "Assets & Web")}
                          </Badge>
                        </Flex>
                        <Text type="secondary">{compact(missionProductObjective(mission, L), 180)}</Text>
                        <Space size={14} wrap className="mission-card-meta">
                          <Text type="secondary">{formatTime(mission.updated_at)}</Text>
                          <Text type="secondary">{L(`${mission.evidence_refs.length} 条证据`, `${mission.evidence_refs.length} evidence`)}</Text>
                          <Text type="secondary">{L(`${mission.skill_refs.length} 个 Skills`, `${mission.skill_refs.length} skills`)}</Text>
                          {missionPending ? <Text type="warning">{L(`${missionPending} 项等待确认`, `${missionPending} awaiting review`)}</Text> : null}
                        </Space>
                      </Button>
                      <Space className="mission-card-actions" wrap>
                        <Button
                          type="primary"
                          icon={<MessageOutlined />}
                          onClick={() => runAction(async () => {
                            await onSelectMission(mission);
                            onOpenCockpit();
                          }, L("打开任务失败", "Open mission failed"))}
                        >
                          {L("会话", "Conversation")}
                        </Button>
                        <Button icon={mission.mission_type === "host_pentest" ? <PlayCircleOutlined /> : undefined} onClick={() => {
                          void runAction(async () => {
                            await onSelectMission(mission);
                            onOpenWorkspace(resultWorkspace);
                          }, L("打开阶段结果失败", "Open stage result failed"));
                        }}>
                          {L("结果", "Results")}
                        </Button>
                        <Button icon={<FileTextOutlined />} disabled={!mission.report_id} onClick={() => runAction(() => onOpenReport(mission), L("打开报告失败", "Open report failed"))}>
                          {L("报告", "Report")}
                        </Button>
                      </Space>
                    </Flex>
                  </Card>
                </List.Item>
              );
            }}
          />
        ) : (
          <Empty>{L("还没有任务。请在 Agent 对话中输入授权域名、URL、CIDR、IP 或端口。", "No missions yet. Enter an authorized domain, URL, CIDR, IP or port in Agent Chat.")}</Empty>
        )}
      </Panel>

      {selectedMission && missionDetail ? (
        <Panel title={L("当前任务", "Current mission")} eyebrow={phaseLabel(selectedMission.mission_type, L)} span="span-12">
          <Flex className="mission-focus" vertical gap={16}>
            <Flex justify="space-between" align="center" gap={16} wrap>
              <div>
                <Title level={4}>{missionProductTitle(selectedMission, L)}</Title>
                <Text type="secondary">{missionProductObjective(selectedMission, L)}</Text>
              </div>
              <Space wrap>
                {selectedMissionPendingRequests.length ? (
                  <Button type="primary" icon={<MessageOutlined />} onClick={onOpenCockpit}>
                    {L("处理人工确认", "Review Human Gate")}
                  </Button>
                ) : controls.canContinue ? (
                  <Button type="primary" icon={<PlayCircleOutlined />} onClick={() => runAction(onContinueSession, L("继续任务失败", "Continue mission failed"))}>{L("继续", "Continue")}</Button>
                ) : (
                  <Button icon={<PauseOutlined />} disabled={!controls.canPause} onClick={() => runAction(onPauseSession, L("暂停任务失败", "Pause mission failed"))}>{L("暂停", "Pause")}</Button>
                )}
                <Button icon={<BranchesOutlined />} disabled={!controls.canFork} onClick={() => runAction(() => onForkSession(selectedRuntimeSession?.root_task_id), L("分叉任务失败", "Fork mission failed"))}>{L("从检查点分叉", "Fork checkpoint")}</Button>
              </Space>
            </Flex>

            {missionDetail.conversations.length > 1 ? (
              <div className="mission-conversation-branches">
                <Text strong>{L("会话分支", "Conversation branches")}</Text>
                <Space wrap>
                  {missionDetail.conversations.map((conversation) => (
                    <Button
                      key={conversation.conversation_id}
                      type={conversation.conversation_id === selectedConversationId ? "primary" : "default"}
                      icon={conversation.conversation_type === "branch" ? <BranchesOutlined /> : <MessageOutlined />}
                      onClick={() => runAction(() => onSelectConversation(conversation), L("切换会话分支失败", "Switch branch failed"))}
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

      <AdvancedSection title={L("开发者诊断", "Developer diagnostics")} description={L("查看 LangGraph checkpoint、Runtime 调度和会话恢复原始状态。", "Inspect raw LangGraph checkpoints, Runtime scheduling and session recovery state.")} className="span-12 runtime-advanced-section">
        <GraphRuntimeTraceCard L={L} latestRun={latestAgentGraphRun} runs={agentGraphRuns} onOpenGates={onOpenCockpit} />
        <SessionCockpitCard {...sessionCockpitProps} />
      </AdvancedSection>
    </>
  );
}
