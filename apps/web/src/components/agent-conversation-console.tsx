import type { ReactNode } from "react";
import { Skeleton } from "antd";

import { AgentConversation } from "../features/cockpit/AgentConversation";
import { AgentRightRail } from "../features/cockpit/AgentRightRail";
import { hasLiveTaskExecution } from "../features/cockpit/session-control-capabilities";
import {
  buildConversationTurns,
  cleanText,
  roleLabel,
  runtimeTaskTitleLabel,
} from "./agent-conversation-utils";
import { useI18n } from "../i18n";
import { compact } from "../ui-format";
import { missionProductTitle } from "../product/mission-presentation";
import type {
  ActionRequest,
  ActionRequestDecision,
  AgentEvent,
  AgentRuntimeSession,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeSnapshot,
  AgentRuntimeTask,
  AgentToolLoopHistoryResponse,
  EngagementAgentGraphRunHistoryRecord,
  OperatorIntakeHistoryResponse,
  OperatorIntakePlan,
  Mission,
  ConversationRecord,
} from "../types";

export function AgentConversationConsole({
  promptValue,
  onPromptChange,
  onPlan,
  onCommit,
  canCommit,
  busy,
  notice,
  modelLabel,
  accessLabel,
  currentEngagementId,
  plan,
  history,
  runtime,
  agentGraphRuns,
  latestAgentGraphRun,
  selectedRuntimeTask,
  selectedRuntimeSession,
  cockpit,
  toolLoop,
  actionRequests,
  mission,
  conversation,
  conversationDisplayTitle,
  restoringConversation = false,
  events,
  advancedSlot,
  debugSlot,
  onOpenWorkspace,
  onRefresh,
  onLoadCockpit,
  onLoadEnvelope,
  onDecideActionRequest,
  onPause,
  onContinue,
  onFork,
  onTick,
}: {
  promptValue: string;
  onPromptChange: (value: string) => void;
  onPlan: () => void;
  onCommit: () => void;
  canCommit: boolean;
  busy: boolean;
  notice: string;
  modelLabel: string;
  accessLabel: string;
  currentEngagementId: string;
  plan: OperatorIntakePlan | null;
  history: OperatorIntakeHistoryResponse | null;
  runtime: AgentRuntimeSnapshot | null;
  agentGraphRuns: EngagementAgentGraphRunHistoryRecord[];
  latestAgentGraphRun: EngagementAgentGraphRunHistoryRecord | null;
  selectedRuntimeTask: AgentRuntimeTask | null;
  selectedRuntimeSession: AgentRuntimeSession | null;
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  toolLoop: AgentToolLoopHistoryResponse | null;
  actionRequests: ActionRequest[];
  mission: Mission | null;
  conversation: ConversationRecord | null;
  conversationDisplayTitle?: string;
  restoringConversation?: boolean;
  events: AgentEvent[];
  advancedSlot?: ReactNode;
  debugSlot?: ReactNode;
  onOpenWorkspace: (workspace: string) => void;
  onRefresh: () => void;
  onLoadCockpit: () => void;
  onLoadEnvelope: (taskId?: string) => void;
  onDecideActionRequest: (request: ActionRequest, decision: ActionRequestDecision) => void;
  onPause: () => void;
  onContinue: (message?: string) => void;
  onFork: (taskId?: string) => void;
  onTick: () => void;
}) {
  const { locale } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
  if (restoringConversation) {
    return (
      <section className="panel span-12 agent-console-panel" aria-busy="true">
        <div className="agent-product-console agent-product-console-restoring">
          <section className="agent-chat-pane" aria-label={L("正在恢复 Agent 会话", "Restoring Agent conversation")}>
            <div className="agent-chat-toolbar">
              <div>
                <p className="eyebrow">{L("Agent 会话", "Agent session")}</p>
                <h3>{L("正在恢复上次会话", "Restoring your previous session")}</h3>
              </div>
            </div>
            <div className="agent-thread agent-conversation-restoring" role="status">
              <Skeleton active paragraph={{ rows: 7 }} title={{ width: "38%" }} />
            </div>
          </section>
          <aside className="agent-inspector-pane" aria-label={L("正在恢复任务状态", "Restoring task status")}>
            <Skeleton active paragraph={{ rows: 10 }} title={{ width: "56%" }} />
          </aside>
        </div>
      </section>
    );
  }
  const operatorActions = actionRequests.filter((action) => ["proposed", "waiting_user", "failed"].includes(action.status));
  const plannedEngagementId = String(plan?.engagement_request?.engagement_id || "");
  // Restored intake plans are historical once the selected Conversation has
  // resolved to a concrete Mission. They must not replace the Cockpit after a
  // browser refresh.
  const planningNewTask = Boolean(!mission && plan && plannedEngagementId && plannedEngagementId !== currentEngagementId);
  const visibleHistory = planningNewTask ? null : history;
  const visibleRuntime = planningNewTask ? null : runtime;
  const visibleCockpit = planningNewTask ? null : cockpit;
  const visibleToolLoop = planningNewTask ? null : toolLoop;
  const visibleEvents = planningNewTask ? [] : events;
  const visibleActions = planningNewTask ? [] : operatorActions;
  const visibleRuntimeTask = planningNewTask ? null : selectedRuntimeTask;
  const visibleRuntimeSession = planningNewTask ? null : selectedRuntimeSession;
  const focusTask = visibleCockpit?.focus_task?.task || visibleRuntimeTask || null;
  const focusSession =
    visibleRuntime?.sessions?.find(
      (session) =>
        session.root_task_id === focusTask?.task_id ||
        Boolean(focusTask?.session_id && session.session_id === focusTask.session_id),
    ) || visibleRuntimeSession;
  const hasCommittedRuntimeWork = Boolean(
    !planningNewTask && currentEngagementId &&
      (mission ||
        (visibleRuntime?.tasks?.length || 0) > 0 ||
        (visibleRuntime?.sessions?.length || 0) > 0 ||
        Boolean(visibleCockpit) ||
        Boolean(visibleHistory?.conversation_tail?.length)),
  );
  const taskCreated = hasCommittedRuntimeWork;
  const planGateCount = !taskCreated && plan ? 1 : 0;
  const operatorQueueCount = visibleActions.length + planGateCount;
  const hasLiveConversation =
    Boolean(plan) ||
    Boolean(visibleHistory?.conversation_tail?.length) ||
    Boolean(visibleCockpit) ||
    Boolean(visibleToolLoop?.turns?.length) ||
    visibleActions.length > 0;
  const turns = buildConversationTurns({
    L,
    plan,
    history: visibleHistory,
    cockpit: visibleCockpit,
    toolLoop: visibleToolLoop,
    events: visibleEvents,
    promptValue,
    actions: visibleActions,
    taskCreated,
  });
  const currentSessionTitle = conversationDisplayTitle
    ? conversationDisplayTitle
    : conversation?.title
      ? conversation.title
    : mission
      ? missionProductTitle(mission, L)
      : runtimeTaskTitleLabel(
          focusTask?.title || focusTask?.objective || (focusSession ? roleLabel(focusSession.agent_role, L) : ""),
          L,
        );
  const modelConfigured = !/(未配置|not configured|missing)/i.test(modelLabel);
  const chatTitle = currentSessionTitle
    ? compact(cleanText(currentSessionTitle), 52)
    : taskCreated
      ? L("任务已创建，等待会话载入", "Engagement created, waiting for session")
      : L("新的授权测试", "New authorized test");
  const focusStatus = focusTask?.status || "";
  const waitingForUser = operatorQueueCount > 0 || ["awaiting_user", "paused"].includes(focusStatus);
  // A supervisor session stays `active` while it is available for another
  // operator turn.  That is a conversation lifecycle state, not proof that a
  // worker is executing.  The composer only becomes a stop control while the
  // focused task owns a live execution lease.
  const agentRunning = Boolean(
    focusSession &&
      !waitingForUser &&
      hasLiveTaskExecution(focusTask, Boolean(visibleCockpit?.focus_task?.has_active_lease)),
  );
  const quickStarts = [
    {
      key: "domain-entry",
      label: L("域名外部入口", "Domain entry"),
      description: L("子域名、Web/API、WAF/CDN 与安全候选", "Subdomains, Web/API, WAF/CDN and candidates"),
      prompt: L(
        "请对 example.com 做授权外部入口测试。先识别子域名、Web/API 攻击面和候选风险，再由我确认目标后进入 Host 深测。",
        "Assess example.com as an authorized external entry. Start with subdomains, Web/API surface and candidates, then let me confirm targets before Host deep testing.",
      ),
    },
    {
      key: "url-entry",
      label: L("URL / 后台路径", "URL / admin path"),
      description: L("技术栈、后台入口、API 与弱配置", "Stack, admin entry, API and weak configuration"),
      prompt: L(
        "测试 http://example.test:8080/admin。先识别技术栈、后台入口、API 暴露面和安全候选，再等待我确认下一步。",
        "Test http://example.test:8080/admin. Identify stack, admin entry, API exposure and safe candidates, then wait for my confirmation.",
      ),
    },
    {
      key: "direct-host",
      label: L("直接 Host 深测", "Direct Host pentest"),
      description: L("从指定 IP/端口进入 Host proof-loop", "Start the Host proof-loop at a specific IP and port"),
      prompt: L(
        "对 10.10.10.5:8080 这个已授权目标直接进入 Host 深测起点，锁定在该 IP 和端口范围内推进验证。",
        "Start Host pentest for the authorized target 10.10.10.5:8080, locked to that IP and port scope.",
      ),
    },
  ];

  return (
    <section className="panel span-12 agent-console-panel">
      <div className="agent-product-console">
        <AgentConversation
          L={L}
          promptValue={promptValue}
          onPromptChange={onPromptChange}
          onPlan={onPlan}
          onCommit={onCommit}
          canCommit={canCommit}
          busy={busy}
          agentRunning={agentRunning}
          waitingForUser={waitingForUser}
          notice={notice}
          modelLabel={modelLabel}
          accessLabel={accessLabel}
          plan={plan}
          taskCreated={taskCreated}
          chatTitle={chatTitle}
          hasLiveConversation={hasLiveConversation}
          turns={turns}
          quickStarts={quickStarts}
          restoringConversation={restoringConversation}
          selectedRuntimeSession={focusSession}
          advancedSlot={advancedSlot}
          onOpenWorkspace={onOpenWorkspace}
          onPause={onPause}
          onContinue={onContinue}
        />
        <AgentRightRail
          L={L}
          modelConfigured={modelConfigured}
          promptValue={promptValue}
          plan={plan}
          taskCreated={taskCreated}
          operatorQueueCount={operatorQueueCount}
          selectedRuntimeSession={focusSession}
          selectedRuntimeTask={visibleRuntimeTask}
          focusTask={focusTask}
          currentSessionTitle={currentSessionTitle}
          runtime={visibleRuntime}
          cockpit={visibleCockpit}
          toolLoop={visibleToolLoop}
          actionRequests={visibleActions}
          events={visibleEvents}
          agentGraphRuns={planningNewTask ? [] : agentGraphRuns}
          latestAgentGraphRun={planningNewTask ? null : latestAgentGraphRun}
          currentEngagementId={planningNewTask ? "" : currentEngagementId}
          debugSlot={debugSlot}
          onOpenWorkspace={onOpenWorkspace}
          onPlan={onPlan}
          onCommit={onCommit}
          onContinue={() => onContinue()}
          onRefresh={onRefresh}
          onLoadCockpit={onLoadCockpit}
          onLoadEnvelope={onLoadEnvelope}
          onDecideActionRequest={onDecideActionRequest}
          onPause={onPause}
          onFork={onFork}
          onTick={onTick}
          busy={busy}
          canCommit={canCommit}
        />
      </div>
    </section>
  );
}
