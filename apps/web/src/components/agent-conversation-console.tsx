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
  AgentActionCandidate,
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
  FlowStateResponse,
} from "../types";

export function AgentConversationConsole({
  promptValue,
  onPromptChange,
  targetOverrides,
  onTargetOverridesChange,
  onPlan,
  onCommit,
  canCommit,
  busy,
  notice,
  modelConfigured,
  modelLabel,
  accessLabel,
  currentEngagementId,
  blankConversationIntent,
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
  agentActions,
  mission,
  conversation,
  flowState,
  conversationDisplayTitle,
  restoringConversation = false,
  events,
  advancedSlot,
  debugSlot,
  planningStream,
  onOpenWorkspace,
  onPrepareHandoff,
  onRefresh,
  onLoadCockpit,
  onLoadEnvelope,
  onDecideActionRequest,
  onRetryAgentAction,
  onRejectAgentAction,
  onPause,
  onContinue,
  onFork,
  onTick,
  onAdjustTargets,
}: {
  promptValue: string;
  onPromptChange: (value: string) => void;
  targetOverrides: string[];
  onTargetOverridesChange: (values: string[]) => void;
  onPlan: () => void;
  onCommit: () => void;
  canCommit: boolean;
  busy: boolean;
  notice: string;
  modelConfigured: boolean;
  modelLabel: string;
  accessLabel: string;
  currentEngagementId: string;
  blankConversationIntent?: boolean;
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
  agentActions: AgentActionCandidate[];
  mission: Mission | null;
  conversation: ConversationRecord | null;
  flowState: FlowStateResponse | null;
  conversationDisplayTitle?: string;
  restoringConversation?: boolean;
  events: AgentEvent[];
  advancedSlot?: ReactNode;
  debugSlot?: ReactNode;
  planningStream?: { active: boolean; text: string };
  onOpenWorkspace: (workspace: string) => void;
  onPrepareHandoff?: (assetIds: string[]) => void;
  onRefresh: () => void;
  onLoadCockpit: () => void;
  onLoadEnvelope: (taskId?: string) => void;
  onDecideActionRequest: (request: ActionRequest, decision: ActionRequestDecision) => void;
  onRetryAgentAction: (action: AgentActionCandidate) => void;
  onRejectAgentAction: (action: AgentActionCandidate) => void;
  onPause: () => void;
  onContinue: (message?: string) => void;
  onFork: (taskId?: string) => void;
  onTick: () => void;
  onAdjustTargets?: (() => void) | null;
}) {
  const { locale, L } = useI18n();
  if (restoringConversation) {
    return (
      <section className="panel span-12 agent-console-panel" aria-busy="true">
        <div className="agent-product-console agent-product-console-restoring">
          <section className="agent-chat-pane" aria-label={L("generated.restoringAgentConversation")}>
            <div className="agent-chat-toolbar">
              <div>
                <p className="eyebrow">{L("generated.agentSession")}</p>
                <h3>{L("generated.restoringYourPreviousSession")}</h3>
              </div>
            </div>
            <div className="agent-thread agent-conversation-restoring" role="status">
              <Skeleton active paragraph={{ rows: 7 }} title={{ width: "38%" }} />
            </div>
          </section>
          <aside className="agent-inspector-pane" aria-label={L("generated.restoringTaskStatus")}>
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
  // browser refresh. A blank new-conversation intent is also an explicit
  // boundary: only the plan draft itself remains visible until it is committed.
  const planningNewTask = Boolean(
    blankConversationIntent ||
      (!mission && plan && plannedEngagementId && plannedEngagementId !== currentEngagementId),
  );
  const visibleHistory = planningNewTask ? null : history;
  const visibleRuntime = planningNewTask ? null : runtime;
  const visibleCockpit = planningNewTask ? null : cockpit;
  const visibleToolLoop = planningNewTask ? null : toolLoop;
  const visibleEvents = planningNewTask ? [] : events;
  const visibleActions = planningNewTask ? [] : operatorActions;
  const visibleMission = planningNewTask ? null : mission;
  const visibleConversation = planningNewTask ? null : conversation;
  const visibleAgentActions = planningNewTask
    ? []
    : agentActions.filter((action) => {
        if (
          !["awaiting_user", "ready_for_retry"].includes(action.status) ||
          action.engagement_id !== currentEngagementId
        ) return false;
        // A Mission owns the user-visible task while Supervisor, Knowledge and
        // specialist Workers each have their own Conversation. Repair actions
        // raised by a child Conversation must therefore remain visible from the
        // Mission's primary Cockpit. Conversation identity is only authoritative
        // for legacy/unbound actions that do not carry Mission lineage.
        if (visibleMission?.mission_id && action.mission_id) {
          return action.mission_id === visibleMission.mission_id;
        }
        if (visibleConversation?.conversation_id && action.conversation_id) {
          return action.conversation_id === visibleConversation.conversation_id;
        }
        return true;
      });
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
      (visibleMission ||
        (visibleRuntime?.tasks?.length || 0) > 0 ||
        (visibleRuntime?.sessions?.length || 0) > 0 ||
        Boolean(visibleCockpit) ||
        Boolean(visibleHistory?.conversation_tail?.length)),
  );
  const taskCreated = hasCommittedRuntimeWork;
  // A blocked intake is an editable draft, not an operator approval gate.
  // Keep the composer available so the user can correct the target and plan
  // again without leaving the conversation.
  const planGateCount = !taskCreated && plan && plan.blockers.length === 0 ? 1 : 0;
  const operatorQueueCount =
    visibleActions.length +
    visibleAgentActions.filter(
      (action) =>
        action.status === "awaiting_user" &&
        String(action.suggested_profile_updates?.["runtime.blocker_category"] || "") === "operator_gate",
    ).length +
    planGateCount;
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
    targetOverrides,
    onTargetOverridesChange,
    onReplan: onPlan,
    busy,
    onAdjustTargets,
  });
  const currentSessionTitle = planningNewTask
    ? ""
    : conversationDisplayTitle
    ? conversationDisplayTitle
     : visibleConversation?.title
      ? visibleConversation.title
    : visibleMission
      ? missionProductTitle(visibleMission, L)
      : runtimeTaskTitleLabel(
          focusTask?.title || focusTask?.objective || (focusSession ? roleLabel(focusSession.agent_role, L) : ""),
          L,
        );
  const chatTitle = currentSessionTitle
    ? compact(cleanText(currentSessionTitle), 52)
    : taskCreated
      ? L("generated.engagementCreatedWaitingForSession")
      : L("generated.newAuthorizedTest");
  const focusStatus = focusTask?.status || "";
  const missionStatus = visibleMission?.status || "";
  const waitingForUser =
    visibleActions.some((action) => ["proposed", "waiting_user"].includes(action.status)) ||
    visibleAgentActions.some(
      (action) =>
        action.status === "awaiting_user" &&
        String(action.suggested_profile_updates?.["runtime.blocker_category"] || "") === "operator_gate",
    ) ||
    planGateCount > 0 ||
    ["awaiting_user", "paused"].includes(focusStatus);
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
      label: L("generated.domainEntry"),
      description: L("generated.subdomainsWebApiWafCdnAndCandidates"),
      prompt: L("generated.assessExampleComAsAnAuthorizedExternalEntryStartWithSubdomainsWeb"),
    },
    {
      key: "url-entry",
      label: L("generated.urlAdminPath"),
      description: L("generated.stackAdminEntryApiAndWeakConfiguration"),
      prompt: L("generated.testHttpExampleTest8080AdminIdentifyStackAdminEntryApiExposure"),
    },
    {
      key: "direct-host",
      label: L("generated.directHostPentest"),
      description: L("generated.startTheHostProofLoopAtASpecificIpAndPort"),
      prompt: L("generated.startHostPentestForTheAuthorizedTarget10101058080"),
    },
  ];

  return (
    <section className="panel span-12 agent-console-panel">
      <div className="agent-product-console">
        <AgentConversation
          L={L}
          promptValue={promptValue}
          onPromptChange={onPromptChange}
          targetOverrides={targetOverrides}
          onTargetOverridesChange={onTargetOverridesChange}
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
          focusTask={focusTask}
          cockpit={visibleCockpit}
          toolLoop={visibleToolLoop}
          events={visibleEvents}
          missionStatus={missionStatus}
          advancedSlot={advancedSlot}
          planningStream={planningStream}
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
          missionStatus={missionStatus}
          currentSessionTitle={currentSessionTitle}
          runtime={visibleRuntime}
          flowState={flowState}
          cockpit={visibleCockpit}
          toolLoop={visibleToolLoop}
          actionRequests={visibleActions}
          agentActions={visibleAgentActions}
          events={visibleEvents}
          agentGraphRuns={planningNewTask ? [] : agentGraphRuns}
          latestAgentGraphRun={planningNewTask ? null : latestAgentGraphRun}
          currentEngagementId={planningNewTask ? "" : currentEngagementId}
          debugSlot={debugSlot}
          onOpenWorkspace={onOpenWorkspace}
          onPrepareHandoff={onPrepareHandoff}
          onPlan={onPlan}
          onCommit={onCommit}
          onContinue={() => onContinue()}
          onRefresh={onRefresh}
          onLoadCockpit={onLoadCockpit}
          onLoadEnvelope={onLoadEnvelope}
          onDecideActionRequest={onDecideActionRequest}
          onRetryAgentAction={onRetryAgentAction}
          onRejectAgentAction={onRejectAgentAction}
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
