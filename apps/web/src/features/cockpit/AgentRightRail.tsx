import type { ReactNode } from "react";

import { NextStepCard } from "../../components/agent-conversation-panels";
import { AdvancedSection } from "../../components/product-workspace";
import { actionRequestPresentation } from "../../product/action-request-presentation";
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
  OperatorIntakePlan,
} from "../../types";
import { ContextConnectorsCard } from "./ContextConnectorsCard";
import { CurrentTaskCard } from "./CurrentTaskCard";
import { HumanGatePanel } from "./HumanGatePanel";
import { SessionControlCard } from "./SessionControlCard";
import type { Localizer } from "./cockpitTypes";

export function AgentRightRail({
  L,
  modelConfigured,
  promptValue,
  plan,
  taskCreated,
  operatorQueueCount,
  selectedRuntimeSession,
  selectedRuntimeTask,
  focusTask,
  currentSessionTitle,
  runtime,
  cockpit,
  actionRequests,
  currentEngagementId,
  debugSlot,
  onOpenWorkspace,
  onPlan,
  onCommit,
  onContinue,
  onRefresh,
  onLoadCockpit,
  onLoadEnvelope,
  onDecideActionRequest,
  onPause,
  onFork,
  onTick,
  busy,
  canCommit,
}: {
  L: Localizer;
  modelConfigured: boolean;
  promptValue: string;
  plan: OperatorIntakePlan | null;
  taskCreated: boolean;
  operatorQueueCount: number;
  selectedRuntimeSession: AgentRuntimeSession | null;
  selectedRuntimeTask: AgentRuntimeTask | null;
  focusTask: AgentRuntimeTask | null;
  currentSessionTitle: string;
  runtime: AgentRuntimeSnapshot | null;
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  toolLoop: AgentToolLoopHistoryResponse | null;
  actionRequests: ActionRequest[];
  events: AgentEvent[];
  agentGraphRuns: EngagementAgentGraphRunHistoryRecord[];
  latestAgentGraphRun: EngagementAgentGraphRunHistoryRecord | null;
  currentEngagementId: string;
  debugSlot?: ReactNode;
  onOpenWorkspace: (workspace: string) => void;
  onPlan: () => void;
  onCommit: () => void;
  onContinue: () => void;
  onRefresh: () => void;
  onLoadCockpit: () => void;
  onLoadEnvelope: (taskId?: string) => void;
  onDecideActionRequest: (request: ActionRequest, decision: ActionRequestDecision) => void;
  onPause: () => void;
  onFork: (taskId?: string) => void;
  onTick: () => void;
  busy: boolean;
  canCommit: boolean;
}) {
  const pendingActions = actionRequests.filter((action) => ["proposed", "waiting_user", "failed"].includes(action.status));
  const focusedTask = focusTask || selectedRuntimeTask;
  const attentionSummary = pendingActions[0] ? actionRequestPresentation(pendingActions[0], L).description : "";
  const activeCockpit =
    cockpit &&
    selectedRuntimeSession &&
    cockpit.session.session_id === selectedRuntimeSession.session_id &&
    cockpit.session.status === selectedRuntimeSession.status
      ? cockpit
      : null;
  const operations = new Set(
    activeCockpit?.available_operations?.filter((item) => item.enabled).map((item) => item.operation_id) || [],
  );
  const hasOperatorGate = Boolean(pendingActions.length);

  return (
    <aside className="agent-inspector-pane simplified-inspector" aria-label={L("任务状态", "Task status")}>
      {hasOperatorGate ? (
        <HumanGatePanel
          L={L}
          actionRequests={pendingActions}
          busy={busy}
          onDecide={onDecideActionRequest}
        />
      ) : null}

      {!taskCreated ? (
        <NextStepCard
          L={L}
          modelConfigured={modelConfigured}
          hasPrompt={Boolean(promptValue.trim())}
          hasPlan={Boolean(plan)}
          taskCreated={false}
          pendingCount={0}
          selectedRuntimeSession={null}
          onOpenWorkspace={onOpenWorkspace}
          onPlan={onPlan}
          onCommit={onCommit}
          onContinue={onContinue}
          canCommit={canCommit}
          busy={busy}
        />
      ) : (
        <CurrentTaskCard
          L={L}
          currentSessionTitle={currentSessionTitle}
          runtime={runtime}
          cockpit={activeCockpit}
          selectedRuntimeSession={selectedRuntimeSession}
          focusTask={focusedTask}
          waitingCount={operatorQueueCount}
          attentionSummary={attentionSummary}
          onOpenWorkspace={onOpenWorkspace}
          onRefresh={onRefresh}
          onLoadCockpit={onLoadCockpit}
          onLoadEnvelope={onLoadEnvelope}
        />
      )}

      {taskCreated ? <ContextConnectorsCard L={L} cockpit={activeCockpit} onOpenWorkspace={onOpenWorkspace} /> : null}

      {taskCreated ? (
        <SessionControlCard
          L={L}
          selectedRuntimeSession={selectedRuntimeSession}
          focusTask={focusedTask}
          waitingForUser={hasOperatorGate}
          operations={operations}
          currentEngagementId={currentEngagementId}
          onPause={onPause}
          onContinue={onContinue}
          onFork={onFork}
          onTick={onTick}
        />
      ) : null}

      {debugSlot ? (
        <AdvancedSection title={L("开发者诊断", "Developer diagnostics")} className="compact-advanced">
          {debugSlot}
        </AdvancedSection>
      ) : null}
    </aside>
  );
}
