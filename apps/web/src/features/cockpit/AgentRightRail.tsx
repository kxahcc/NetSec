import type { ReactNode } from "react";

import { NextStepCard } from "../../components/agent-conversation-panels";
import { AdvancedSection } from "../../components/product-workspace";
import { nextActionLabel } from "../../components/agent-conversation-labels";
import { actionRequestPresentation } from "../../product/action-request-presentation";
import type {
  ActionRequest,
  ActionRequestDecision,
  AgentActionCandidate,
  AgentEvent,
  AgentRuntimeSession,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeSnapshot,
  AgentRuntimeTask,
  FlowStateResponse,
  AgentToolLoopHistoryResponse,
  EngagementAgentGraphRunHistoryRecord,
  OperatorIntakePlan,
} from "../../types";
import { ContextConnectorsCard } from "./ContextConnectorsCard";
import { CurrentTaskCard } from "./CurrentTaskCard";
import { AgentGraphPanel } from "./AgentGraphPanel";
import { HttpExchangePanel } from "./HttpExchangePanel";
import { AgentRepairPanel } from "./AgentRepairPanel";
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
  missionStatus,
  currentSessionTitle,
  runtime,
  flowState,
  cockpit,
  events,
  actionRequests,
  agentActions,
  currentEngagementId,
  debugSlot,
  onOpenWorkspace,
  onPrepareHandoff,
  onPlan,
  onCommit,
  onContinue,
  onRefresh,
  onLoadCockpit,
  onLoadEnvelope,
  onDecideActionRequest,
  onRetryAgentAction,
  onRejectAgentAction,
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
  missionStatus?: string;
  currentSessionTitle: string;
  runtime: AgentRuntimeSnapshot | null;
  flowState: FlowStateResponse | null;
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  toolLoop: AgentToolLoopHistoryResponse | null;
  actionRequests: ActionRequest[];
  agentActions: AgentActionCandidate[];
  events: AgentEvent[];
  agentGraphRuns: EngagementAgentGraphRunHistoryRecord[];
  latestAgentGraphRun: EngagementAgentGraphRunHistoryRecord | null;
  currentEngagementId: string;
  debugSlot?: ReactNode;
  onOpenWorkspace: (workspace: string) => void;
  onPrepareHandoff?: (assetIds: string[]) => void;
  onPlan: () => void;
  onCommit: () => void;
  onContinue: () => void;
  onRefresh: () => void;
  onLoadCockpit: () => void;
  onLoadEnvelope: (taskId?: string) => void;
  onDecideActionRequest: (request: ActionRequest, decision: ActionRequestDecision) => Promise<void> | void;
  onRetryAgentAction: (action: AgentActionCandidate) => Promise<void> | void;
  onRejectAgentAction: (action: AgentActionCandidate) => Promise<void> | void;
  onPause: () => void;
  onFork: (taskId?: string) => void;
  onTick: () => void;
  busy: boolean;
  canCommit: boolean;
}) {
  const pendingActions = actionRequests.filter((action) => ["proposed", "waiting_user", "failed"].includes(action.status));
  const pendingRepairs = agentActions.filter((action) =>
    ["awaiting_user", "ready_for_retry"].includes(action.status),
  );
  const operatorGateRepairs = pendingRepairs.filter(
    (action) =>
      action.status === "awaiting_user" &&
      String(action.suggested_profile_updates?.["runtime.blocker_category"] || "") === "operator_gate",
  );
  const attentionSummary = pendingActions[0]
    ? actionRequestPresentation(pendingActions[0], L).description
    : nextActionLabel(operatorGateRepairs[0]?.operator_action || "", L);
  const activeCockpit =
    cockpit &&
    selectedRuntimeSession &&
    cockpit.session.session_id === selectedRuntimeSession.session_id
      ? cockpit
      : null;
  const focusedTask = activeCockpit?.focus_task?.task || focusTask || selectedRuntimeTask;
  const liveExecution = String(runtime?.metrics.agent_activity || "") === "running";
  const operations = new Set(
    activeCockpit?.available_operations?.filter((item) => item.enabled).map((item) => item.operation_id) || [],
  );
  const hasOperatorGate = Boolean(
    pendingActions.length ||
    pendingRepairs.some(
      (action) =>
        action.status === "awaiting_user" &&
        String(action.suggested_profile_updates?.["runtime.blocker_category"] || "") === "operator_gate",
      ),
  );
  const hasPendingAttention = pendingActions.length > 0 || pendingRepairs.length > 0;

  return (
    <aside className="agent-inspector-pane simplified-inspector" aria-label={L("generated.taskStatus")}>
      {hasPendingAttention ? (
        <>
          {pendingActions.length ? (
            <HumanGatePanel
              L={L}
              modelConfigured={modelConfigured}
              actionRequests={pendingActions}
              onDecide={onDecideActionRequest}
            />
          ) : null}
          <AgentRepairPanel
            L={L}
            actions={pendingRepairs}
            onRetry={onRetryAgentAction}
            onReject={onRejectAgentAction}
          />
        </>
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
        <>
          {!modelConfigured ? (
            <NextStepCard
              L={L}
              modelConfigured={false}
              hasPrompt={false}
              hasPlan={false}
              taskCreated
              pendingCount={operatorQueueCount}
              selectedRuntimeSession={selectedRuntimeSession}
              onOpenWorkspace={onOpenWorkspace}
              onPlan={onPlan}
              onCommit={onCommit}
              onContinue={onContinue}
              canCommit={false}
              busy={busy}
            />
          ) : null}
          <CurrentTaskCard
            L={L}
            modelConfigured={modelConfigured}
            currentSessionTitle={currentSessionTitle}
            runtime={runtime}
            flowState={flowState}
            cockpit={activeCockpit}
            selectedRuntimeSession={selectedRuntimeSession}
            focusTask={focusedTask}
            events={events}
            waitingCount={operatorQueueCount}
            missionStatus={missionStatus}
            attentionSummary={attentionSummary}
            onOpenWorkspace={onOpenWorkspace}
            onPrepareHandoff={onPrepareHandoff}
            onRefresh={onRefresh}
            onLoadCockpit={onLoadCockpit}
            onLoadEnvelope={onLoadEnvelope}
          />
        </>
      )}

      {taskCreated ? (
        <ContextConnectorsCard
          cockpit={activeCockpit}
          modelConfigured={modelConfigured}
          onOpenWorkspace={onOpenWorkspace}
        />
      ) : null}

      {taskCreated ? (
        <SessionControlCard
          L={L}
          selectedRuntimeSession={selectedRuntimeSession}
          focusTask={focusedTask}
          waitingForUser={hasOperatorGate}
          missionStatus={missionStatus}
          executionReady={modelConfigured}
          authoritativeStatus={activeCockpit?.product_status}
          operations={operations}
          currentEngagementId={currentEngagementId}
          onPause={onPause}
          onContinue={onContinue}
          onFork={onFork}
          onTick={onTick}
        />
      ) : null}

      {taskCreated ? (
        <AgentGraphPanel engagementId={currentEngagementId} live={liveExecution} />
      ) : null}

      {/* The HTTP trail is a property of the engagement, not of the composer
          state: gating it on `taskCreated` made it disappear after a refresh,
          which lands the console in "new task" mode even when the selected
          engagement has a finished run with recorded exchanges. */}
      {currentEngagementId ? (
        <HttpExchangePanel engagementId={currentEngagementId} live={liveExecution} />
      ) : null}

      {debugSlot ? (
        <AdvancedSection title={L("generated.developerDiagnostics")} className="compact-advanced">
          {debugSlot}
        </AdvancedSection>
      ) : null}
    </aside>
  );
}
