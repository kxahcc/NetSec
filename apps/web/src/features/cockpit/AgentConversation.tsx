import { useLayoutEffect, useRef, type ReactNode } from "react";
import Prompts from "@ant-design/x/es/prompts";
import { Skeleton } from "antd";

import { Badge } from "../../components/ui";
import {
  ConversationBubble,
  OperatorDecisionPanel,
} from "../../components/agent-conversation-panels";
import type { ConversationTurnView } from "../../components/agent-conversation-utils";
import type {
  AgentEvent,
  AgentRuntimeSession,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeTask,
  AgentToolLoopHistoryResponse,
  OperatorIntakePlan,
} from "../../types";
import { AgentComposer } from "./AgentComposer";
import { AgentExecutionActivity, useLiveModelStream } from "./AgentExecutionActivity";
import type { Localizer, QuickStartPrompt } from "./cockpitTypes";

export function AgentConversation({
  L,
  promptValue,
  onPromptChange,
  targetOverrides,
  onTargetOverridesChange,
  onPlan,
  onCommit,
  canCommit,
  busy,
  agentRunning,
  waitingForUser,
  notice,
  modelLabel,
  accessLabel,
  plan,
  taskCreated,
  chatTitle,
  hasLiveConversation,
  turns,
  quickStarts,
  restoringConversation,
  selectedRuntimeSession,
  focusTask,
  cockpit,
  toolLoop,
  events,
  missionStatus,
  advancedSlot,
  planningStream,
  onOpenWorkspace,
  onPause,
  onContinue,
}: {
  L: Localizer;
  promptValue: string;
  onPromptChange: (value: string) => void;
  targetOverrides: string[];
  onTargetOverridesChange: (values: string[]) => void;
  onPlan: () => void;
  onCommit: () => void;
  canCommit: boolean;
  busy: boolean;
  agentRunning: boolean;
  waitingForUser: boolean;
  notice: string;
  modelLabel: string;
  accessLabel: string;
  plan: OperatorIntakePlan | null;
  taskCreated: boolean;
  chatTitle: string;
  hasLiveConversation: boolean;
  turns: ConversationTurnView[];
  quickStarts: QuickStartPrompt[];
  restoringConversation: boolean;
  selectedRuntimeSession: AgentRuntimeSession | null;
  focusTask: AgentRuntimeTask | null;
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  toolLoop: AgentToolLoopHistoryResponse | null;
  events: AgentEvent[];
  missionStatus?: string;
  advancedSlot?: ReactNode;
  planningStream?: { active: boolean; text: string };
  onOpenWorkspace: (workspace: string) => void;
  onPause: () => void;
  onContinue: (message?: string) => void;
}) {
  const threadRef = useRef<HTMLDivElement | null>(null);
  const stickToBottomRef = useRef(true);
  const scrolledSessionRef = useRef("");
  const liveModelStream = useLiveModelStream(focusTask, events);
  const latestTurnId = turns.at(-1)?.id || "empty";
  const conversationKey = `${chatTitle}:${taskCreated ? "task" : "draft"}`;

  useLayoutEffect(() => {
    const thread = threadRef.current;
    if (!thread) return;
    const firstScrollForSession = scrolledSessionRef.current !== conversationKey;
    if (!firstScrollForSession && !stickToBottomRef.current) return;
    thread.scrollTop = thread.scrollHeight;
    scrolledSessionRef.current = conversationKey;
    stickToBottomRef.current = true;
  }, [conversationKey, hasLiveConversation, latestTurnId, turns.length]);

  return (
    <section className="agent-chat-pane" aria-label={L("generated.agentConversation")}>
      <div className="agent-chat-toolbar">
        <div>
          <p className="eyebrow">{L("generated.agentSession")}</p>
          <h3>{chatTitle}</h3>
        </div>
        {selectedRuntimeSession ? <Badge tone="ready">{L("generated.longRunningSession")}</Badge> : null}
      </div>

      <div
        ref={threadRef}
        className="agent-thread"
        aria-live="polite"
        aria-label={L("generated.agentExecutionTimeline")}
        tabIndex={0}
        onScroll={(event) => {
          const thread = event.currentTarget;
          stickToBottomRef.current = thread.scrollHeight - thread.scrollTop - thread.clientHeight < 96;
        }}
      >
        {restoringConversation ? (
          <div className="agent-conversation-restoring" role="status" aria-label={L("generated.restoringConversation")}>
            <Skeleton active paragraph={{ rows: 5 }} title={{ width: "38%" }} />
          </div>
        ) : !hasLiveConversation ? (
          <div className="agent-empty-state">
            <Badge tone="neutral">{L("generated.noSessionYet")}</Badge>
            <h3>{L("generated.tellTheAgentWhatToTest")}</h3>
            <p>{L("generated.chooseAStartPointOrTypeAnAuthorizedTargetBelow")}</p>
            <Prompts
              className="quick-start-prompts"
              wrap
              fadeIn
              items={quickStarts.map((item) => ({
                key: item.key,
                label: item.label,
                description: item.description,
              }))}
              onItemClick={({ data }) => {
                const selected = quickStarts.find((item) => item.key === data.key);
                if (selected) {
                  onPromptChange(selected.prompt);
                }
              }}
            />
          </div>
        ) : null}
        {!restoringConversation && turns.map((turn) => (
          <ConversationBubble key={turn.id} turn={turn} L={L} />
        ))}
        {!restoringConversation && planningStream?.active ? (
          <ConversationBubble
            key="live-planning"
            turn={{
              id: "live-planning",
              role: "agent",
              title: L("generated.livePlanningTitle"),
              body: planningStream.text || L("generated.livePlanningWaiting"),
              time: undefined,
              tone: "ready",
              tags: [],
            }}
            L={L}
          />
        ) : null}
        {!restoringConversation && liveModelStream.active ? (
          <ConversationBubble
            key="live-model-analysis"
            turn={{
              id: "live-model-analysis",
              role: "agent",
              title: L("cockpit.activity.liveModelAnalysisTitle"),
              body: liveModelStream.text || L("cockpit.activity.waitingModelStream"),
              time: undefined,
              tone: "ready",
              tags: [],
            }}
            L={L}
          />
        ) : null}
        {!restoringConversation && taskCreated ? (
          <AgentExecutionActivity
            L={L}
            task={focusTask}
            session={selectedRuntimeSession}
            cockpit={cockpit}
            toolLoop={toolLoop}
            events={events}
            waitingForUser={waitingForUser}
            missionStatus={missionStatus}
            liveModelStream={liveModelStream}
          />
        ) : null}
        {!restoringConversation && plan && !taskCreated ? (
          <OperatorDecisionPanel
            plan={plan}
            created={taskCreated}
            canCommit={canCommit}
            busy={busy}
            L={L}
            targetOverrides={targetOverrides}
            onTargetOverridesChange={onTargetOverridesChange}
            onReplan={onPlan}
            onCommit={onCommit}
            onOpenWorkspace={onOpenWorkspace}
          />
        ) : null}
      </div>

      <AgentComposer
        L={L}
        promptValue={promptValue}
        onPromptChange={onPromptChange}
        onPlan={onPlan}
        busy={busy}
        agentRunning={agentRunning}
        waitingForUser={waitingForUser}
        notice={notice}
        modelLabel={modelLabel}
        accessLabel={accessLabel}
        plan={plan}
        taskCreated={taskCreated}
        selectedRuntimeSession={selectedRuntimeSession}
        advancedSlot={advancedSlot}
        onOpenWorkspace={onOpenWorkspace}
        onPause={onPause}
        onContinue={onContinue}
      />
    </section>
  );
}
