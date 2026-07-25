import { useLayoutEffect, useRef, type ReactNode } from "react";
import { Prompts } from "@ant-design/x";
import { Skeleton } from "antd";

import { Badge } from "../../components/ui";
import {
  ConversationBubble,
  OperatorDecisionPanel,
} from "../../components/agent-conversation-panels";
import type { ConversationTurnView } from "../../components/agent-conversation-utils";
import type { AgentRuntimeSession, OperatorIntakePlan } from "../../types";
import { AgentComposer } from "./AgentComposer";
import type { Localizer, QuickStartPrompt } from "./cockpitTypes";

export function AgentConversation({
  L,
  promptValue,
  onPromptChange,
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
  advancedSlot,
  onOpenWorkspace,
  onPause,
  onContinue,
}: {
  L: Localizer;
  promptValue: string;
  onPromptChange: (value: string) => void;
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
  advancedSlot?: ReactNode;
  onOpenWorkspace: (workspace: string) => void;
  onPause: () => void;
  onContinue: (message?: string) => void;
}) {
  const threadRef = useRef<HTMLDivElement | null>(null);
  const stickToBottomRef = useRef(true);
  const scrolledSessionRef = useRef("");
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
    <section className="agent-chat-pane" aria-label={L("Agent 对话", "Agent conversation")}>
      <div className="agent-chat-toolbar">
        <div>
          <p className="eyebrow">{L("Agent 会话", "Agent session")}</p>
          <h3>{chatTitle}</h3>
        </div>
        {selectedRuntimeSession ? <Badge tone="ready">{L("长任务会话", "Long-running session")}</Badge> : null}
      </div>

      <div
        ref={threadRef}
        className="agent-thread"
        aria-live="polite"
        aria-label={L("Agent 执行时间线", "Agent execution timeline")}
        tabIndex={0}
        onScroll={(event) => {
          const thread = event.currentTarget;
          stickToBottomRef.current = thread.scrollHeight - thread.scrollTop - thread.clientHeight < 96;
        }}
      >
        {restoringConversation ? (
          <div className="agent-conversation-restoring" role="status" aria-label={L("正在恢复会话", "Restoring conversation")}>
            <Skeleton active paragraph={{ rows: 5 }} title={{ width: "38%" }} />
          </div>
        ) : !hasLiveConversation ? (
          <div className="agent-empty-state">
            <Badge tone="neutral">{L("暂无会话", "No session yet")}</Badge>
            <h3>{L("告诉 Agent 这次要测试什么", "Tell the Agent what to test")}</h3>
            <p>{L("选择一个起点，或直接在底部输入授权目标。", "Choose a start point, or type an authorized target below.")}</p>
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
        {!restoringConversation && plan && !taskCreated ? (
          <OperatorDecisionPanel
            plan={plan}
            created={taskCreated}
            canCommit={canCommit}
            busy={busy}
            L={L}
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
