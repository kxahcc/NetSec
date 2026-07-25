import { BranchesOutlined, PauseCircleOutlined, PlayCircleOutlined } from "@ant-design/icons";
import { Button } from "antd";

import { Badge } from "../../components/ui";
import { statusLabel } from "../../components/agent-conversation-utils";
import { runtimeTaskTone } from "../../ui-format";
import type { AgentRuntimeSession, AgentRuntimeTask } from "../../types";
import type { Localizer } from "./cockpitTypes";
import { getSessionControlCapabilities, getSessionDisplayStatus } from "./session-control-capabilities";

export function SessionControlCard({
  L,
  selectedRuntimeSession,
  focusTask,
  waitingForUser,
  operations,
  onPause,
  onContinue,
  onFork,
}: {
  L: Localizer;
  selectedRuntimeSession: AgentRuntimeSession | null;
  focusTask: AgentRuntimeTask | null;
  waitingForUser: boolean;
  operations: Set<string>;
  currentEngagementId: string;
  onPause: () => void;
  onContinue: () => void;
  onFork: (taskId?: string) => void;
  onTick: () => void;
}) {
  const sessionStatus = getSessionDisplayStatus({
    session: selectedRuntimeSession,
    task: focusTask,
    waitingForUser,
  });
  const capabilities = getSessionControlCapabilities(selectedRuntimeSession, operations);
  const canPause = !waitingForUser && capabilities.canPause;
  const canContinue = !waitingForUser && capabilities.canContinue;
  const canFork = capabilities.canFork;

  return (
    <section className="inspector-card session-control-card">
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{L("任务控制", "Task controls")}</p>
          <h3>
            {waitingForUser
              ? L("处理确认或创建分支", "Review decision or fork")
              : L("暂停、继续或分叉", "Pause, continue or fork")}
          </h3>
        </div>
        <Badge tone={sessionStatus ? runtimeTaskTone(sessionStatus) : "neutral"}>
          {sessionStatus ? statusLabel(sessionStatus, L) : L("未启动", "Not started")}
        </Badge>
      </div>
      <div className="inspector-actions">
        {waitingForUser ? (
          <Button disabled>{L("请先处理上方确认", "Review the decision above")}</Button>
        ) : canContinue ? (
          <Button type="primary" icon={<PlayCircleOutlined />} onClick={onContinue}>{L("继续任务", "Continue")}</Button>
        ) : (
          <Button disabled={!canPause} icon={<PauseCircleOutlined />} onClick={onPause}>{L("暂停任务", "Pause")}</Button>
        )}
        <Button disabled={!canFork} icon={<BranchesOutlined />} onClick={() => onFork(focusTask?.task_id)}>{L("创建分支", "Fork")}</Button>
      </div>
    </section>
  );
}
