import { BranchesOutlined, PauseCircleOutlined, PlayCircleOutlined } from "@ant-design/icons";
import { Button } from "antd";

import { Badge } from "../../components/ui";
import { statusLabel } from "../../components/agent-conversation-utils";
import { runtimeTaskTone } from "../../ui-format";
import type { AgentRuntimeSession, AgentRuntimeTask } from "../../types";
import type { Localizer } from "./cockpitTypes";
import { getSessionControlCapabilities, getSessionDisplayStatus, hasLiveTaskExecution } from "./session-control-capabilities";

export function SessionControlCard({
  L,
  selectedRuntimeSession,
  focusTask,
  waitingForUser,
  missionStatus,
  executionReady,
  authoritativeStatus,
  operations,
  onPause,
  onContinue,
  onFork,
}: {
  L: Localizer;
  selectedRuntimeSession: AgentRuntimeSession | null;
  focusTask: AgentRuntimeTask | null;
  waitingForUser: boolean;
  missionStatus?: string;
  executionReady: boolean;
  authoritativeStatus?: string;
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
    missionStatus,
    authoritativeStatus,
  });
  const capabilities = getSessionControlCapabilities(selectedRuntimeSession, operations);
  const hasLiveExecution = hasLiveTaskExecution(focusTask);
  const displayPaused = sessionStatus === "paused";
  const canPause = executionReady && !waitingForUser && !displayPaused && capabilities.canPause;
  const canContinue = executionReady && !waitingForUser && !hasLiveExecution && (displayPaused || capabilities.canContinue);
  const canFork = capabilities.canFork;

  return (
    <section className="inspector-card session-control-card">
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{L("generated.taskControls")}</p>
          <h3>
            {!executionReady
              ? L("generated.configureTheModel")
              : waitingForUser
                ? L("generated.reviewDecisionOrFork")
                : L("generated.pauseContinueOrFork")}
          </h3>
        </div>
        <Badge tone={!executionReady ? "warn" : sessionStatus ? runtimeTaskTone(sessionStatus) : "neutral"}>
          {!executionReady ? L("generated.required") : sessionStatus ? statusLabel(sessionStatus, L) : L("generated.notStarted.0537d507")}
        </Badge>
      </div>
      <div className="inspector-actions">
        {!executionReady ? (
          <Button disabled>{L("generated.configureTheModel")}</Button>
        ) : waitingForUser ? (
          <Button disabled>{L("generated.reviewTheDecisionAbove")}</Button>
        ) : canContinue ? (
          <Button type="primary" icon={<PlayCircleOutlined />} onClick={onContinue}>{L("generated.continue.3dc93754")}</Button>
        ) : (
          <Button disabled={!canPause} icon={<PauseCircleOutlined />} onClick={onPause}>{L("generated.pause.90123d84")}</Button>
        )}
        <Button disabled={!canFork} icon={<BranchesOutlined />} onClick={() => onFork(focusTask?.task_id)}>{L("generated.fork.8b3b6d10")}</Button>
      </div>
    </section>
  );
}
