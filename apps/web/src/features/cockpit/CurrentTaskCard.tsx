import { ReloadOutlined } from "@ant-design/icons";
import { Button } from "antd";

import { Badge, Empty } from "../../components/ui";
import { cleanText, journeyStageIndex, nextActionLabel, phaseLabel, roleLabel, statusLabel } from "../../components/agent-conversation-utils";
import { compact, runtimeTaskTone } from "../../ui-format";
import type {
  AgentRuntimeSession,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeSnapshot,
  AgentRuntimeTask,
} from "../../types";
import type { Localizer } from "./cockpitTypes";
import { getSessionDisplayStatus } from "./session-control-capabilities";

export function CurrentTaskCard({
  L,
  currentSessionTitle,
  runtime,
  cockpit,
  selectedRuntimeSession,
  focusTask,
  waitingCount,
  attentionSummary,
  onOpenWorkspace,
  onRefresh,
}: {
  L: Localizer;
  currentSessionTitle: string;
  runtime: AgentRuntimeSnapshot | null;
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  selectedRuntimeSession: AgentRuntimeSession | null;
  focusTask: AgentRuntimeTask | null;
  waitingCount: number;
  attentionSummary?: string;
  onOpenWorkspace: (workspace: string) => void;
  onRefresh: () => void;
  onLoadCockpit: () => void;
  onLoadEnvelope: (taskId?: string) => void;
}) {
  const phase = runtime?.current_phase || cockpit?.focus_task?.task?.phase || focusTask?.phase || focusTask?.worker_kind || "";
  const status = getSessionDisplayStatus({
    session: selectedRuntimeSession,
    task: focusTask,
    waitingForUser: waitingCount > 0,
    cockpitHasActiveLease: Boolean(cockpit?.focus_task?.has_active_lease),
  });
  const agentRole = phase.includes("host")
    ? "host_pentest"
    : focusTask?.agent_role || selectedRuntimeSession?.agent_role || "supervisor";
  const nextAction = attentionSummary || (cockpit?.focus_task?.task?.phase === phase ? cockpit?.next_action : "") || focusTask?.next_action || "";
  const evidenceCount = cockpit?.evidence_count || focusTask?.evidence_refs?.length || 0;
  const activeStageIndex = journeyStageIndex(phase, true, true);
  const stages = [
    { label: L("规划", "Plan"), workspace: "cockpit" },
    { label: L("资产发现", "Asset discovery"), workspace: "assets" },
    { label: L("Web 与确认", "Web & approval"), workspace: "assets" },
    { label: L("Host 深测", "Host pentest"), workspace: "host" },
    { label: L("报告与沉淀", "Report & reuse"), workspace: "reports" },
  ];

  return (
    <section className="inspector-card active-session-card">
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{L("当前任务", "Current test")}</p>
          <h3>{currentSessionTitle ? compact(cleanText(currentSessionTitle), 46) : L("尚未创建任务", "No test created")}</h3>
        </div>
        <Badge tone={status ? runtimeTaskTone(status) : "neutral"}>{status ? statusLabel(status, L) : L("新任务", "New")}</Badge>
      </div>
      {runtime || selectedRuntimeSession || focusTask ? (
        <>
          <div className="inspector-metrics task-state-metrics">
            <span><strong>{phaseLabel(phase, L)}</strong>{L("阶段", "Stage")}</span>
            <span><strong>{roleLabel(agentRole, L)}</strong>{L("当前 Agent", "Agent")}</span>
            <span><strong>{evidenceCount}</strong>{L("证据", "Evidence")}</span>
          </div>
          <div className="current-next-action">
            <small>{L("下一步", "Next")}</small>
            <p>{compact(nextAction ? nextActionLabel(nextAction, L) : L("等待 Agent 给出下一步。", "Waiting for the Agent to propose the next step."), 120)}</p>
          </div>
          <ol className="task-stage-track" aria-label={L("任务全局进度", "Global task progress")}>
            {stages.map((stage, index) => (
              <li key={stage.label} className={`${index < activeStageIndex ? "done" : ""} ${index === activeStageIndex ? "active" : ""} ${stage.workspace === "cockpit" && index === 2 && waitingCount ? "waiting" : ""}`}>
                <Button type="text" onClick={() => onOpenWorkspace(stage.workspace)}>
                  <span>{index < activeStageIndex ? "✓" : index + 1}</span>
                  <strong>{stage.label}</strong>
                  {index === 2 && waitingCount ? <Badge tone="warn">{waitingCount}</Badge> : null}
                </Button>
              </li>
            ))}
          </ol>
        </>
      ) : (
        <Empty>{L("任务创建后，这里只显示当前阶段、Agent、状态和下一步。", "After creation, this card shows only stage, agent, status and next action.")}</Empty>
      )}
      <Button type="link" icon={<ReloadOutlined />} className="inspector-refresh" onClick={onRefresh}>{L("刷新状态", "Refresh status")}</Button>
    </section>
  );
}
