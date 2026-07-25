import { BranchesOutlined, MessageOutlined, PauseOutlined, PlayCircleOutlined } from "@ant-design/icons";
import { Button, Space } from "antd";

import type { AgentRuntimeSnapshot, AgentRuntimeTask } from "../../types";
import { compact } from "../../ui-format";
import {
  nextActionLabel as conversationNextActionLabel,
  phaseLabel as conversationPhaseLabel,
} from "../../components/agent-conversation-utils";

type RuntimeSession = NonNullable<AgentRuntimeSnapshot["sessions"]>[number];
export type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;
export type WorkspaceTarget = "cockpit" | "assets" | "host" | "reports" | "knowledge" | "skills" | "settings" | "scope" | "validation" | "runtime";

export function TaskCenterNextStepCard({
  L,
  tasks,
  sessions,
  selectedRuntimeTask,
  selectedRuntimeSession,
  selectedResultWorkspace,
  pendingActionCount,
  waitingCount,
  blockedCount,
  runningCount,
  onOpenCockpit,
  onOpenWorkspace,
  runAction,
  onContinueSession,
  onPauseSession,
  onForkSession,
}: {
  L: (zh: string, en: string) => string;
  tasks: AgentRuntimeTask[];
  sessions: RuntimeSession[];
  selectedRuntimeTask: AgentRuntimeTask | null;
  selectedRuntimeSession: RuntimeSession | null;
  selectedResultWorkspace: WorkspaceTarget | null;
  pendingActionCount: number;
  waitingCount: number;
  blockedCount: number;
  runningCount: number;
  onOpenCockpit: () => void;
  onOpenWorkspace: (workspace: WorkspaceTarget) => void;
  runAction: RunAction;
  onContinueSession: () => Promise<unknown> | unknown;
  onPauseSession: () => Promise<unknown> | unknown;
  onForkSession: (taskId?: string) => Promise<unknown> | unknown;
}) {
  const hasAnyWork = tasks.length > 0 || sessions.length > 0;
  const selectedTitle =
    selectedRuntimeTask?.title ||
    selectedRuntimeTask?.objective ||
    (selectedRuntimeSession ? sessionTitle(selectedRuntimeSession, tasks, L) : "");

  if (!hasAnyWork) {
    return (
      <section className="panel span-12 task-next-step-card">
        <div>
          <p className="eyebrow">{L("下一步", "Next step")}</p>
          <h3>{L("从 Agent 对话创建第一个任务", "Create the first task from Agent Chat")}</h3>
          <p className="muted">{L("任务中心会在任务创建后显示会话、阶段、暂停继续、分叉和待确认事项。", "The Task Center shows sessions, stages, pause/continue, forks and pending decisions after a task is created.")}</p>
        </div>
        <Button type="primary" icon={<MessageOutlined />} onClick={onOpenCockpit}>
          {L("打开 Agent 对话", "Open Agent Chat")}
        </Button>
      </section>
    );
  }

  if (pendingActionCount || waitingCount) {
    return (
      <section className="panel span-12 task-next-step-card warn">
        <div>
          <p className="eyebrow">{L("下一步", "Next step")}</p>
          <h3>{L("处理人工确认点", "Review operator decisions")}</h3>
          <p className="muted">{L("有任务正在等待你的确认。进入对话页可查看 Agent 的 proposal、风险说明和批准/拒绝入口。", "Some tasks are waiting for your decision. Open the conversation to review proposals, risks and approve/reject actions.")}</p>
        </div>
        <Button type="primary" icon={<MessageOutlined />} onClick={onOpenCockpit}>
          {L("进入确认", "Review decisions")}
        </Button>
      </section>
    );
  }

  if (blockedCount) {
    return (
      <section className="panel span-12 task-next-step-card warn">
        <div>
          <p className="eyebrow">{L("下一步", "Next step")}</p>
          <h3>{L("查看失败归因与恢复建议", "Review failure attribution and recovery")}</h3>
          <p className="muted">{L("阻塞任务需要先看工具观察、失败分类和恢复建议，再决定继续、分叉或调整输入。", "Blocked tasks should be reviewed through observations, failure categories and recovery suggestions before continuing, forking or editing input.")}</p>
        </div>
        <Space className="button-row" wrap>
          <Button type="primary" icon={<MessageOutlined />} onClick={onOpenCockpit}>
            {L("打开对话", "Open conversation")}
          </Button>
          {selectedResultWorkspace ? (
            <Button onClick={() => onOpenWorkspace(selectedResultWorkspace)}>
              {L("查看阶段结果", "Open stage result")}
            </Button>
          ) : null}
        </Space>
      </section>
    );
  }

  return (
    <section className={`panel span-12 task-next-step-card ${runningCount ? "active" : ""}`}>
      <div>
        <p className="eyebrow">{L("下一步", "Next step")}</p>
        <h3>{selectedTitle ? compact(selectedTitle, 88) : L("选择任务并继续", "Select a task and continue")}</h3>
        <p className="muted">
          {selectedRuntimeSession
            ? L("可以继续当前会话、暂停观察，或从当前焦点分叉一条新的任务路径。", "Continue the current session, pause it, or fork a new branch from the selected focus.")
            : L("选择一个任务或会话后，可以回到对话页查看完整交互和当前状态。", "Select a task or session to return to the full conversation and current state.")}
        </p>
      </div>
      <Space className="button-row" wrap>
        <Button type="primary" icon={<MessageOutlined />} onClick={onOpenCockpit}>
          {L("打开对话", "Open conversation")}
        </Button>
        <Button icon={<PlayCircleOutlined />} disabled={!selectedRuntimeSession} onClick={() => runAction(onContinueSession, L("继续会话失败", "Continue session failed"))}>
          {L("继续", "Continue")}
        </Button>
        <Button icon={<PauseOutlined />} disabled={!selectedRuntimeSession} onClick={() => runAction(onPauseSession, L("暂停会话失败", "Pause session failed"))}>
          {L("暂停", "Pause")}
        </Button>
        <Button icon={<BranchesOutlined />} disabled={!selectedRuntimeSession} onClick={() => runAction(() => onForkSession(selectedRuntimeTask?.task_id), L("分叉会话失败", "Fork session failed"))}>
          {L("分叉", "Fork")}
        </Button>
      </Space>
    </section>
  );
}

export function buildUserFacingTasks(tasks: AgentRuntimeTask[], sessions: RuntimeSession[]): AgentRuntimeTask[] {
  if (!tasks.length) {
    return [];
  }
  const sessionRootIds = new Set(sessions.map((session) => session.root_task_id).filter(Boolean));
  const sessionRoots = tasks.filter(
    (task) =>
      sessionRootIds.has(task.task_id) &&
      ((!task.parent_task_id && (task.agent_role === "supervisor" || task.worker_kind === "supervisor")) ||
        Boolean(task.branch_id || task.source_task_id)),
  );
  const supervisorRoots = tasks.filter(
    (task) => !task.parent_task_id && (task.agent_role === "supervisor" || task.worker_kind === "supervisor"),
  );
  const primary = sessionRoots.length ? sessionRoots : supervisorRoots;
  if (primary.length) {
    const byId = new Map(primary.map((task) => [task.task_id, task]));
    return Array.from(byId.values()).sort((left, right) => new Date(right.updated_at).getTime() - new Date(left.updated_at).getTime());
  }
  return [...tasks]
    .sort((left, right) => new Date(right.updated_at).getTime() - new Date(left.updated_at).getTime())
    .slice(0, 1);
}

export function lineageRootTaskId(
  task: AgentRuntimeTask,
  tasks: AgentRuntimeTask[],
  sessions: RuntimeSession[],
): string {
  const byTaskId = new Map(tasks.map((item) => [item.task_id, item]));
  const bySessionId = new Map(sessions.map((session) => [session.session_id, session]));
  let current = task;
  const visited = new Set<string>();
  while (current && !visited.has(current.task_id)) {
    visited.add(current.task_id);
    const sourceTask = current.source_task_id ? byTaskId.get(current.source_task_id) : null;
    if (sourceTask) {
      current = sourceTask;
      continue;
    }
    const sourceSessionId = String(current.metadata?.source_session_id || "");
    const sourceSession = sourceSessionId ? bySessionId.get(sourceSessionId) : null;
    const sourceSessionTask = sourceSession ? byTaskId.get(sourceSession.root_task_id) : null;
    if (sourceSessionTask) {
      current = sourceSessionTask;
      continue;
    }
    const parent = current.parent_task_id ? byTaskId.get(current.parent_task_id) : null;
    if (parent) {
      current = parent;
      continue;
    }
    break;
  }
  return current?.task_id || task.task_id;
}

export function sessionsForTaskLineage(
  task: AgentRuntimeTask,
  tasks: AgentRuntimeTask[],
  sessions: RuntimeSession[],
): RuntimeSession[] {
  const rootId = lineageRootTaskId(task, tasks, sessions);
  const byTaskId = new Map(tasks.map((item) => [item.task_id, item]));
  return sessions
    .filter((session) => {
      const rootTask = byTaskId.get(session.root_task_id);
      return rootTask ? lineageRootTaskId(rootTask, tasks, sessions) === rootId : false;
    })
    .sort((left, right) => new Date(left.created_at).getTime() - new Date(right.created_at).getTime());
}

export function buildRuntimePhaseStats(tasks: AgentRuntimeTask[], L: (zh: string, en: string) => string) {
  const stages: Array<{ id: string; label: string; detail: string; workspace: WorkspaceTarget; probes: string[] }> = [
    {
      id: "planning",
      label: L("规划与调度", "Planning"),
      detail: L("Supervisor / 任务拆分", "Supervisor / task graph"),
      workspace: "cockpit",
      probes: ["supervisor", "planning", "intake"],
    },
    {
      id: "assets",
      label: L("资产与 Web", "Assets & Web"),
      detail: L("发现、归属、攻击面", "Discovery, ownership, surface"),
      workspace: "assets",
      probes: ["asset", "recon", "dns", "surface", "waf", "safe_validation"],
    },
    {
      id: "host",
      label: L("Host 深测", "Host pentest"),
      detail: L("handoff / proof-loop", "handoff / proof-loop"),
      workspace: "host",
      probes: ["host", "proof", "poc", "command_primitive"],
    },
    {
      id: "context",
      label: "Knowledge / Skills",
      detail: L("检索、加载、沉淀", "retrieve, load, distill"),
      workspace: "knowledge",
      probes: ["knowledge", "skill"],
    },
    {
      id: "report",
      label: L("报告与证据", "Reports"),
      detail: L("Evidence / 审计 / Markdown", "Evidence / audit / Markdown"),
      workspace: "reports",
      probes: ["report", "evidence"],
    },
  ];
  return stages.map((stage) => {
    const matched = tasks.filter((task) => {
      const haystack = `${task.phase || ""} ${task.worker_kind || ""} ${task.agent_role || ""} ${task.next_action || ""}`.toLowerCase();
      return stage.probes.some((probe) => haystack.includes(probe));
    });
    const waiting = matched.filter((task) => task.status === "waiting_user" || task.blockers.length > 0).length;
    return {
      id: stage.id,
      label: stage.label,
      detail: waiting ? L(`${waiting} 个需要处理`, `${waiting} needs attention`) : stage.detail,
      workspace: stage.workspace,
      count: matched.length,
    };
  });
}

export function agentRoleLabel(role: string, L: (zh: string, en: string) => string): string {
  const normalized = role.toLowerCase();
  const labels: Record<string, [string, string]> = {
    supervisor: ["Supervisor", "Supervisor"],
    web_asset_intelligence: ["Web Asset Agent", "Web Asset Agent"],
    host_pentest: ["Host Pentest Agent", "Host Pentest Agent"],
    evidence_judge: ["Evidence Judge", "Evidence Judge"],
    knowledge: ["Knowledge Agent", "Knowledge Agent"],
    skill_distiller: ["Skill Distiller", "Skill Distiller"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : compact(role.replace(/_/g, " "), 48);
}

export function phaseLabel(value: string | undefined, L: (zh: string, en: string) => string): string {
  return conversationPhaseLabel(value, L);
}

export function formatTime(value?: string | null): string {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return compact(value, 18);
  return date.toLocaleString();
}

export function sessionTitle(session: RuntimeSession, tasks: AgentRuntimeTask[], L: (zh: string, en: string) => string): string {
  const task = tasks.find((item) => item.task_id === session.root_task_id);
  if (task?.title || task?.objective) {
    return compact(task.title || task.objective, 58);
  }
  return L(`${agentRoleLabel(session.agent_role, L)} 会话`, `${agentRoleLabel(session.agent_role, L)} session`);
}

export function runtimeNextActionLabel(value: string | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").trim().toLowerCase();
  if (!normalized) return L("等待 Agent 给出下一步。", "Waiting for the Agent to propose the next step.");
  const known: Record<string, [string, string]> = {
    external_asset_discovery: ["执行外部资产发现", "Run external asset discovery"],
    passive_discovery: ["执行被动发现", "Run passive discovery"],
    asset_approval: ["等待资产审批", "Waiting for asset approval"],
    web_surface_probe: ["执行 Web 攻击面探测", "Probe Web attack surface"],
    handoff_preview: ["预览 Host 交接包", "Preview Host handoff"],
    host_handoff: ["创建 Host 深测任务", "Create Host run"],
    host_context_bootstrap: ["准备 Host 上下文", "Prepare Host context"],
    l1_service_recheck: ["复核端口与服务", "Recheck ports and services"],
    l2_hypothesis_generation: ["生成漏洞假设", "Generate vulnerability hypotheses"],
    l3_safe_validation: ["执行安全验证", "Run safe validation"],
    poc_strategy_selection: ["选择 PoC 策略", "Select PoC strategy"],
    host_high_risk_gate: ["等待高风险人工确认", "Waiting for high-risk approval"],
    command_primitive: ["验证 Command Primitive", "Validate Command Primitive"],
  };
  if (known[normalized]) return L(known[normalized][0], known[normalized][1]);
  if (normalized.includes("ownership/risk") || normalized.includes("approve in-scope assets")) {
    return L("复核资产归属与风险标记，并批准范围内资产。", "Review ownership and risk flags, then approve in-scope assets.");
  }
  if (normalized.includes("proof-loop") && normalized.includes("task")) {
    return L("生成并推进可恢复的 Host proof-loop 任务。", "Materialize and advance recoverable Host proof-loop tasks.");
  }
  if (
    normalized.includes("start prepared host runs") ||
    normalized.includes("monitor host runs") ||
    normalized.includes("configure the model provider") ||
    normalized.includes("operator forked runtime session") ||
    normalized.includes("operator paused runtime session") ||
    normalized.includes("operator continued runtime session")
  ) {
    return conversationNextActionLabel(String(value), L);
  }
  if (normalized.includes("web surface") || normalized.includes("web/api")) {
    return L("继续 Web/API 攻击面识别并审查候选结果。", "Continue Web/API surface assessment and review candidates.");
  }
  if (normalized.includes("waiting") || normalized.includes("await")) return L("等待用户或外部条件。", compact(value, 160));
  if (normalized.includes("blocked")) return L("当前存在阻塞，需要查看阻塞原因。", compact(value, 160));
  const raw = String(value);
  return L(compact(raw.replace(/_/g, " "), 160), compact(raw, 160));
}

export function blockerLabel(value: string, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").trim().toLowerCase();
  const known: Record<string, [string, string]> = {
    missing_model_provider: ["模型未配置", "Missing model provider"],
    missing_host_model: ["Host Agent 模型未配置", "Missing Host Agent model"],
    waiting_operator: ["等待用户确认", "Waiting for operator"],
    waiting_user: ["等待用户确认", "Waiting for operator"],
    no_approved_assets: ["暂无已批准资产", "No approved asset"],
    no_host_run: ["暂无 Host run", "No Host run"],
    evidence_insufficient: ["证据不足", "Evidence insufficient"],
    tool_unavailable: ["工具不可用", "Tool unavailable"],
    budget_exhausted: ["预算已耗尽", "Budget exhausted"],
  };
  const label = known[normalized];
  if (label) return L(label[0], label[1]);
  return L(compact(String(value).replace(/_/g, " "), 120), compact(String(value), 120));
}

export function taskResultWorkspace(task: AgentRuntimeTask): WorkspaceTarget {
  const probe = `${task.phase || ""} ${task.worker_kind || ""} ${task.agent_role || ""} ${task.next_action || ""}`.toLowerCase();
  if (probe.includes("host") || task.host_run_id) return "host";
  if (probe.includes("report")) return "reports";
  if (probe.includes("knowledge")) return "knowledge";
  if (probe.includes("skill")) return "skills";
  if (probe.includes("asset") || probe.includes("surface") || probe.includes("recon") || probe.includes("dns") || probe.includes("validation")) return "assets";
  return "cockpit";
}
