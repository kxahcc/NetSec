import {
  BranchesOutlined,
  EyeOutlined,
  PauseOutlined,
  PlayCircleOutlined,
  ReloadOutlined,
  RightOutlined,
} from "@ant-design/icons";
import { Button, Space } from "antd";

import { Badge } from "./ui";
import { useI18n } from "../i18n";
import { actionStatusTone, compact, runtimeTaskTone } from "../ui-format";
import type { AgentRuntimeSession, AgentRuntimeSessionCockpitResponse, AgentRuntimeTask } from "../types";

type RuntimeSessionControl = "pause" | "continue" | "fork";

export function SessionCockpitCard({
  cockpit,
  selectedRuntimeSession,
  selectedRuntimeSessionId,
  setNotice,
  runAction,
  loadSelectedRuntimeSessionCockpit,
  setSelectedRuntimeTaskId,
  focusRuntimeTask,
  onOpenWorkspace,
  loadRuntimeTaskExecutionEnvelope,
  controlSelectedRuntimeSession,
  tickRuntimeWorkerPool,
}: {
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  selectedRuntimeSession?: AgentRuntimeSession | null;
  selectedRuntimeSessionId: string;
  setNotice: (value: string) => void;
  runAction: (action: () => Promise<unknown> | unknown, label?: string) => void;
  loadSelectedRuntimeSessionCockpit: () => Promise<unknown> | unknown;
  setSelectedRuntimeTaskId: (value: string) => void;
  focusRuntimeTask: (task: AgentRuntimeTask) => void;
  onOpenWorkspace: (workspace: string) => void;
  loadRuntimeTaskExecutionEnvelope: (taskId: string) => Promise<unknown> | unknown;
  controlSelectedRuntimeSession: (action: RuntimeSessionControl, sourceTaskId?: string) => Promise<unknown> | unknown;
  tickRuntimeWorkerPool: () => Promise<unknown> | unknown;
}) {
  const { locale } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);

  if (!cockpit) {
    return (
      <div className="callout">
        <p className="muted">
          {L(
            "选择一个任务会话后，可以查看当前焦点任务、工具观察、待处理动作和恢复建议。",
            "Select a task session to inspect its focus task, tool observations, pending actions and recovery hints.",
          )}
        </p>
        <Button
          icon={<ReloadOutlined />}
          disabled={!selectedRuntimeSession}
          onClick={() => runAction(() => loadSelectedRuntimeSessionCockpit(), L("加载会话状态失败", "Load session state failed"))}
        >
          {L("加载会话状态", "Load session state")}
        </Button>
      </div>
    );
  }

  const focus = cockpit.focus_task.task;
  const sessionMatches = cockpit.session.session_id === selectedRuntimeSessionId;
  const operations = new Set(
    cockpit.available_operations.filter((operation) => operation.enabled).map((operation) => operation.operation_id),
  );
  const onlineRunners = cockpit.runners.filter((runner) => runner.online).length;
  const focusWorkerLabel = workerLabel(focus.worker_kind, L);
  const workerPoolTone =
    cockpit.worker_pool.desired_state === "running" ? "ok" : cockpit.worker_pool.desired_state === "paused" ? "warn" : "neutral";

  return (
    <div className="callout">
      <div className="worker-report-head">
        <strong>{L("任务会话状态", "Task session state")}</strong>
        <div className="summary-strip">
          <Badge tone={runtimeTaskTone(focus.status)}>{statusLabel(focus.status, L)}</Badge>
          <Badge tone={cockpit.focus_task.recommended_view === "review" ? "warn" : "neutral"}>
            {recommendedViewLabel(cockpit.focus_task.recommended_view, L)}
          </Badge>
          {cockpit.focus_task.has_active_lease ? <Badge tone="ok">{L("正在执行", "active")}</Badge> : null}
          {cockpit.latest_tool_loop ? <Badge tone="ready">{L(`第 ${cockpit.latest_tool_loop.turn_index} 轮`, `turn ${cockpit.latest_tool_loop.turn_index}`)}</Badge> : null}
          <span>{L(`${cockpit.child_tasks.length} 个子任务`, `${cockpit.child_tasks.length} child task(s)`)}</span>
          <span>{L(`${cockpit.evidence_count} 条证据`, `${cockpit.evidence_count} evidence ref(s)`)}</span>
          <span>{L(`${cockpit.actions.length} 个动作`, `${cockpit.actions.length} action(s)`)}</span>
        </div>
      </div>
      {!sessionMatches ? <p className="muted">{L("正在刷新到新选择的会话。", "Refreshing the selected session.")}</p> : null}
      <p className="muted">
        <strong>{focus.title}</strong> · {focusWorkerLabel}
      </p>
      <p className="muted">
        <strong>{L("下一步：", "Next: ")}</strong>
        {compact(
          runtimeGuidanceText(
            cockpit.next_action || focus.next_action || L("加载执行摘要，或推进后台执行。", "Load the execution summary or advance background execution."),
            L,
          ),
          260,
        )}
      </p>
      <div className="summary-strip">
        <Badge tone={workerPoolTone}>{L("后台执行", "background")} {executionStateLabel(cockpit.worker_pool.desired_state, L)}</Badge>
        <span>{cockpit.worker_pool.active_lease_count} {L("执行中", "active")}</span>
        <span>{cockpit.worker_pool.expired_lease_count || 0} {L("需恢复", "expired")}</span>
        <span>{cockpit.worker_pool.stale_runner_count || 0} {L("离线执行器", "offline executors")}</span>
        <span>
          {onlineRunners}/{cockpit.runners.length} {L("执行器在线", "runner online")}
        </span>
        <span>{L("报告", "report")} {compact(cockpit.report_id || L("当前", "current"), 20)}</span>
        <span>{cockpit.event_count} {L("事件", "events")}</span>
      </div>
      {cockpit.worker_pool.recovery_recommendations?.length ? (
        <ul className="compact-list">
          {cockpit.worker_pool.recovery_recommendations.slice(0, 4).map((item) => (
            <li key={item}>
              <Badge tone="warn">{L("恢复建议", "Recovery")}</Badge> {compact(item, 180)}
            </li>
          ))}
        </ul>
      ) : null}
      {cockpit.latest_observation_feedback ? (
        <div className="callout subtle">
          <div className="worker-report-head">
            <strong>{L("最新工具观察反馈", "Latest tool observation feedback")}</strong>
            <div className="summary-strip">
              <Badge tone={runtimeTaskTone(cockpit.latest_observation_feedback.status)}>
                {statusLabel(cockpit.latest_observation_feedback.status || "unknown", L)}
              </Badge>
              {cockpit.latest_observation_feedback.reflection_required ? (
                <Badge tone="warn">{L("需要修正", "reflection")}</Badge>
              ) : null}
              {cockpit.latest_observation_feedback.judge_required ? <Badge tone="ready">{L("证据判定", "judge")}</Badge> : null}
              {cockpit.latest_observation_feedback.failure_category ? (
                <Badge tone="warn">{failureCategoryLabel(cockpit.latest_observation_feedback.failure_category, L)}</Badge>
              ) : null}
            </div>
          </div>
          <p className="muted">
            {compact(
              cockpit.latest_observation_feedback.summary ||
                L("当前会话已有结构化反馈，但摘要为空。", "This session has structured feedback, but the summary is empty."),
              220,
            )}
          </p>
          {cockpit.latest_observation_feedback.next_action ? (
            <p className="muted">
              <strong>{L("反馈建议：", "Feedback next: ")}</strong>
              {compact(cockpit.latest_observation_feedback.next_action, 220)}
            </p>
          ) : null}
          <div className="summary-strip">
            <span>{cockpit.latest_observation_feedback.evidence_refs.length} {L("证据引用", "evidence refs")}</span>
            <span>{cockpit.latest_observation_feedback.tool_result_resource_refs.length} {L("工具结果", "tool results")}</span>
          </div>
        </div>
      ) : null}
      <div className="callout subtle">
        <div className="worker-report-head">
          <strong>{L("上下文连接", "Context connectors")}</strong>
          <div className="summary-strip">
            <Badge tone={cockpit.context_connectors.operator_intake_plan_id ? "ok" : "neutral"}>
              {L("入口", "intake")} {cockpit.context_connectors.operator_intake_plan_id ? L("已加载", "loaded") : L("无", "none")}
            </Badge>
            <Badge tone={cockpit.context_connectors.context_overflow_state === "ok" ? "ok" : "warn"}>
              {L("上下文", "context")} {contextStateLabel(cockpit.context_connectors.context_overflow_state, L)}
            </Badge>
            <Badge tone={cockpit.context_connectors.context_cache_enabled ? "ok" : "neutral"}>
              {L("压缩复用", "cache")} {cockpit.context_connectors.context_cache_enabled ? L("开启", "on") : L("关闭", "off")}
            </Badge>
          </div>
        </div>
        <p className="muted">
          {L("模型路由", "Model route")} {compact(cockpit.context_connectors.model_route || cockpit.session.model_route || "default", 80)} · Knowledge{" "}
          {contextModeLabel(cockpit.context_connectors.knowledge_default, L)} / {L("网络上下文", "Network context")}{" "}
          {networkModeLabel(cockpit.context_connectors.network_context_default, L)} / Skills{" "}
          {contextModeLabel(cockpit.context_connectors.skill_loading_default, L)}
        </p>
        {cockpit.context_connectors.operator_goal ? (
          <p className="muted">{L("目标：", "Goal: ")}{compact(cockpit.context_connectors.operator_goal, 220)}</p>
        ) : null}
        <div className="summary-strip">
          <span>{cockpit.context_connectors.active_knowledge_source_count} Knowledge</span>
          <span>{cockpit.context_connectors.approved_skill_count} Skills</span>
          <span>{cockpit.context_connectors.retrieved_knowledge_ref_count} {L("检索引用", "retrieved refs")}</span>
          <span>{cockpit.context_connectors.loaded_skill_ref_count} {L("已加载经验", "loaded skills")}</span>
        </div>
        {cockpit.navigation_targets.length ? (
          <div className="summary-strip">
            {cockpit.navigation_targets.slice(0, 8).map((target) => {
              const label = navigationTargetLabel(target.target_id, target.label, L);
              return (
                <Button
                  key={target.target_id}
                  size="small"
                  disabled={!target.enabled}
                  title={navigationTargetReason(target.target_id, target.reason, L)}
                  onClick={() => {
                    setSelectedRuntimeTaskId(focus.task_id);
                    focusRuntimeTask(focus);
                    onOpenWorkspace(workspaceForNavigationPanel(target.panel));
                    setNotice(L(`已打开${label}视图。`, `${label}: ${target.endpoint}`));
                  }}
                >
                  {label}
                </Button>
              );
            })}
          </div>
        ) : null}
      </div>
      {cockpit.latest_tool_loop ? (
        <p className="muted">
          {L("最新工具观察：", "Latest tool observation: ")}{compact(cockpit.latest_tool_loop.summary || cockpit.latest_tool_loop.chosen_action, 220)}
          {cockpit.latest_tool_loop.reflection_required ? L(" · 需要反思修正", " · reflection required") : ""}
          {cockpit.latest_tool_loop.judge_required ? L(" · 需要证据判定", " · evidence judge required") : ""}
        </p>
      ) : (
        <p className="muted">{L("还没有工具观察。先加载执行摘要，再推进后台执行产出第一条 Observation。", "No tool observation yet. Load the execution summary, then advance background execution to produce the first Observation.")}</p>
      )}
      {cockpit.warnings.length ? (
        <ul className="compact-list">
          {cockpit.warnings.slice(0, 4).map((warning) => (
            <li key={warning}>
              <Badge tone="warn">{L("提示", "Hint")}</Badge> {compact(runtimeGuidanceText(warning, L), 180)}
            </li>
          ))}
        </ul>
      ) : null}
      {cockpit.actions.length ? (
        <ul className="compact-list">
          {cockpit.actions.slice(0, 3).map((action) => (
            <li key={action.action_id}>
              <Badge tone={actionStatusTone(action.status)}>{statusLabel(action.status, L)}</Badge> <strong>{compact(action.title, 80)}</strong>
              <br />
              <span className="muted">{compact(action.operator_action, 180)}</span>
            </li>
          ))}
        </ul>
      ) : null}
      <Space className="button-row" wrap>
        <Button type="primary" icon={<ReloadOutlined />} onClick={() => runAction(() => loadSelectedRuntimeSessionCockpit(), L("刷新会话状态失败", "Refresh session state failed"))}>
          {L("刷新会话状态", "Refresh session state")}
        </Button>
        <Button
          icon={<RightOutlined />}
          onClick={() => {
            setSelectedRuntimeTaskId(focus.task_id);
            focusRuntimeTask(focus);
          }}
        >
          {L("选择焦点任务", "Select focus task")}
        </Button>
        <Button
          icon={<EyeOutlined />}
          disabled={!operations.has("load_agent_envelope")}
          onClick={() => runAction(() => loadRuntimeTaskExecutionEnvelope(focus.task_id), L("加载执行摘要失败", "Load execution summary failed"))}
        >
          {L("加载执行摘要", "Load execution summary")}
        </Button>
        <Button icon={<PauseOutlined />} disabled={!operations.has("pause_session")} onClick={() => runAction(() => controlSelectedRuntimeSession("pause"), L("暂停会话失败", "Pause session failed"))}>
          {L("暂停", "Pause")}
        </Button>
        <Button
          type={operations.has("continue_session") ? "primary" : "default"}
          icon={<PlayCircleOutlined />}
          disabled={!operations.has("continue_session")}
          onClick={() => runAction(() => controlSelectedRuntimeSession("continue"), L("继续会话失败", "Continue session failed"))}
        >
          {L("继续", "Continue")}
        </Button>
        <Button
          icon={<BranchesOutlined />}
          disabled={!operations.has("fork_session")}
          onClick={() => runAction(() => controlSelectedRuntimeSession("fork", focus.task_id), L("分叉会话失败", "Fork session failed"))}
        >
          {L("从这里分叉", "Fork here")}
        </Button>
        <Button disabled={!operations.has("tick_worker_pool")} onClick={() => runAction(tickRuntimeWorkerPool, L("推进后台执行失败", "Advance background execution failed"))}>
          {L("让 Agent 继续", "Continue Agent")}
        </Button>
        <Button
          onClick={() => {
            setSelectedRuntimeTaskId(focus.task_id);
            focusRuntimeTask(focus);
            onOpenWorkspace(cockpit.actions.length ? "runtime" : "reports");
          }}
        >
          {cockpit.actions.length
            ? L("打开动作队列", "Open action queue")
            : L("打开证据与报告", "Open evidence & report")}
        </Button>
      </Space>
    </div>
  );
}

function workspaceForNavigationPanel(panel: string): string {
  if (panel === "knowledge") return "knowledge";
  if (panel === "skills") return "skills";
  if (panel === "evidence" || panel === "report") return "reports";
  if (panel === "recovery") return "host";
  return "runtime";
}

function navigationTargetLabel(
  targetId: string,
  fallback: string,
  L: (zh: string, en: string) => string,
): string {
  const labels: Record<string, [string, string]> = {
    focus_task: ["当前任务", "Focus task"],
    tool_loop: ["工具观察", "Tool observations"],
    action_queue: ["人工确认", "Human gates"],
    evidence: ["Evidence", "Evidence"],
    knowledge: ["Knowledge", "Knowledge"],
    skills: ["Skills", "Skills"],
    report: ["报告", "Report"],
    recovery: ["恢复", "Recovery"],
  };
  const label = labels[targetId];
  return label ? L(label[0], label[1]) : fallback || targetId.replace(/_/g, " ");
}

function navigationTargetReason(
  targetId: string,
  fallback: string,
  L: (zh: string, en: string) => string,
): string {
  const reasons: Record<string, [string, string]> = {
    focus_task: ["查看当前任务的状态、阻塞点和恢复入口。", "Inspect the current task status, blockers and recovery entry."],
    tool_loop: ["查看工具调用摘要、观察结果和失败归因。", "Review tool call summaries, observations and failure attribution."],
    action_queue: ["处理需要用户确认的操作。", "Handle actions that require operator confirmation."],
    evidence: ["查看当前任务绑定的证据。", "Review evidence bound to this task."],
    knowledge: ["查看或加载可用于当前任务的 Knowledge。", "Review or load Knowledge for this task."],
    skills: ["查看或加载可用于当前任务的 Skills。", "Review or load Skills for this task."],
    report: ["打开当前报告与证据附录。", "Open the current report and evidence appendix."],
    recovery: ["查看 checkpoint、恢复和分叉入口。", "Open checkpoint, recovery and fork controls."],
  };
  const reason = reasons[targetId];
  return reason ? L(reason[0], reason[1]) : fallback;
}

function runtimeGuidanceText(value: string, L: (zh: string, en: string) => string): string {
  const text = String(value || "").trim();
  if (!text) {
    return "";
  }
  if (text.startsWith("Continue the session when the operator is ready")) {
    return L("会话已暂停。确认继续当前路径，或从这里 fork 一条新的分支。", text);
  }
  if (text.startsWith("Review Action Queue item")) {
    return L(`有人工确认项待处理：${text.replace(/^Review Action Queue item\s*/i, "").replace(/:\s*/, " — ")}`, text);
  }
  if (text.startsWith("Load the Agent execution envelope")) {
    return L("可以先加载执行摘要，再让后台 Agent 继续推进当前任务。", text);
  }
  if (text.startsWith("Monitor runner heartbeat")) {
    return L("任务正在执行，关注工具观察、执行器心跳和新的 Evidence 反馈。", text);
  }
  if (text.startsWith("Session is paused")) {
    return L("会话已暂停；继续前后台 Agent 不会领取新的任务。", text);
  }
  if (text.startsWith("Focus task has")) {
    const count = /Focus task has\s+(\d+)/i.exec(text)?.[1] || "";
    return L(`当前任务有${count ? ` ${count} 个` : ""}阻塞点；继续前应查看失败归因和修复建议。`, text);
  }
  if (text.startsWith("Latest tool-loop turn requested reflection")) {
    return L("最新工具观察需要 reflection 修复；继续前应查看修复动作。", text);
  }
  if (text.startsWith("Latest tool-loop turn requested Evidence Judge")) {
    return L("最新工具观察需要 Evidence Judge 复核，暂不要直接升级漏洞结论。", text);
  }
  if (text.startsWith("Worker Pool is running but no online runner")) {
    return L("后台执行已开启，但还没有在线执行器心跳。", text);
  }
  if (text.startsWith("Action Queue has user decisions pending")) {
    return L("当前会话有等待用户确认的操作。", text);
  }
  if (text.startsWith("Runtime context window is")) {
    const state = /Runtime context window is\s+([^;]+)/i.exec(text)?.[1] || "";
    return L(`上下文窗口状态为 ${state || "需关注"}；长日志和原始资源应按需读取。`, text);
  }
  return text;
}

function statusLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, [string, string]> = {
    planned: ["已规划", "planned"],
    ready: ["就绪", "ready"],
    running: ["运行中", "running"],
    waiting_user: ["等待用户", "waiting user"],
    blocked: ["阻塞", "blocked"],
    deferred: ["已延后", "deferred"],
    completed: ["完成", "completed"],
    failed: ["失败", "failed"],
    cancelled: ["已取消", "cancelled"],
    paused: ["已中断", "interrupted"],
    unknown: ["未知", "unknown"],
  };
  const normalized = String(value || "unknown").toLowerCase();
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : normalized.replace(/_/g, " ");
}

function recommendedViewLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, [string, string]> = {
    execute: ["可继续执行", "ready to execute"],
    review: ["需要复核", "needs review"],
    recover: ["需要恢复", "needs recovery"],
    complete: ["已完成", "complete"],
  };
  const normalized = String(value || "").toLowerCase();
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : normalized.replace(/_/g, " ") || "-";
}

function executionStateLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, [string, string]> = {
    running: ["运行中", "running"],
    paused: ["已中断", "paused"],
    stopped: ["已停止", "stopped"],
    manual: ["手动", "manual"],
    idle: ["空闲", "idle"],
  };
  const normalized = String(value || "manual").toLowerCase();
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : normalized.replace(/_/g, " ");
}

function contextStateLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, [string, string]> = {
    ok: ["正常", "ok"],
    within_budget: ["预算内", "within budget"],
    overflow: ["已压缩", "compressed"],
    compressed: ["已压缩", "compressed"],
    unknown: ["未知", "unknown"],
  };
  const normalized = String(value || "unknown").toLowerCase();
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : normalized.replace(/_/g, " ");
}

function contextModeLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, [string, string]> = {
    auto: ["自动", "auto"],
    default: ["默认", "default"],
    enabled: ["开启", "enabled"],
    disabled: ["关闭", "disabled"],
    recommend: ["推荐", "recommend"],
    manual: ["手动", "manual"],
  };
  const normalized = String(value || "default").toLowerCase();
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : normalized.replace(/_/g, " ");
}

function networkModeLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "builtin").toLowerCase();
  if (normalized.includes("direct_http") || normalized.includes("builtin")) {
    return L("内置网页获取", "built-in webpage retrieval");
  }
  return contextModeLabel(normalized, L);
}

function failureCategoryLabel(value: string, L: (zh: string, en: string) => string): string {
  const labels: Record<string, [string, string]> = {
    dependency_missing: ["依赖缺失", "dependency missing"],
    target_unreachable: ["目标不可达", "target unreachable"],
    auth_failed: ["认证失败", "auth failed"],
    tool_misuse: ["工具使用需修正", "tool misuse"],
    evidence_insufficient: ["证据不足", "evidence insufficient"],
  };
  const normalized = String(value || "").toLowerCase();
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : normalized.replace(/_/g, " ");
}

function workerLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, [string, string]> = {
    supervisor: ["Supervisor", "Supervisor"],
    passive_recon: ["被动发现", "Passive recon"],
    dns_ownership: ["归属判断", "Ownership"],
    web_surface: ["Web 攻击面", "Web surface"],
    technology_waf: ["技术栈/WAF", "Technology/WAF"],
    safe_validation: ["安全验证", "Safe validation"],
    host_handoff: ["Host 交接", "Host handoff"],
    host_pentest: ["Host 深测", "Host pentest"],
    knowledge_retriever: ["Knowledge 检索", "Knowledge retriever"],
    skill_loader: ["Skill 加载", "Skill loader"],
    skill_distiller: ["Skill 沉淀", "Skill Distiller"],
    evidence_judge: ["Evidence Judge", "Evidence Judge"],
  };
  const normalized = String(value || "").toLowerCase();
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : normalized.replace(/_/g, " ") || "-";
}
