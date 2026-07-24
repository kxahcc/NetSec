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
            "选择一个任务会话后，可以加载它的 Cockpit、焦点任务、工具循环和动作队列。",
            "Select a task session to load its cockpit, focus task, tool loop and action queue.",
          )}
        </p>
        <button
          disabled={!selectedRuntimeSession}
          onClick={() => runAction(() => loadSelectedRuntimeSessionCockpit(), L("加载会话 Cockpit 失败", "Load session cockpit failed"))}
        >
          {L("加载 Cockpit", "Load cockpit")}
        </button>
      </div>
    );
  }

  const focus = cockpit.focus_task.task;
  const sessionMatches = cockpit.session.session_id === selectedRuntimeSessionId;
  const operations = new Set(
    cockpit.available_operations.filter((operation) => operation.enabled).map((operation) => operation.operation_id),
  );
  const onlineRunners = cockpit.runners.filter((runner) => runner.online).length;
  const workerPoolTone =
    cockpit.worker_pool.desired_state === "running" ? "ok" : cockpit.worker_pool.desired_state === "paused" ? "warn" : "neutral";

  return (
    <div className="callout">
      <div className="worker-report-head">
        <strong>{L("任务会话 Cockpit", "Task Session Cockpit")}</strong>
        <div className="summary-strip">
          <Badge tone={runtimeTaskTone(focus.status)}>{focus.status}</Badge>
          <Badge tone={cockpit.focus_task.recommended_view === "review" ? "warn" : "neutral"}>
            {cockpit.focus_task.recommended_view}
          </Badge>
          {cockpit.focus_task.has_active_lease ? <Badge tone="ok">active lease</Badge> : null}
          {cockpit.latest_tool_loop ? <Badge tone="ready">turn {cockpit.latest_tool_loop.turn_index}</Badge> : null}
          <span>{L(`${cockpit.child_tasks.length} 个子任务`, `${cockpit.child_tasks.length} child task(s)`)}</span>
          <span>{L(`${cockpit.evidence_count} 条证据`, `${cockpit.evidence_count} evidence ref(s)`)}</span>
          <span>{L(`${cockpit.actions.length} 个动作`, `${cockpit.actions.length} action(s)`)}</span>
        </div>
      </div>
      {!sessionMatches ? <p className="muted">{L("Cockpit 正在刷新到新选择的会话。", "Cockpit is refreshing for the selected session.")}</p> : null}
      <p className="muted">
        <strong>{focus.title}</strong> · {focus.worker_kind} · {compact(focus.task_id, 24)}
      </p>
      <p className="muted">
        <strong>{L("下一步：", "Next: ")}</strong>
        {compact(cockpit.next_action || focus.next_action || L("加载 Agent envelope，或运行 worker-pool tick。", "Load the Agent envelope or run a worker-pool tick."), 260)}
      </p>
      <div className="summary-strip">
        <Badge tone={workerPoolTone}>pool {cockpit.worker_pool.desired_state}</Badge>
        <span>{cockpit.worker_pool.active_lease_count} active lease</span>
        <span>{cockpit.worker_pool.expired_lease_count || 0} expired lease</span>
        <span>{cockpit.worker_pool.stale_runner_count || 0} stale runner</span>
        <span>
          {onlineRunners}/{cockpit.runners.length} runner online
        </span>
        <span>report {compact(cockpit.report_id || "current", 20)}</span>
        <span>events {cockpit.event_count}</span>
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
            <strong>{L("最新 Observation Feedback", "Latest Observation Feedback")}</strong>
            <div className="summary-strip">
              <Badge tone={runtimeTaskTone(cockpit.latest_observation_feedback.status)}>
                {cockpit.latest_observation_feedback.status || "unknown"}
              </Badge>
              {cockpit.latest_observation_feedback.reflection_required ? (
                <Badge tone="warn">reflection</Badge>
              ) : null}
              {cockpit.latest_observation_feedback.judge_required ? <Badge tone="ready">judge</Badge> : null}
              {cockpit.latest_observation_feedback.failure_category ? (
                <Badge tone="warn">{cockpit.latest_observation_feedback.failure_category}</Badge>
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
            <span>{compact(cockpit.latest_observation_feedback.node_id || "node", 30)}</span>
            <span>{compact(cockpit.latest_observation_feedback.task_id || focus.task_id, 28)}</span>
            <span>{cockpit.latest_observation_feedback.evidence_refs.length} evidence</span>
            <span>{cockpit.latest_observation_feedback.tool_result_resource_refs.length} resource ref</span>
          </div>
        </div>
      ) : null}
      <div className="callout subtle">
        <div className="worker-report-head">
          <strong>{L("上下文连接", "Context connectors")}</strong>
          <div className="summary-strip">
            <Badge tone={cockpit.context_connectors.operator_intake_plan_id ? "ok" : "neutral"}>
              入口 {cockpit.context_connectors.operator_intake_plan_id ? "已加载" : "无"}
            </Badge>
            <Badge tone={cockpit.context_connectors.context_overflow_state === "ok" ? "ok" : "warn"}>
              ctx {cockpit.context_connectors.context_overflow_state || "unknown"}
            </Badge>
            <Badge tone={cockpit.context_connectors.context_cache_enabled ? "ok" : "neutral"}>
              cache {cockpit.context_connectors.context_cache_enabled ? "on" : "off"}
            </Badge>
          </div>
        </div>
        <p className="muted">
          {L("模型路由", "Model route")} {compact(cockpit.context_connectors.model_route || cockpit.session.model_route || "default", 80)} · Knowledge{" "}
          {cockpit.context_connectors.knowledge_default || "default"} / 联网{" "}
          {cockpit.context_connectors.online_search_default || "operator"} / Skills{" "}
          {cockpit.context_connectors.skill_loading_default || "recommend"}
        </p>
        {cockpit.context_connectors.operator_goal ? (
          <p className="muted">{L("目标：", "Goal: ")}{compact(cockpit.context_connectors.operator_goal, 220)}</p>
        ) : null}
        <div className="summary-strip">
          <span>{cockpit.context_connectors.active_knowledge_source_count} active knowledge</span>
          <span>{cockpit.context_connectors.approved_skill_count} approved skill</span>
          <span>{cockpit.context_connectors.retrieved_knowledge_ref_count} retrieved ref</span>
          <span>{cockpit.context_connectors.loaded_skill_ref_count} loaded skill ref</span>
        </div>
        {cockpit.navigation_targets.length ? (
          <div className="summary-strip">
            {cockpit.navigation_targets.slice(0, 8).map((target) => (
              <button
                key={target.target_id}
                className="mini"
                disabled={!target.enabled}
                title={target.reason}
                onClick={() => {
                  setSelectedRuntimeTaskId(focus.task_id);
                  focusRuntimeTask(focus);
                  onOpenWorkspace(workspaceForNavigationPanel(target.panel));
                  setNotice(`${target.label}: ${target.endpoint}`);
                }}
              >
                {target.label}
              </button>
            ))}
          </div>
        ) : null}
      </div>
      {cockpit.latest_tool_loop ? (
        <p className="muted">
          {L("最新 turn：", "Latest turn: ")}{compact(cockpit.latest_tool_loop.summary || cockpit.latest_tool_loop.chosen_action, 220)}
          {cockpit.latest_tool_loop.reflection_required ? " · reflection" : ""}
          {cockpit.latest_tool_loop.judge_required ? " · judge" : ""}
        </p>
      ) : (
        <p className="muted">{L("还没有工具循环 turn。先加载 envelope，再让 worker 产出第一条 Observation。", "No tool-loop turn yet. Load the envelope first, then let the worker produce the first Observation.")}</p>
      )}
      {cockpit.warnings.length ? (
        <ul className="compact-list">
          {cockpit.warnings.slice(0, 4).map((warning) => (
            <li key={warning}>
              <Badge tone="warn">{L("提示", "Hint")}</Badge> {compact(warning, 180)}
            </li>
          ))}
        </ul>
      ) : null}
      {cockpit.actions.length ? (
        <ul className="compact-list">
          {cockpit.actions.slice(0, 3).map((action) => (
            <li key={action.action_id}>
              <Badge tone={actionStatusTone(action.status)}>{action.status}</Badge> <strong>{compact(action.title, 80)}</strong>
              <br />
              <span className="muted">{compact(action.operator_action, 180)}</span>
            </li>
          ))}
        </ul>
      ) : null}
      <div className="button-row">
        <button className="primary" onClick={() => runAction(() => loadSelectedRuntimeSessionCockpit(), L("刷新 Cockpit 失败", "Refresh cockpit failed"))}>
          {L("刷新 Cockpit", "Refresh cockpit")}
        </button>
        <button
          onClick={() => {
            setSelectedRuntimeTaskId(focus.task_id);
            focusRuntimeTask(focus);
          }}
        >
          {L("选择焦点任务", "Select focus task")}
        </button>
        <button
          disabled={!operations.has("load_agent_envelope")}
          onClick={() => runAction(() => loadRuntimeTaskExecutionEnvelope(focus.task_id), L("加载 Agent execution envelope 失败", "Load Agent execution envelope failed"))}
        >
          {L("加载 envelope + loop", "Load envelope + loop")}
        </button>
        <button disabled={!operations.has("pause_session")} onClick={() => runAction(() => controlSelectedRuntimeSession("pause"), L("暂停会话失败", "Pause session failed"))}>
          {L("暂停", "Pause")}
        </button>
        <button
          className={operations.has("continue_session") ? "primary" : ""}
          disabled={!operations.has("continue_session")}
          onClick={() => runAction(() => controlSelectedRuntimeSession("continue"), L("继续会话失败", "Continue session failed"))}
        >
          {L("继续", "Continue")}
        </button>
        <button
          disabled={!operations.has("fork_session")}
          onClick={() => runAction(() => controlSelectedRuntimeSession("fork", focus.task_id), L("分叉会话失败", "Fork session failed"))}
        >
          {L("从这里分叉", "Fork here")}
        </button>
        <button disabled={!operations.has("tick_worker_pool")} onClick={() => runAction(tickRuntimeWorkerPool, L("Worker pool tick 失败", "Worker pool tick failed"))}>
          Tick pool
        </button>
        <button
          onClick={() => {
            setSelectedRuntimeTaskId(focus.task_id);
            focusRuntimeTask(focus);
            onOpenWorkspace(cockpit.actions.length ? "runtime" : "reports");
          }}
        >
          {cockpit.actions.length
            ? L("打开动作队列", "Open action queue")
            : L("打开证据与报告", "Open evidence & report")}
        </button>
      </div>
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
