import type { ReactNode } from "react";

import { Badge, Empty, Panel } from "./ui";
import { useI18n } from "../i18n";
import { actionStatusTone, compact, runtimeTaskTone } from "../ui-format";
import type {
  AgentActionCandidate,
  AgentEvent,
  AgentRuntimeSession,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeSnapshot,
  AgentRuntimeTask,
  AgentToolLoopHistoryResponse,
  AgentToolLoopTurnRecord,
  OperatorIntakeHistoryResponse,
  OperatorIntakePlan,
} from "../types";

type RuntimeSessionControl = "pause" | "continue" | "fork";

type ConversationTurnView = {
  id: string;
  role: "operator" | "agent" | "system" | "tool" | "gate";
  title: string;
  body: string;
  time?: string | null;
  tone?: string;
  tags?: string[];
  command?: string | null;
  refs?: string[];
  details?: ReactNode;
};

export function AgentConversationConsole({
  promptValue,
  onPromptChange,
  onPlan,
  onCommit,
  onUseExample,
  canCommit,
  busy,
  notice,
  currentEngagementId,
  plan,
  history,
  runtime,
  selectedRuntimeTask,
  selectedRuntimeSession,
  cockpit,
  toolLoop,
  actions,
  events,
  advancedSlot,
  debugSlot,
  onOpenWorkspace,
  onRefresh,
  onLoadCockpit,
  onLoadEnvelope,
  onPause,
  onContinue,
  onFork,
  onTick,
}: {
  promptValue: string;
  onPromptChange: (value: string) => void;
  onPlan: () => void;
  onCommit: () => void;
  onUseExample: () => void;
  canCommit: boolean;
  busy: boolean;
  notice: string;
  currentEngagementId: string;
  plan: OperatorIntakePlan | null;
  history: OperatorIntakeHistoryResponse | null;
  runtime: AgentRuntimeSnapshot | null;
  selectedRuntimeTask: AgentRuntimeTask | null;
  selectedRuntimeSession: AgentRuntimeSession | null;
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  toolLoop: AgentToolLoopHistoryResponse | null;
  actions: AgentActionCandidate[];
  events: AgentEvent[];
  advancedSlot?: ReactNode;
  debugSlot?: ReactNode;
  onOpenWorkspace: (workspace: string) => void;
  onRefresh: () => void;
  onLoadCockpit: () => void;
  onLoadEnvelope: (taskId?: string) => void;
  onPause: () => void;
  onContinue: () => void;
  onFork: (taskId?: string) => void;
  onTick: () => void;
}) {
  const { locale } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
  const pendingActions = actions.filter((action) => !["completed", "rejected", "superseded"].includes(action.status));
  const latestTurn = cockpit?.latest_tool_loop || toolLoop?.latest_turn || toolLoop?.turns.at(-1) || null;
  const focusTask = cockpit?.focus_task.task || selectedRuntimeTask || null;
  const hasLiveConversation =
    Boolean(plan) ||
    Boolean(history?.conversation_tail.length) ||
    Boolean(cockpit) ||
    Boolean(toolLoop?.turns.length) ||
    pendingActions.length > 0;
  const demo = buildDemoTurns(L);
  const turns = buildConversationTurns({
    L,
    plan,
    history,
    cockpit,
    toolLoop,
    promptValue,
    actions: pendingActions,
  });
  const visibleTurns = hasLiveConversation ? turns : turns.length ? [...turns, ...demo.slice(1)] : demo;
  const operations = new Set(
    cockpit?.available_operations.filter((operation) => operation.enabled).map((operation) => operation.operation_id) || [],
  );

  return (
    <Panel title={L("Agent 工作台", "Agent Workspace")} eyebrow={L("对话式控制台", "Conversation Console")} span="span-12">
      <div className="agent-product-console">
        <section className="agent-chat-pane" aria-label={L("Agent 对话", "Agent conversation")}>
          <div className="agent-chat-toolbar">
            <div>
              <p className="eyebrow">{L("自然语言入口", "Natural-language entry")}</p>
              <h3>{L("告诉 NetSec Agent 要测试什么", "Tell NetSec Agent what to test")}</h3>
            </div>
            <div className="agent-console-tabs" aria-label={L("快捷视图", "Quick views")}>
              <button type="button" className="active" onClick={() => onOpenWorkspace("cockpit")}>
                {L("对话", "Chat")}
              </button>
              <button type="button" onClick={() => onOpenWorkspace("runtime")}>
                {L("任务", "Tasks")}
              </button>
              <button type="button" onClick={() => onOpenWorkspace("knowledge")}>
                Knowledge
              </button>
              <button type="button" onClick={() => onOpenWorkspace("reports")}>
                {L("报告", "Report")}
              </button>
            </div>
          </div>

          <div className="agent-composer-card">
            <textarea
              className="agent-composer-input"
              value={promptValue}
              onChange={(event) => onPromptChange(event.target.value)}
              placeholder={L(
                "例如：对 example.com 做授权外部入口测试；或测试 10.10.10.5:8080；或从 192.168.1.0/24 发现 Web 攻击面。",
                "e.g. assess example.com as an authorized external entry; test 10.10.10.5:8080; or discover Web attack surface from 192.168.1.0/24.",
              )}
            />
            <div className="agent-composer-footer">
              <div className="agent-composer-hints">
                <Badge tone={plan ? "ok" : "neutral"}>{plan ? L("已规划", "planned") : L("等待规划", "draft")}</Badge>
                <span>{compact(notice || L("输入授权目标后先让 Agent 生成可审查方案。", "Describe an authorized target and ask the Agent to plan first."), 120)}</span>
              </div>
              <div className="button-row agent-composer-actions">
                <button className="primary" type="button" disabled={busy} onClick={onPlan}>
                  {busy ? L("处理中", "Working") : L("让 Agent 规划", "Plan")}
                </button>
                <button type="button" disabled={!canCommit || busy} onClick={onCommit}>
                  {L("确认并创建任务", "Confirm engagement")}
                </button>
                <button type="button" onClick={onUseExample}>
                  {L("URL 示例", "URL example")}
                </button>
              </div>
            </div>
          </div>

          <div className="agent-thread" aria-live="polite">
            {!hasLiveConversation ? (
              <div className="demo-banner">
                <Badge tone="neutral">{L("示例预览", "Demo preview")}</Badge>
                <span>
                  {L(
                    "当前还没有真实任务事件，下面用产品预览展示未来真实执行流的呈现方式。",
                    "No live task events yet; this preview shows how the real execution stream will look.",
                  )}
                </span>
              </div>
            ) : null}
            {visibleTurns.map((turn) => (
              <ConversationBubble key={turn.id} turn={turn} L={L} />
            ))}
          </div>
        </section>

        <aside className="agent-inspector-pane" aria-label={L("运行检查器", "Runtime inspector")}>
          <section className="inspector-card active-session-card">
            <div className="inspector-head">
              <div>
                <p className="eyebrow">{L("当前会话", "Current session")}</p>
                <h3>{selectedRuntimeSession ? compact(selectedRuntimeSession.session_id, 24) : L("未选择任务", "No task selected")}</h3>
              </div>
              <Badge tone={selectedRuntimeSession ? runtimeTaskTone(selectedRuntimeSession.status) : "neutral"}>
                {selectedRuntimeSession?.status || L("待创建", "new")}
              </Badge>
            </div>
            <div className="inspector-metrics">
              <span>
                <strong>{runtime?.tasks.length || 0}</strong>
                {L("任务", "tasks")}
              </span>
              <span>
                <strong>{runtime?.sessions.length || 0}</strong>
                {L("会话", "sessions")}
              </span>
              <span>
                <strong>{cockpit?.evidence_count || focusTask?.evidence_refs.length || 0}</strong>
                Evidence
              </span>
            </div>
            <p className="muted">
              {compact(
                cockpit?.next_action ||
                  focusTask?.next_action ||
                  L("从自然语言入口创建任务，或在 Runtime 工作区选择已有会话继续。", "Create a task from the composer, or select a session in Runtime to continue."),
                170,
              )}
            </p>
            <div className="button-row inspector-actions">
              <button type="button" onClick={onRefresh}>
                {L("刷新", "Refresh")}
              </button>
              <button type="button" disabled={!selectedRuntimeSession} onClick={onLoadCockpit}>
                {L("载入会话", "Load session")}
              </button>
              <button
                type="button"
                disabled={!focusTask || (operations.size > 0 && !operations.has("load_agent_envelope"))}
                onClick={() => onLoadEnvelope(focusTask?.task_id)}
              >
                Envelope
              </button>
            </div>
          </section>

          <section className="inspector-card">
            <div className="inspector-head">
              <div>
                <p className="eyebrow">Human-in-the-loop</p>
                <h3>{L("等待用户处理", "Operator queue")}</h3>
              </div>
              <Badge tone={pendingActions.length ? "warn" : plan?.confirmation_cards.length ? "warn" : "ok"}>
                {pendingActions.length || plan?.confirmation_cards.length || 0}
              </Badge>
            </div>
            {plan?.confirmation_cards.length ? (
              <div className="gate-list">
                {plan.confirmation_cards.slice(0, 3).map((card) => (
                  <div className="gate-card" key={card.card_id}>
                    <strong>{card.title}</strong>
                    <p>{compact(card.summary, 130)}</p>
                    <small>{card.options.join(" / ")}</small>
                  </div>
                ))}
              </div>
            ) : pendingActions.length ? (
              <div className="gate-list">
                {pendingActions.slice(0, 3).map((action) => (
                  <div className="gate-card" key={action.action_id}>
                    <strong>{compact(action.title, 80)}</strong>
                    <p>{compact(action.operator_action, 130)}</p>
                    <small>{action.risk} / {action.status}</small>
                  </div>
                ))}
              </div>
            ) : (
              <Empty>{L("当前没有等待确认的操作。", "No pending operator decision.")}</Empty>
            )}
          </section>

          <section className="inspector-card">
            <div className="inspector-head">
              <div>
                <p className="eyebrow">Tool Runtime</p>
                <h3>{L("工具与观测", "Tools & observations")}</h3>
              </div>
              <Badge tone={latestTurn ? runtimeTaskTone(latestTurn.status) : "neutral"}>
                {latestTurn ? `turn ${latestTurn.turn_index}` : "idle"}
              </Badge>
            </div>
            {latestTurn ? (
              <div className="tool-mini-list">
                {latestTurn.tool_calls.slice(0, 4).map((call, index) => (
                  <p key={`${latestTurn.turn_id}-${index}`}>
                    <strong>{compact(toolName(call), 36)}</strong>
                    <span>{compact(toolCommand(call) || String(call.status || call.call_id || "pending"), 90)}</span>
                  </p>
                ))}
                {!latestTurn.tool_calls.length ? <Empty>{L("该 turn 没有工具调用。", "No tool call in this turn.")}</Empty> : null}
                {latestTurn.tool_result_envelope_refs.length ? (
                  <p className="muted">
                    {L("结果引用：", "Result refs: ")}
                    {latestTurn.tool_result_envelope_refs.slice(0, 3).map((ref) => compact(ref, 24)).join(", ")}
                  </p>
                ) : null}
              </div>
            ) : (
              <Empty>{L("还没有真实工具循环。", "No live tool loop yet.")}</Empty>
            )}
          </section>

          <section className="inspector-card">
            <div className="inspector-head">
              <div>
                <p className="eyebrow">Knowledge / Skills</p>
                <h3>{L("上下文连接", "Context links")}</h3>
              </div>
              <Badge tone={cockpit?.context_connectors.context_cache_enabled ? "ok" : "neutral"}>
                cache {cockpit?.context_connectors.context_cache_enabled ? "on" : "off"}
              </Badge>
            </div>
            <div className="summary-strip inspector-summary">
              <span>{cockpit?.context_connectors.active_knowledge_source_count || 0} Knowledge</span>
              <span>{cockpit?.context_connectors.approved_skill_count || 0} Skills</span>
              <span>{cockpit?.context_connectors.retrieved_knowledge_ref_count || 0} refs</span>
            </div>
            <div className="button-row inspector-actions">
              <button type="button" onClick={() => onOpenWorkspace("knowledge")}>
                Knowledge
              </button>
              <button type="button" onClick={() => onOpenWorkspace("skills")}>
                Skills
              </button>
              <button type="button" onClick={() => onOpenWorkspace("reports")}>
                Evidence
              </button>
            </div>
          </section>

          <section className="inspector-card">
            <div className="inspector-head">
              <div>
                <p className="eyebrow">{L("会话控制", "Session control")}</p>
                <h3>{L("暂停、继续、分叉", "Pause, continue, fork")}</h3>
              </div>
              <Badge tone={cockpit?.worker_pool.desired_state === "running" ? "ok" : "warn"}>
                {cockpit?.worker_pool.desired_state || "manual"}
              </Badge>
            </div>
            <div className="button-row inspector-actions">
              <button type="button" disabled={!selectedRuntimeSession || (operations.size > 0 && !operations.has("pause_session"))} onClick={onPause}>
                {L("暂停", "Pause")}
              </button>
              <button
                className={operations.has("continue_session") ? "primary" : ""}
                type="button"
                disabled={!selectedRuntimeSession || (operations.size > 0 && !operations.has("continue_session"))}
                onClick={onContinue}
              >
                {L("继续", "Continue")}
              </button>
              <button type="button" disabled={!selectedRuntimeSession || (operations.size > 0 && !operations.has("fork_session"))} onClick={() => onFork(focusTask?.task_id)}>
                {L("分叉", "Fork")}
              </button>
              <button type="button" disabled={operations.size > 0 && !operations.has("tick_worker_pool")} onClick={onTick}>
                Tick
              </button>
            </div>
          </section>

          {advancedSlot}
          {debugSlot}
          {currentEngagementId ? (
            <section className="inspector-card compact-audit">
              <div className="inspector-head">
                <div>
                  <p className="eyebrow">{L("审计", "Audit")}</p>
                  <h3>{L("最近事件", "Recent events")}</h3>
                </div>
                <Badge tone="neutral">{events.length}</Badge>
              </div>
              {events.slice(-4).map((event) => (
                <p key={event.event_id}>
                  <strong>{event.event_type}</strong>
                  <span>{event.actor} / {compact(event.event_id, 20)}</span>
                </p>
              ))}
            </section>
          ) : null}
        </aside>
      </div>
    </Panel>
  );
}

function ConversationBubble({ turn, L }: { turn: ConversationTurnView; L: (zh: string, en: string) => string }) {
  return (
    <article className={`conversation-bubble ${turn.role}`}>
      <div className="bubble-avatar">{avatarLabel(turn.role)}</div>
      <div className="bubble-content">
        <div className="bubble-head">
          <strong>{turn.title}</strong>
          <div className="summary-strip bubble-tags">
            {turn.tone ? <Badge tone={turn.tone}>{turn.role === "gate" ? L("等待确认", "waiting") : turn.tone}</Badge> : null}
            {turn.tags?.slice(0, 5).map((tag) => (
              <span key={tag}>{tag}</span>
            ))}
            {turn.time ? <small>{formatTime(turn.time)}</small> : null}
          </div>
        </div>
        <MarkdownLite text={turn.body} />
        {turn.command ? <pre className="command-card">{turn.command}</pre> : null}
        {turn.refs?.length ? (
          <div className="reference-row">
            {turn.refs.slice(0, 6).map((ref) => (
              <Badge key={ref} tone="neutral">
                {compact(ref, 28)}
              </Badge>
            ))}
          </div>
        ) : null}
        {turn.details}
      </div>
    </article>
  );
}

function MarkdownLite({ text }: { text: string }) {
  if (!text.trim()) return null;
  const parts = text.split(/```/g);
  return (
    <div className="markdown-lite">
      {parts.map((part, index) =>
        index % 2 ? (
          <pre key={`code-${index}`} className="command-card">
            {part.trim()}
          </pre>
        ) : (
          part
            .split(/\n{2,}/g)
            .filter(Boolean)
            .map((paragraph, paragraphIndex) => <p key={`p-${index}-${paragraphIndex}`}>{paragraph.trim()}</p>)
        ),
      )}
    </div>
  );
}

function buildConversationTurns({
  L,
  plan,
  history,
  cockpit,
  toolLoop,
  promptValue,
  actions,
}: {
  L: (zh: string, en: string) => string;
  plan: OperatorIntakePlan | null;
  history: OperatorIntakeHistoryResponse | null;
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  toolLoop: AgentToolLoopHistoryResponse | null;
  promptValue: string;
  actions: AgentActionCandidate[];
}): ConversationTurnView[] {
  const turns: ConversationTurnView[] = [];

  if (history?.conversation_tail.length) {
    history.conversation_tail.slice(-8).forEach((item) => {
      turns.push({
        id: item.turn_id,
        role: item.role,
        title: roleTitle(item.role, L),
        body: item.summary,
        time: item.created_at,
        tags: [item.event_type, item.actor].filter(Boolean),
        refs: [item.plan_id, item.run_id, item.payload_ref].filter(Boolean) as string[],
      });
    });
  } else if (plan || promptValue.trim()) {
    turns.push({
      id: "operator-current-prompt",
      role: "operator",
      title: L("你", "You"),
      body: promptValue.trim() || L("已通过表单配置任务参数。", "The task is configured through the form."),
      tags: [L("授权输入", "authorized input")],
    });
  }

  if (plan) {
    turns.push({
      id: `plan-${plan.plan_id}`,
      role: "agent",
      title: L("Agent 规划摘要", "Agent planning summary"),
      tone: plan.blockers.length ? "warn" : "ok",
      body:
        `${plan.normalized_goal}\n\n` +
        `${L("推荐起点", "Recommended start")}: ${plan.start_phase}\n` +
        `${L("意图识别", "Intent")}: ${plan.inferred_intent}\n` +
        `${L("决策方式", "Decision backend")}: ${plan.intake_route.decision_envelope.decision_backend} / ` +
        `${L("决策方", "owner")}: ${plan.intake_route.decision_envelope.decision_owner}`,
      tags: [
        `${L("目标", "targets")} ${plan.targets.length}`,
        `${L("置信度", "confidence")} ${plan.intake_route.routing_confidence.toFixed(2)}`,
        plan.runtime_config.selected_entry_role,
        `${plan.runtime_config.knowledge_default} Knowledge`,
        `${plan.runtime_config.skill_loading_default} Skills`,
      ],
      refs: [plan.plan_id, plan.message_hash].filter(Boolean),
      details: (
        <div className="inline-card-grid">
          {plan.targets.slice(0, 4).map((target) => (
            <div className="mini-target-card" key={`${target.target_type}-${target.value}-${target.port || ""}`}>
              <strong>{target.target_type}</strong>
              <span>{target.value}{target.port ? `:${target.port}` : ""}</span>
              <small>{target.reason}</small>
            </div>
          ))}
        </div>
      ),
    });

    if (plan.confirmation_cards.length) {
      turns.push({
        id: `gate-${plan.plan_id}`,
        role: "gate",
        title: L("等待用户确认", "Waiting for operator confirmation"),
        tone: "warn",
        body: L(
          "Agent 已生成起点方案。请检查 Scope、模型、Knowledge/Skills 和执行配额；确认后才会创建任务并进入对应阶段。",
          "The Agent has prepared a starting plan. Review scope, model, Knowledge/Skills and quotas before creating the engagement.",
        ),
        tags: plan.confirmation_cards.slice(0, 4).map((card) => card.title),
        details: (
          <div className="gate-list embedded">
            {plan.confirmation_cards.slice(0, 4).map((card) => (
              <div className="gate-card" key={card.card_id}>
                <strong>{card.title}</strong>
                <p>{card.summary}</p>
                <small>{card.options.join(" / ")}</small>
              </div>
            ))}
          </div>
        ),
      });
    }

    if (plan.next_actions.length || plan.warnings.length || plan.blockers.length) {
      turns.push({
        id: `next-${plan.plan_id}`,
        role: "system",
        title: L("平台控制面建议", "Control-plane next actions"),
        tone: plan.blockers.length ? "warn" : "neutral",
        body: [...plan.next_actions, ...plan.warnings.map((warning) => `${L("提醒", "Warning")}: ${warning}`), ...plan.blockers.map((blocker) => `${L("阻塞", "Blocker")}: ${blocker}`)]
          .map((item) => `- ${item}`)
          .join("\n"),
        tags: plan.intake_route.decision_envelope.allowed_decision_space.slice(0, 4),
      });
    }
  }

  if (cockpit) {
    const focus = cockpit.focus_task.task;
    turns.push({
      id: `session-${cockpit.session.session_id}-${focus.task_id}`,
      role: "agent",
      title: L("运行会话已载入", "Runtime session loaded"),
      tone: runtimeTaskTone(focus.status),
      body:
        `${focus.title}\n\n` +
        `${L("当前阶段", "Phase")}: ${focus.phase}\n` +
        `${L("下一步", "Next")}: ${cockpit.next_action || focus.next_action || "-"}\n` +
        `${L("上下文", "Context")}: ${cockpit.context_connectors.context_overflow_state || "unknown"} / cache ${cockpit.context_connectors.context_cache_enabled ? "on" : "off"}`,
      tags: [focus.worker_kind, focus.agent_role, focus.status, `events ${cockpit.event_count}`],
      refs: [cockpit.session.session_id, focus.task_id, ...focus.evidence_refs.slice(0, 4)],
    });
  }

  const toolTurns = toolLoop?.turns || (cockpit?.latest_tool_loop ? [cockpit.latest_tool_loop] : []);
  toolTurns.slice(-6).forEach((turn) => {
    turns.push(toolTurnToView(turn, L));
  });

  actions.slice(0, 3).forEach((action) => {
    turns.push({
      id: `action-${action.action_id}`,
      role: "gate",
      title: action.title || L("需要人工决策", "Operator decision required"),
      tone: action.risk === "high" ? "danger" : "warn",
      body: action.operator_action || action.agent_instruction || action.action_type,
      tags: [action.status, action.risk, action.agent_role].filter(Boolean),
      refs: [action.action_id, action.source_run_id, action.source_plan_id].filter(Boolean) as string[],
    });
  });

  return turns;
}

function toolTurnToView(turn: AgentToolLoopTurnRecord, L: (zh: string, en: string) => string): ConversationTurnView {
  const primaryTool = turn.tool_calls[0] || {};
  const command = toolCommand(primaryTool);
  return {
    id: turn.turn_id,
    role: "tool",
    title: `${L("工具循环", "Tool loop")} ${turn.turn_index}`,
    tone: runtimeTaskTone(turn.status),
    body:
      `${turn.summary || turn.thought_summary || turn.chosen_action || L("工具循环已记录。", "Tool loop recorded.")}\n\n` +
      (turn.next_action ? `${L("下一步", "Next")}: ${turn.next_action}\n` : "") +
      (turn.reflection_required ? `${L("需要反思修复", "Reflection required")}\n` : "") +
      (turn.judge_required ? `${L("需要证据裁判", "Evidence judge required")}\n` : ""),
    command,
    time: turn.created_at,
    tags: [
      `${turn.tool_calls.length} tools`,
      `${turn.tool_result_envelope_refs.length} envelopes`,
      `${turn.evidence_ref_ids.length} evidence`,
      turn.failure_attribution?.category ? String(turn.failure_attribution.category) : "",
    ].filter(Boolean),
    refs: [...turn.tool_result_envelope_refs.slice(0, 4), ...turn.evidence_ref_ids.slice(0, 4)],
    details: turn.tool_calls.length ? (
      <div className="tool-call-strip">
        {turn.tool_calls.slice(0, 5).map((call, index) => (
          <span key={`${turn.turn_id}-tool-${index}`}>
            {compact(toolName(call), 32)}
          </span>
        ))}
      </div>
    ) : null,
  };
}

function buildDemoTurns(L: (zh: string, en: string) => string): ConversationTurnView[] {
  return [
    {
      id: "demo-operator",
      role: "operator",
      title: L("你", "You"),
      body: L(
        "请对 example.com 做授权外部入口测试，先做子域名和 Web/API 攻击面识别，再由我确认目标后进入 Host 深测。",
        "Assess example.com as an authorized external entry. Start with subdomain and Web/API attack-surface intelligence, then let me confirm targets before Host deep testing.",
      ),
      tags: [L("自然语言目标", "natural-language target")],
    },
    {
      id: "demo-agent-plan",
      role: "agent",
      title: L("Agent 规划摘要", "Agent planning summary"),
      tone: "ok",
      body: L(
        "我会从 Stage 1 Web Asset Intelligence 开始：被动发现子域与证书关系，归一化资产，判断 CDN/WAF/第三方边界，再生成需要你确认的 Scope 与探测配额。",
        "I will start from Stage 1 Web Asset Intelligence: passive discovery, certificate and DNS relations, asset normalization, CDN/WAF/third-party boundary review, then produce scope and quota cards for operator confirmation.",
      ),
      tags: ["Stage 1", "Knowledge on", "Skills auto"],
    },
    {
      id: "demo-gate",
      role: "gate",
      title: L("等待用户确认", "Waiting for operator confirmation"),
      tone: "warn",
      body: L(
        "确认 root domain、允许范围、主动探测配额和是否加载 Web/API 相关 Skills。确认前不会对目标侧执行主动工具。",
        "Confirm root domain, allowed scope, active probe quotas and whether to load Web/API Skills. Target-facing tools wait for confirmation.",
      ),
      tags: ["Scope", "Quota", "Skills"],
    },
    {
      id: "demo-tool",
      role: "tool",
      title: L("工具调用预览", "Tool call preview"),
      tone: "neutral",
      body: L(
        "确认后，Agent 会把工具输出压缩成 ObservationEnvelope：保留摘要、关键事实、证据引用、失败归因和按需读取入口，避免长日志直接污染上下文。",
        "After confirmation, the Agent compresses tool output into ObservationEnvelope: summary, key facts, evidence refs, failure attribution and lazy resource loaders instead of flooding the context with raw logs.",
      ),
      command: "httpx -l approved_hosts.txt -json -tech-detect -title -status-code -follow-redirects",
      tags: ["httpx", "ObservationEnvelope", "Evidence refs"],
      refs: ["artifact://demo/httpx.jsonl", "evidence://demo/web-surface"],
    },
  ];
}

function roleTitle(role: ConversationTurnView["role"], L: (zh: string, en: string) => string): string {
  if (role === "operator") return L("你", "You");
  if (role === "tool") return L("工具", "Tool");
  if (role === "gate") return L("人工确认", "Operator gate");
  if (role === "system") return L("系统", "System");
  return "Agent";
}

function avatarLabel(role: ConversationTurnView["role"]): string {
  if (role === "operator") return "U";
  if (role === "tool") return "T";
  if (role === "gate") return "!";
  if (role === "system") return "S";
  return "A";
}

function formatTime(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

function toolName(call: Record<string, unknown>): string {
  return String(call.tool_id || call.name || call.tool_name || call.call_id || "tool");
}

function toolCommand(call: Record<string, unknown>): string {
  const command = call.command || call.cmd || call.shell_command;
  if (typeof command === "string") return command;
  const args = call.args || call.arguments || call.input;
  if (Array.isArray(args)) return args.map((item) => String(item)).join(" ");
  if (args && typeof args === "object") {
    const record = args as Record<string, unknown>;
    const nestedCommand = record.command || record.cmd || record.shell_command;
    if (typeof nestedCommand === "string") return nestedCommand;
    const argv = record.argv;
    if (Array.isArray(argv)) return argv.map((item) => String(item)).join(" ");
  }
  return "";
}
