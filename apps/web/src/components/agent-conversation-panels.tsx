import type { ReactNode } from "react";
import { Bubble } from "@ant-design/x";
import { Button, Space } from "antd";

import { Badge, Empty } from "./ui";
import { AdvancedSection } from "./product-workspace";
import {
  actionRiskLabel,
  actorLabel,
  avatarLabel,
  cleanText,
  confirmationSummary,
  confirmationTitle,
  eventTypeLabel,
  formatTime,
  journeyStageIndex,
  nextActionLabel,
  operationLabel,
  phaseLabel,
  statusLabel,
  targetTypeLabel,
  toneLabel,
  toolCommand,
  toolName,
  type ConversationTurnView,
} from "./agent-conversation-utils";
import { actionStatusTone, compact, runtimeTaskTone } from "../ui-format";
import type {
  AgentActionCandidate,
  AgentEvent,
  AgentRuntimeSession,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeSnapshot,
  AgentRuntimeTask,
  OperatorIntakePlan,
} from "../types";

type RuntimeSessionControl = "pause" | "continue" | "fork";

export function NextStepCard({
  L,
  modelConfigured,
  hasPrompt,
  hasPlan,
  taskCreated,
  pendingCount,
  selectedRuntimeSession,
  onOpenWorkspace,
  onPlan,
  onCommit,
  onContinue,
  canCommit,
  busy,
}: {
  L: (zh: string, en: string) => string;
  modelConfigured: boolean;
  hasPrompt: boolean;
  hasPlan: boolean;
  taskCreated: boolean;
  pendingCount: number;
  selectedRuntimeSession: AgentRuntimeSession | null;
  onOpenWorkspace: (workspace: string) => void;
  onPlan: () => void;
  onCommit: () => void;
  onContinue: () => void;
  canCommit: boolean;
  busy: boolean;
}) {
  if (!modelConfigured) {
    return (
      <section className="inspector-card next-step-card warn">
        <div className="inspector-head">
          <div>
            <p className="eyebrow">{L("下一步", "Next step")}</p>
            <h3>{L("先配置模型", "Configure the model")}</h3>
          </div>
          <Badge tone="warn">{L("必需", "Required")}</Badge>
        </div>
        <p className="muted">{L("默认模型会被 Supervisor 和各业务 Agent 继承。配置后即可开始规划任务。", "The default model is inherited by the Supervisor and business Agents. Configure it before planning.")}</p>
        <Button type="primary" onClick={() => onOpenWorkspace("settings")}>
          {L("打开模型设置", "Open model settings")}
        </Button>
      </section>
    );
  }

  if (!hasPlan && !taskCreated) {
    return (
      <section className="inspector-card next-step-card">
        <div className="inspector-head">
          <div>
            <p className="eyebrow">{L("下一步", "Next step")}</p>
            <h3>{hasPrompt ? L("让 Agent 先规划", "Let the Agent plan") : L("输入授权目标", "Enter an authorized target")}</h3>
          </div>
          <Badge tone="neutral">{L("准备", "Ready")}</Badge>
        </div>
        <p className="muted">
          {hasPrompt
            ? L("规划只会生成可审查方案，不会自动运行目标侧工具。", "Planning produces a reviewable proposal and does not run target-facing tools.")
            : L("可以输入域名、URL、CIDR、IP 或 host:port。", "You can enter a domain, URL, CIDR, IP or host:port.")}
        </p>
        <Button type={hasPrompt ? "primary" : "default"} disabled={!hasPrompt || busy} onClick={onPlan}>
          {L("规划任务", "Plan task")}
        </Button>
      </section>
    );
  }

  if (hasPlan && !taskCreated) {
    return (
      <section className="inspector-card next-step-card active">
        <div className="inspector-head">
          <div>
            <p className="eyebrow">{L("下一步", "Next step")}</p>
            <h3>{L("确认创建任务", "Confirm the task")}</h3>
          </div>
          <Badge tone={canCommit ? "ok" : "warn"}>{canCommit ? L("可确认", "Ready") : L("需处理", "Review")}</Badge>
        </div>
        <p className="muted">{L("确认后系统会创建长任务会话，并把阶段状态、证据和人工确认点持续记录。", "After confirmation, the system creates a long-running Agent session with state, evidence and operator gates.")}</p>
        <Button
          type="primary"
          disabled={!canCommit || busy}
          onClick={() => document.getElementById("operator-decision-card")?.scrollIntoView({ behavior: "smooth", block: "center" })}
        >
          {L("查看并确认", "Review and confirm")}
        </Button>
      </section>
    );
  }

  if (pendingCount) {
    return (
      <section className="inspector-card next-step-card warn">
        <div className="inspector-head">
          <div>
            <p className="eyebrow">{L("下一步", "Next step")}</p>
            <h3>{L("处理人工确认", "Review operator gates")}</h3>
          </div>
          <Badge tone="warn">{pendingCount}</Badge>
        </div>
        <p className="muted">{L("Agent 正在等待你的决策。处理后才能继续推进当前路径。", "The Agent is waiting for your decision before it can continue.")}</p>
        <Button type="primary" onClick={() => document.getElementById("operator-decision-card")?.scrollIntoView({ behavior: "smooth", block: "center" })}>
          {L("查看确认项", "View decision")}
        </Button>
      </section>
    );
  }

  return (
    <section className="inspector-card next-step-card">
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{L("下一步", "Next step")}</p>
          <h3>{selectedRuntimeSession ? L("让 Agent 继续", "Continue the Agent") : L("查看任务中心", "Open Task Center")}</h3>
        </div>
        <Badge tone={selectedRuntimeSession ? runtimeTaskTone(selectedRuntimeSession.status) : "neutral"}>
          {selectedRuntimeSession ? statusLabel(selectedRuntimeSession.status, L) : L("任务", "Task")}
        </Badge>
      </div>
      <p className="muted">{L("继续前可查看工具观察、证据反馈和阶段结果；所有执行都会写入审计轨迹。", "Before continuing, review observations, evidence feedback and stage results. Execution is audited.")}</p>
      <Space className="button-row inspector-actions" wrap>
        <Button type="primary" disabled={!selectedRuntimeSession} onClick={onContinue}>
          {L("继续执行", "Continue")}
        </Button>
        <Button onClick={() => onOpenWorkspace("runtime")}>
          {L("任务中心", "Task Center")}
        </Button>
      </Space>
    </section>
  );
}

export function TaskProgressTreeCard({
  L,
  plan,
  runtime,
  cockpit,
  pendingCount,
  evidenceCount,
  onOpenWorkspace,
}: {
  L: (zh: string, en: string) => string;
  plan: OperatorIntakePlan | null;
  runtime: AgentRuntimeSnapshot | null;
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  pendingCount: number;
  evidenceCount: number;
  onOpenWorkspace: (workspace: string) => void;
}) {
  const tasks = runtime?.tasks || [];
  const rootTaskCount = tasks.filter((task) => !task.parent_task_id).length;
  const childTaskCount = Math.max(0, tasks.length - rootTaskCount);
  const focusPhase = cockpit?.focus_task?.task?.phase || runtime?.current_phase || plan?.start_phase || "intake";
  const activeIndex = journeyStageIndex(focusPhase, Boolean(tasks.length || cockpit), Boolean(plan));
  const stages = [
    {
      id: "planning",
      label: L("规划与调度", "Planning"),
      workspace: "cockpit",
      matcher: (task: AgentRuntimeTask) => task.agent_role === "supervisor" || task.worker_kind === "supervisor",
    },
    {
      id: "stage1",
      label: L("资产与 Web", "Assets & Web"),
      workspace: "assets",
      matcher: (task: AgentRuntimeTask) =>
        ["web_asset_intelligence"].includes(task.agent_role) ||
        ["passive_recon", "dns_ownership", "web_surface", "technology_waf", "safe_validation", "host_handoff"].includes(task.worker_kind),
    },
    {
      id: "gate",
      label: L("人工确认", "Operator gate"),
      workspace: "cockpit",
      matcher: (task: AgentRuntimeTask) => task.status === "waiting_user" || task.phase.includes("gate") || task.phase.includes("approval"),
    },
    {
      id: "host",
      label: L("Host 深测", "Host pentest"),
      workspace: "host",
      matcher: (task: AgentRuntimeTask) => task.agent_role === "host_pentest" || task.worker_kind === "host_pentest" || task.phase.includes("host"),
    },
    {
      id: "report",
      label: L("报告与沉淀", "Report & reuse"),
      workspace: "reports",
      matcher: (task: AgentRuntimeTask) =>
        task.phase.includes("report") || task.agent_role === "skill_distiller" || task.agent_role === "knowledge" || task.agent_role === "evidence_judge",
    },
  ].map((stage, index) => {
    const stageTasks = tasks.filter(stage.matcher);
    const waiting = stage.id === "gate" ? pendingCount : stageTasks.filter((task) => task.status === "waiting_user").length;
    const completed = stageTasks.filter((task) => ["completed", "succeeded"].includes(task.status)).length;
    const running = stageTasks.filter((task) => ["active", "running"].includes(task.status)).length;
    const status =
      waiting > 0
        ? L("等待确认", "Needs review")
        : running > 0
          ? L("执行中", "Running")
          : stageTasks.length && completed === stageTasks.length
            ? L("已完成", "Done")
            : index === activeIndex
              ? L("当前阶段", "Current")
              : stageTasks.length
                ? L("已准备", "Ready")
                : L("待开始", "Not started");
    const tone = waiting > 0 ? "warn" : running > 0 ? "ready" : completed && completed === stageTasks.length ? "ok" : index === activeIndex ? "ready" : "neutral";
    return { ...stage, index, count: stageTasks.length, waiting, completed, running, status, tone };
  });

  return (
    <section className="inspector-card task-progress-tree-card">
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{L("全局追踪", "Global trace")}</p>
          <h3>{L("任务进度树", "Task progress tree")}</h3>
        </div>
        <Badge tone={pendingCount ? "warn" : evidenceCount ? "ok" : "neutral"}>
          {pendingCount ? L(`${pendingCount} 个待确认`, `${pendingCount} pending`) : L(`${evidenceCount} 条证据`, `${evidenceCount} evidence`)}
        </Badge>
      </div>
      <div className="task-progress-summary">
        <span>{L(`${rootTaskCount || (tasks.length ? 1 : 0)} 个主任务`, `${rootTaskCount || (tasks.length ? 1 : 0)} task(s)`)}</span>
        <span>{L(`${childTaskCount} 个 Agent 子任务`, `${childTaskCount} agent subtask(s)`)}</span>
      </div>
      <ol className="task-progress-tree">
        {stages.map((stage) => (
          <li key={stage.id} className={`${stage.tone} ${stage.index === activeIndex ? "active" : ""}`}>
            <Button type="text" onClick={() => onOpenWorkspace(stage.workspace)}>
              <span className="progress-dot">{stage.index + 1}</span>
              <span className="progress-main">
                <strong>{stage.label}</strong>
                <small>{stage.status}</small>
              </span>
              <span className="progress-meta">
                {stage.waiting
                  ? L(`${stage.waiting} 待确认`, `${stage.waiting} review`)
                  : stage.count
                    ? L(`${stage.completed}/${stage.count}`, `${stage.completed}/${stage.count}`)
                    : "—"}
              </span>
            </Button>
          </li>
        ))}
      </ol>
    </section>
  );
}

export function AgentJourneyRail({
  L,
  phase,
  taskCreated,
  hasPlan,
  waitingCount,
  onOpenWorkspace,
}: {
  L: (zh: string, en: string) => string;
  phase: string;
  taskCreated: boolean;
  hasPlan: boolean;
  waitingCount: number;
  onOpenWorkspace: (workspace: string) => void;
}) {
  const activeIndex = journeyStageIndex(phase, taskCreated, hasPlan);
  const stages = [
    {
      id: "intake",
      label: L("规划", "Plan"),
      detail: hasPlan ? L("方案已生成", "Proposal ready") : L("等待输入", "Waiting for input"),
      workspace: "cockpit",
    },
    {
      id: "stage1",
      label: L("资产与 Web", "Assets & Web"),
      detail: L("发现与安全候选", "Discovery and candidates"),
      workspace: "assets",
    },
    {
      id: "gate",
      label: L("人工确认", "Operator gate"),
      detail: waitingCount ? L(`${waitingCount} 个确认点`, `${waitingCount} decision(s)`) : L("按需出现", "Appears when needed"),
      workspace: "cockpit",
    },
    {
      id: "host",
      label: L("Host 深测", "Host pentest"),
      detail: L("proof-loop / Command Primitive", "proof-loop / Command Primitive"),
      workspace: "host",
    },
    {
      id: "report",
      label: L("报告与沉淀", "Report & reuse"),
      detail: L("Evidence / Skill / Knowledge", "Evidence / Skill / Knowledge"),
      workspace: "reports",
    },
  ];

  return (
    <div className="agent-journey-rail" aria-label={L("任务推进路径", "Agent journey")}>
      {stages.map((stage, index) => (
        <Button
          type="text"
          key={stage.id}
          className={`${index < activeIndex ? "done" : ""} ${index === activeIndex ? "active" : ""} ${waitingCount && stage.id === "gate" ? "waiting" : ""}`}
          onClick={() => onOpenWorkspace(stage.workspace)}
        >
          <span>{index + 1}</span>
          <strong>{stage.label}</strong>
          <small>{stage.detail}</small>
        </Button>
      ))}
    </div>
  );
}

export function ObservationFeedbackCard({
  feedback,
  L,
}: {
  feedback: NonNullable<AgentRuntimeSessionCockpitResponse["latest_observation_feedback"]>;
  L: (zh: string, en: string) => string;
}) {
  const blockers = feedback.blockers ?? [];
  const repairActions = feedback.repair_actions ?? [];
  const evidenceJudgements = feedback.evidence_judgements ?? [];
  const envelopeRefs = feedback.tool_result_envelope_refs ?? [];
  const staleRefs = feedback.stale_or_superseded_refs ?? [];
  const hasBlockers = blockers.length > 0;
  const needsRepair = hasBlockers || repairActions.length > 0 || feedback.reflection_required;
  return (
    <div className={`observation-feedback-card ${needsRepair ? "blocked" : ""}`}>
      <div>
        <strong>{needsRepair ? L("需要修复", "Needs repair") : L("观察已归纳", "Observation summarized")}</strong>
        <Badge tone={needsRepair ? "warn" : "ok"}>{statusLabel(feedback.status, L)}</Badge>
      </div>
      <p>{compact(cleanText(feedback.summary || feedback.failure_category || "-"), 140)}</p>
      <div className="feedback-signal-strip">
        {feedback.judge_required ? <Badge tone="warn">{L("Evidence Judge", "Evidence Judge")}</Badge> : null}
        {feedback.reflection_required ? <Badge tone="warn">{L("Reflection", "Reflection")}</Badge> : null}
        {envelopeRefs.length ? <Badge tone="neutral">{envelopeRefs.length} ToolResult</Badge> : null}
        {staleRefs.length ? <Badge tone="warn">{staleRefs.length} {L("需刷新", "stale")}</Badge> : null}
        {evidenceJudgements.length ? <Badge tone="neutral">{evidenceJudgements.length} {L("裁判结论", "judgements")}</Badge> : null}
      </div>
      {feedback.next_action ? (
        <small>
          {L("下一步", "Next")}: {compact(cleanText(feedback.next_action), 120)}
        </small>
      ) : null}
      {hasBlockers || repairActions.length ? (
        <div className="summary-strip">
          {blockers.slice(0, 2).map((blocker) => (
            <span key={blocker}>{compact(cleanText(blocker), 34)}</span>
          ))}
          {repairActions.slice(0, 2).map((action) => (
            <span key={action}>{compact(cleanText(action), 34)}</span>
          ))}
        </div>
      ) : null}
      {evidenceJudgements.length ? (
        <div className="feedback-judgement-list">
          {evidenceJudgements.slice(0, 3).map((judgement, index) => (
            <span key={`${feedback.feedback_id}-judge-${index}`}>
              {evidenceJudgementSummary(judgement, L)}
            </span>
          ))}
        </div>
      ) : null}
      {envelopeRefs.length ? (
        <div className="feedback-ref-list">
          {envelopeRefs.slice(0, 4).map((ref) => (
            <code key={ref}>{compact(ref, 32)}</code>
          ))}
        </div>
      ) : null}
    </div>
  );
}

function evidenceJudgementSummary(judgement: Record<string, unknown>, L: (zh: string, en: string) => string): string {
  const level = cleanText(String(judgement.level || judgement.evidence_level || L("证据", "evidence")));
  const status = cleanText(String(judgement.status || L("待判断", "pending")));
  const ref = cleanText(String(judgement.ref || judgement.evidence_ref || ""));
  return compact(`${level} · ${status}${ref ? ` · ${ref}` : ""}`, 72);
}

export function OperatorDecisionPanel({
  plan,
  created,
  canCommit,
  busy,
  L,
  onCommit,
  onOpenWorkspace,
}: {
  plan: OperatorIntakePlan;
  created: boolean;
  canCommit: boolean;
  busy: boolean;
  L: (zh: string, en: string) => string;
  onCommit: () => void;
  onOpenWorkspace: (workspace: string) => void;
}) {
  const firstTarget = plan.targets[0];
  const hasBlockers = !created && plan.blockers.length > 0;
  return (
    <section id="operator-decision-card" className={`operator-decision-panel ${hasBlockers ? "blocked" : ""} ${created ? "created" : ""}`}>
      <div className="decision-primary">
        <div className="decision-icon">{hasBlockers ? "!" : created ? "→" : "✓"}</div>
        <div>
          <p className="eyebrow">
            {created
              ? L("任务已创建", "Task created")
              : hasBlockers
                ? L("需要先处理", "Needs attention")
                : L("等待你的确认", "Waiting for your confirmation")}
          </p>
          <h3>
            {created
              ? L("进入下一步执行", "Move to execution")
              : hasBlockers
              ? L("计划里仍有阻断项", "The plan still has blockers")
              : L("确认授权范围并创建任务", "Confirm scope and create the task")}
          </h3>
          <p>
            {created
              ? L(
                  `已创建任务，建议先在「资产与 Web 攻击面」运行资产发现和 Web/API 探测，再根据结果选择 Host 深测目标。`,
                  "The task is created. Continue with Assets & Web Surface, then select Host deep-test targets.",
                )
              : hasBlockers
              ? plan.blockers.map(cleanText).join("；")
              : L(
                  `Agent 建议从「${phaseLabel(plan.start_phase, L)}」开始。目标 ${
                    firstTarget ? `${targetTypeLabel(firstTarget.target_type, L)}：${firstTarget.value}` : "尚未识别"
                  }。`,
                  `The Agent recommends starting from ${phaseLabel(plan.start_phase, L)}${
                    firstTarget ? ` for ${targetTypeLabel(firstTarget.target_type, L)}: ${firstTarget.value}` : ""
                  }.`,
                )}
          </p>
        </div>
      </div>
      <Space className="decision-actions" wrap>
        {created ? (
          <>
            <Button type="primary" onClick={() => onOpenWorkspace("assets")}>
              {L("进入资产与 Web 攻击面", "Open Assets & Web Surface")}
            </Button>
            <Button onClick={() => onOpenWorkspace("runtime")}>
              {L("查看任务中心", "Task Center")}
            </Button>
            <Button onClick={() => onOpenWorkspace("reports")}>
              {L("查看报告", "Reports")}
            </Button>
          </>
        ) : (
          <Button type="primary" disabled={!canCommit || busy} onClick={onCommit}>
            {busy ? L("处理中", "Working") : L("确认并创建任务", "Confirm and create")}
          </Button>
        )}
        <Button onClick={() => onOpenWorkspace("settings")}>
          {L("调整模型与执行模式", "Model & execution mode")}
        </Button>
        {!created ? (
          <>
            <Button onClick={() => onOpenWorkspace("knowledge")}>
              {L("检查知识库", "Knowledge")}
            </Button>
            <Button onClick={() => onOpenWorkspace("skills")}>
              {L("选择 Skills", "Skills")}
            </Button>
          </>
        ) : null}
      </Space>
      {!created && plan.confirmation_cards.length ? (
        <AdvancedSection
          title={L("查看确认依据", "Review decision basis")}
          meta={plan.confirmation_cards.length}
          className="compact-advanced"
          bodyClassName="decision-checklist-body"
        >
            {plan.confirmation_cards.slice(0, 4).map((card) => (
              <div className="decision-check" key={card.card_id}>
                <span>{card.required ? "●" : "○"}</span>
                <div>
                  <strong>{confirmationTitle(card.title, card.action_type, L)}</strong>
                  <small>{confirmationSummary(card.summary, card.action_type, L)}</small>
                </div>
              </div>
            ))}
        </AdvancedSection>
      ) : null}
    </section>
  );
}

export function ConversationBubble({ turn, L }: { turn: ConversationTurnView; L: (zh: string, en: string) => string }) {
  const header = (
    <div className="bubble-head">
      <strong>{turn.title}</strong>
      <div className="summary-strip bubble-tags">
        {turn.tone ? (
          <Badge tone={turn.tone}>
            {turn.role === "gate" && ["warn", "danger"].includes(turn.tone) ? L("等待确认", "waiting") : toneLabel(turn.tone, L)}
          </Badge>
        ) : null}
        {turn.tags?.slice(0, 5).map((tag, index) => (
          <span key={`${turn.id}-tag-${index}-${tag}`}>{tag}</span>
        ))}
        {turn.time ? <small>{formatTime(turn.time)}</small> : null}
      </div>
    </div>
  );
  const content = (
    <div className="bubble-content">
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
  );

  return (
    <Bubble
      className={`x-conversation-bubble ${turn.role}`}
      placement={turn.role === "operator" ? "end" : "start"}
      variant={turn.role === "tool" ? "outlined" : "shadow"}
      shape="corner"
      avatar={<div className="bubble-avatar">{avatarLabel(turn.role)}</div>}
      header={header}
      content={content}
    />
  );
}

export function MarkdownLite({ text }: { text: string }) {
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
