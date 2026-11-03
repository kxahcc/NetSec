import type { ReactNode } from "react";
import Bubble from "@ant-design/x/es/bubble";

import { useI18n } from "../i18n";
import { Button, Form, Select, Space, Typography } from "antd";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import { Badge, Empty } from "./ui";
import { AdvancedSection } from "./product-workspace";
import { ToolTurnDetails } from "./agent-execution-details";
import {
  EvidenceJudgeList,
  agentIntentText,
  MarkdownBlock,
  ReasoningBlock,
  RepairActionList,
  toolDisplayName,
} from "./agent-conversation-parts";
import {
  actionRiskLabel,
  actorLabel,
  avatarLabel,
  cleanText,
  confirmationSummary,
  confirmationTitle,
  eventTypeLabel,
  evidenceVerificationText,
  formatTime,
  sanitizeConversationText,
  journeyStageIndex,
  nextActionLabel,
  operationLabel,
  phaseLabel,
  statusLabel,
  targetTypeLabel,
  toneLabel,
  toolCommand,
  toolName,
  toolInputSummary,
  toolOutputSummary,
  toolStatus,
  type ConversationTurnView,
} from "./agent-conversation-utils";
import type { AgentTurnPresentation } from "./agent-conversation-presentation";
import { actionStatusTone, compact, runtimeTaskTone } from "../ui-format";
import type {
  AgentActionCandidate,
  AgentEvent,
  AgentRuntimeSession,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeSnapshot,
  AgentRuntimeTask,
  AgentToolLoopTurnRecord,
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
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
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
            <p className="eyebrow">{L("generated.nextStep")}</p>
            <h3>{L("generated.configureTheModel")}</h3>
          </div>
          <Badge tone="warn">{L("generated.required")}</Badge>
        </div>
        <p className="muted">
          {L(taskCreated ? "cockpit.taskWaitingForModel" : "generated.theDefaultModelIsInheritedByTheSupervisorAndBusinessAgentsConfigure")}
        </p>
        <Button type="primary" onClick={() => onOpenWorkspace("settings")}>
          {L("generated.openModelSettings")}
        </Button>
      </section>
    );
  }

  if (!hasPlan && !taskCreated) {
    return (
      <section className="inspector-card next-step-card">
        <div className="inspector-head">
          <div>
            <p className="eyebrow">{L("generated.nextStep")}</p>
            <h3>{hasPrompt ? L("generated.letTheAgentPlan") : L("generated.enterAnAuthorizedTarget")}</h3>
          </div>
          <Badge tone="neutral">{L("generated.ready.1bba4190")}</Badge>
        </div>
        <p className="muted">
          {hasPrompt
            ? L("generated.planningProducesAReviewableProposalAndDoesNotRunTargetFacingTools")
            : L("generated.youCanEnterADomainUrlCidrIpOrHostPort")}
        </p>
        <Button type={hasPrompt ? "primary" : "default"} disabled={!hasPrompt || busy} onClick={onPlan}>
          {L("generated.planTask")}
        </Button>
      </section>
    );
  }

  if (hasPlan && !taskCreated) {
    return (
      <section className="inspector-card next-step-card active">
        <div className="inspector-head">
          <div>
            <p className="eyebrow">{L("generated.nextStep")}</p>
            <h3>{L("generated.confirmTheTask")}</h3>
          </div>
          <Badge tone={canCommit ? "ok" : "warn"}>{canCommit ? L("generated.ready.60701f74") : L("generated.review")}</Badge>
        </div>
        <p className="muted">{L("generated.afterConfirmationTheSystemCreatesALongRunningAgentSessionWithState")}</p>
        <Button
          type="primary"
          disabled={!canCommit || busy}
          onClick={() => document.getElementById("operator-decision-card")?.scrollIntoView({ behavior: "smooth", block: "center" })}
        >
          {L("generated.reviewAndConfirm")}
        </Button>
      </section>
    );
  }

  if (pendingCount) {
    return (
      <section className="inspector-card next-step-card warn">
        <div className="inspector-head">
          <div>
            <p className="eyebrow">{L("generated.nextStep")}</p>
            <h3>{L("generated.reviewOperatorGates")}</h3>
          </div>
          <Badge tone="warn">{pendingCount}</Badge>
        </div>
        <p className="muted">{L("generated.theAgentIsWaitingForYourDecisionBeforeItCanContinue")}</p>
        <Button type="primary" onClick={() => document.getElementById("operator-decision-card")?.scrollIntoView({ behavior: "smooth", block: "center" })}>
          {L("generated.viewDecision")}
        </Button>
      </section>
    );
  }

  return (
    <section className="inspector-card next-step-card">
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{L("generated.nextStep")}</p>
          <h3>{selectedRuntimeSession ? L("generated.continueTheAgent") : L("generated.openTaskCenter")}</h3>
        </div>
        <Badge tone={selectedRuntimeSession ? runtimeTaskTone(selectedRuntimeSession.status) : "neutral"}>
          {selectedRuntimeSession ? statusLabel(selectedRuntimeSession.status, L) : L("generated.task")}
        </Badge>
      </div>
      <p className="muted">{L("generated.beforeContinuingReviewObservationsEvidenceFeedbackAndStageResultsExecutionIsAudited")}</p>
      <Space className="button-row inspector-actions" wrap>
        <Button type="primary" disabled={!selectedRuntimeSession} onClick={onContinue}>
          {L("generated.continue")}
        </Button>
        <Button onClick={() => onOpenWorkspace("runtime")}>
          {L("generated.taskCenter")}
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
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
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
      label: L("generated.planning"),
      workspace: "cockpit",
      matcher: (task: AgentRuntimeTask) => task.agent_role === "supervisor" || task.worker_kind === "supervisor",
    },
    {
      id: "stage1",
      label: L("generated.assetsWeb"),
      workspace: "assets",
      matcher: (task: AgentRuntimeTask) =>
        ["web_asset_intelligence"].includes(task.agent_role) ||
        ["passive_recon", "dns_ownership", "web_surface", "technology_waf", "safe_validation", "host_handoff"].includes(task.worker_kind),
    },
    {
      id: "gate",
      label: L("generated.operatorGate"),
      workspace: "cockpit",
      matcher: (task: AgentRuntimeTask) => task.status === "waiting_user" || task.phase.includes("gate") || task.phase.includes("approval"),
    },
    {
      id: "host",
      label: L("generated.hostPentest"),
      workspace: "host",
      matcher: (task: AgentRuntimeTask) => task.agent_role === "host_pentest" || task.worker_kind === "host_pentest" || task.phase.includes("host"),
    },
    {
      id: "report",
      label: L("generated.reportReuse"),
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
        ? L("generated.needsReview")
        : running > 0
          ? L("generated.running.32be9a0b")
          : stageTasks.length && completed === stageTasks.length
            ? L("generated.done")
            : index === activeIndex
              ? L("generated.current")
              : stageTasks.length
                ? L("generated.ready.37ceea52")
                : L("generated.notStarted");
    const tone = waiting > 0 ? "warn" : running > 0 ? "ready" : completed && completed === stageTasks.length ? "ok" : index === activeIndex ? "ready" : "neutral";
    return { ...stage, index, count: stageTasks.length, waiting, completed, running, status, tone };
  });

  return (
    <section className="inspector-card task-progress-tree-card">
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{L("generated.globalTrace")}</p>
          <h3>{L("generated.taskProgressTree")}</h3>
        </div>
        <Badge tone={pendingCount ? "warn" : evidenceCount ? "ok" : "neutral"}>
          {pendingCount ? L("generated.pending.02412d76", { value1: pendingCount }) : L("generated.evidence.04705257", { value1: evidenceCount })}
        </Badge>
      </div>
      <div className="task-progress-summary">
        <span>{L("generated.taskS", { value1: rootTaskCount || (tasks.length ? 1 : 0) })}</span>
        <span>{L("generated.agentSubtaskS", { value1: childTaskCount })}</span>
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
                  ? L("generated.review.73d5ee01", { value1: stage.waiting })
                  : stage.count
                    ? L("generated.text", { value1: stage.completed, value2: stage.count })
                    : "—"}
              </span>
            </Button>
          </li>
        ))}
      </ol>
      <ExecutionStepsList plan={plan} focusPhase={focusPhase} />
    </section>
  );
}

function ExecutionStepsList({
  plan,
  focusPhase,
}: {
  plan: OperatorIntakePlan | null;
  focusPhase: string;
}) {
  const { L } = useI18n();
  const steps = plan?.execution_steps || [];
  if (!steps.length) return null;
  const normalizedPhase = focusPhase.toLowerCase();
  const activeIndex = steps.findIndex(
    (step) =>
      normalizedPhase.includes(step.phase.toLowerCase()) ||
      step.phase.toLowerCase().includes(normalizedPhase),
  );
  const current = activeIndex >= 0 ? activeIndex : -1;
  return (
    <div className="execution-steps-list">
      <p className="eyebrow">{L("ui.planExecutionChain")}</p>
      <ol>
        {steps.map((step, index) => {
          const state = current < 0 ? "pending" : index < current ? "done" : index === current ? "current" : "pending";
          return (
            <li key={step.step_id} className={state} style={{ display: "flex", gap: 8, alignItems: "baseline", marginTop: 4 }}>
              <span className="progress-dot">{index + 1}</span>
              <strong style={{ fontSize: 12 }}>{step.title}</strong>
              {step.gate ? <small style={{ color: "#999" }}>· {step.gate}</small> : null}
            </li>
          );
        })}
      </ol>
    </div>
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
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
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
      label: L("generated.plan"),
      detail: hasPlan ? L("generated.proposalReady") : L("generated.waitingForInput"),
      workspace: "cockpit",
    },
    {
      id: "stage1",
      label: L("generated.assetsWeb"),
      detail: L("generated.discoveryAndCandidates"),
      workspace: "assets",
    },
    {
      id: "gate",
      label: L("generated.operatorGate"),
      detail: waitingCount ? L("generated.decisionS", { value1: waitingCount }) : L("generated.appearsWhenNeeded"),
      workspace: "cockpit",
    },
    {
      id: "host",
      label: L("generated.hostPentest"),
      detail: L("generated.proofLoopCommandPrimitive"),
      workspace: "host",
    },
    {
      id: "report",
      label: L("generated.reportReuse"),
      detail: L("generated.evidenceSkillKnowledge"),
      workspace: "reports",
    },
  ];

  return (
    <div className="agent-journey-rail" aria-label={L("generated.agentJourney")}>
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
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
}) {
  const blockers = feedback.blockers ?? [];
  const repairActions = feedback.repair_actions ?? [];
  const evidenceJudgements = feedback.evidence_judgements ?? [];
  const envelopeRefs = feedback.tool_result_envelope_refs ?? [];
  const staleRefs = feedback.stale_or_superseded_refs ?? [];
  const hasBlockers = blockers.length > 0;
  // Waiting for an operator gate is a normal control-flow state, not a
  // failed worker.  Host startup and high-risk tool approvals may carry a
  // blocker/recovery hint so the runtime can resume deterministically, but
  // showing those hints as "needs repair" makes an expected approval look
  // like an execution failure.
  const waitingForOperator = feedback.status === "waiting_user";
  const needsRepair = !waitingForOperator && (hasBlockers || repairActions.length > 0 || feedback.reflection_required);
  return (
    <div className={`observation-feedback-card ${needsRepair ? "blocked" : ""}`}>
      <div>
        <strong>{needsRepair ? L("generated.needsRepair") : L("generated.observationSummarized")}</strong>
        <Badge tone={needsRepair ? "warn" : "ok"}>{statusLabel(feedback.status, L)}</Badge>
      </div>
      <p>{compact(cleanText(feedback.summary || feedback.failure_category || "-"), 140)}</p>
      <div className="feedback-signal-strip">
        {feedback.judge_required ? <Badge tone="warn">{L("generated.evidenceJudge.0c120744")}</Badge> : null}
        {feedback.reflection_required ? <Badge tone="warn">{L("generated.reflection")}</Badge> : null}
        {envelopeRefs.length ? <Badge tone="neutral">{envelopeRefs.length} ToolResult</Badge> : null}
        {staleRefs.length ? <Badge tone="warn">{staleRefs.length} {L("generated.stale")}</Badge> : null}
        {evidenceJudgements.length ? <Badge tone="neutral">{evidenceJudgements.length} {L("generated.judgements")}</Badge> : null}
      </div>
      {feedback.next_action ? (
        <small>
          {L("generated.next")}: {compact(cleanText(feedback.next_action), 120)}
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

function evidenceJudgementSummary(judgement: Record<string, unknown>, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const level = cleanText(String(judgement.level || judgement.evidence_level || L("generated.evidence")));
  const status = cleanText(String(judgement.status || L("generated.pending")));
  const ref = cleanText(String(judgement.ref || judgement.evidence_ref || ""));
  return compact(`${level} · ${status}${ref ? ` · ${ref}` : ""}`, 72);
}

export function OperatorDecisionPanel({
  plan,
  created,
  canCommit,
  busy,
  L,
  targetOverrides,
  onTargetOverridesChange,
  onReplan,
  onCommit,
  onOpenWorkspace,
}: {
  plan: OperatorIntakePlan;
  created: boolean;
  canCommit: boolean;
  busy: boolean;
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  targetOverrides: string[];
  onTargetOverridesChange: (values: string[]) => void;
  onReplan: () => void;
  onCommit: () => void;
  onOpenWorkspace: (workspace: string) => void;
}) {
  const firstTarget = plan.targets[0];
  const hasBlockers = !created && plan.blockers.length > 0;
  const plannedTargets = plan.targets.map((target) => target.value);
  const normalizedOverrides = targetOverrides.map((value) => value.trim()).filter(Boolean);
  const targetsDirty = normalizedOverrides.length !== plannedTargets.length ||
    normalizedOverrides.some((value, index) => value !== plannedTargets[index]);
  return (
    <section id="operator-decision-card" className={`operator-decision-panel ${hasBlockers ? "blocked" : ""} ${created ? "created" : ""}`}>
      <div className="decision-primary">
        <div className="decision-icon">{hasBlockers ? "!" : created ? "→" : "✓"}</div>
        <div>
          <p className="eyebrow">
            {created
              ? L("generated.taskCreated")
              : hasBlockers
                ? L("generated.needsAttention")
                : L("generated.waitingForYourConfirmation")}
          </p>
          <h3>
            {created
              ? L("generated.moveToExecution")
              : hasBlockers
              ? L("generated.thePlanStillHasBlockers")
              : L("generated.confirmScopeAndCreateTheTask")}
          </h3>
          <p>
            {created
              ? L("generated.theTaskIsCreatedContinueWithAssetsWebSurfaceThenSelectHost")
              : hasBlockers
              ? plan.blockers.map(cleanText).join("；")
              : L("generated.theAgentRecommendsStartingFrom", { value1: phaseLabel(plan.start_phase, L), value2: firstTarget ? `${targetTypeLabel(firstTarget.target_type, L)}: ${firstTarget.value}` : L("ui.notIdentified"), value3: firstTarget ? ` for ${targetTypeLabel(firstTarget.target_type, L)}: ${firstTarget.value}` : "" })}
          </p>
        </div>
      </div>
      {!created ? (
        <Form layout="vertical" requiredMark={false}>
          <Form.Item
            label={L("cockpit.plan.targetsLabel")}
            validateStatus={targetsDirty ? "warning" : "success"}
            help={targetsDirty ? L("cockpit.plan.targetsChangedHelp") : L("cockpit.plan.targetsHelp")}
          >
            <Space.Compact block>
              <Select
                mode="tags"
                style={{ width: "100%" }}
                value={normalizedOverrides}
                tokenSeparators={[",", "\n"]}
                options={plannedTargets.map((value) => ({ label: value, value }))}
                placeholder={L("cockpit.plan.targetsPlaceholder")}
                onChange={onTargetOverridesChange}
              />
              <Button disabled={!targetsDirty || busy} onClick={onReplan}>
                {L("cockpit.plan.revalidate")}
              </Button>
            </Space.Compact>
          </Form.Item>
        </Form>
      ) : null}
      <Space className="decision-actions" wrap>
        {created ? (
          <>
            <Button type="primary" onClick={() => onOpenWorkspace("assets")}>
              {L("generated.openAssetsWebSurface")}
            </Button>
            <Button onClick={() => onOpenWorkspace("runtime")}>
              {L("generated.taskCenter.421c0874")}
            </Button>
            <Button onClick={() => onOpenWorkspace("reports")}>
              {L("generated.reports")}
            </Button>
          </>
        ) : (
          <Button type="primary" disabled={!canCommit || busy || targetsDirty} onClick={onCommit}>
            {busy ? L("generated.working") : L("generated.confirmAndCreate")}
          </Button>
        )}
        <Button onClick={() => onOpenWorkspace("settings")}>
          {L("generated.modelExecutionMode")}
        </Button>
        {!created ? (
          <>
            <Button onClick={() => onOpenWorkspace("knowledge")}>
              {L("generated.knowledge")}
            </Button>
            <Button onClick={() => onOpenWorkspace("skills")}>
              {L("generated.skills")}
            </Button>
          </>
        ) : null}
      </Space>
      {!created && plan.confirmation_cards.length ? (
        <AdvancedSection
          title={L("generated.reviewDecisionBasis")}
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

function AgentTurnCard({ turn, presentation, L }: { turn: ConversationTurnView; presentation: AgentTurnPresentation; L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string }) {
  const toolTurn = turn.toolTurn;
  // Shown unfolded: "1 条结论未通过证据核验" is the reason a reader is looking at this turn,
  // not a detail to go hunting for (the tag strip alone says only that it happened).
  const verificationText = evidenceVerificationText(toolTurn, L);
  const toolResultRows = presentation.toolCalls
    .map((call) => ({
      name: toolDisplayName(toolName(call) || "", L) || L("generated.tool"),
      summary: sanitizeConversationText(toolOutputSummary(call)),
    }))
    .filter((row) => row.summary.trim());
  return (
    <div className="agent-turn-card">
      {presentation.narrative ? (
        <MarkdownBlock text={presentation.narrative} />
      ) : null}
      {verificationText ? (
        <div className="agent-verification-line">
          <Typography.Text strong>{L("conversation.verification.title")}</Typography.Text>
          <Typography.Paragraph style={{ whiteSpace: "pre-wrap", marginBlock: 4 }}>
            {verificationText}
          </Typography.Paragraph>
        </div>
      ) : null}
        {presentation.intent ? (
          <div className="agent-intent-line">
            <Typography.Text strong>{L("generated.agentIntent")}</Typography.Text>
            <Typography.Text>{agentIntentText(presentation, L)}</Typography.Text>
        </div>
      ) : null}
      {presentation.thinking ? (
        <ReasoningBlock text={presentation.thinking} L={L} />
      ) : null}
      {presentation.toolCalls.length || toolTurn?.tool_result_envelopes?.length ? (
        <AdvancedSection
          title={`${L("conversation.module.toolCalls")} · ${presentation.toolCalls.length}`}
          className="agent-tools compact-advanced"
        >
          <div className="agent-tool-list">
            {presentation.toolCalls.slice(0, 12).map((call, index) => {
              // The call module shows what was *asked for*; what came back is its own module
              // below.  One line per call has to be a summary: a tool whose tail is a JSON body
              // was printed as `{"type": "skill_search_result", …` (measured 2026-09-19), so
              // sanitise first and keep the whole value in the title for hovering.
              const summary =
                [toolInputSummary(call), toolCommand(call)]
                  .map((value) => sanitizeConversationText(String(value || "")))
                  .find((value) => value.trim()) || "";
              return (
                <div className="agent-tool-row" key={`${turn.id}-tool-${index}`}>
                  <Badge tone={toolStatus(call) === "failed" ? "warn" : "neutral"}>
                    {toolDisplayName(toolName(call) || "", L) || L("generated.tool")}
                  </Badge>
                  <span title={summary || undefined}>{compact(summary, 84)}</span>
                </div>
              );
            })}
          </div>
          {toolTurn ? <ToolTurnDetails turn={toolTurn} L={L} /> : null}
        </AdvancedSection>
      ) : null}
      {toolResultRows.length ? (
        // What came back is its own module: the call module answers "what did it ask for",
        // this one answers "what did the platform parse out of the answer".  They used to be
        // one string on one row, which is why neither question had an answer you could point
        // at (the operator asked for the workflow's modules to be legible).
        <AdvancedSection
          title={`${L("conversation.module.toolResults")} · ${toolResultRows.length}`}
          className="agent-tools compact-advanced"
        >
          <div className="agent-tool-list">
            {toolResultRows.map((row, index) => (
              <div className="agent-tool-row" key={`${turn.id}-result-${index}`}>
                <Badge tone="neutral">{row.name}</Badge>
                <span title={row.summary || undefined}>{compact(row.summary, 120)}</span>
              </div>
            ))}
          </div>
        </AdvancedSection>
      ) : null}
      {presentation.evidence.length ? (
        <AdvancedSection
          title={`${L("conversation.module.judgements")} · ${presentation.evidence.length}`}
          className="agent-evidence compact-advanced"
        >
          <EvidenceJudgeList items={presentation.evidence} L={L} />
        </AdvancedSection>
      ) : null}
      {presentation.repairs.length ? (
        <AdvancedSection
          title={`${L("conversation.module.repairs")} · ${presentation.repairs.length}`}
          className="agent-repairs compact-advanced"
        >
          <RepairActionList items={presentation.repairs} L={L} />
        </AdvancedSection>
      ) : null}
      {presentation.rawPayload ? (
        <AdvancedSection title={L("generated.technicalDetail")} className="agent-raw compact-advanced">
          <pre className="command-card conversation-raw-payload">{presentation.rawPayload}</pre>
        </AdvancedSection>
      ) : null}
    </div>
  );
}

export function ConversationBubble({ turn, L }: { turn: ConversationTurnView; L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string }) {
  const header = (
    <div className="bubble-head">
      <strong>{turn.title}</strong>
      <div className="summary-strip bubble-tags">
        {turn.tone ? (
          <Badge tone={turn.tone}>
            {turn.statusLabel
              ? turn.statusLabel
              : turn.role === "gate" && ["warn", "danger"].includes(turn.tone)
                ? L("generated.waiting")
                : toneLabel(turn.tone, L)}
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
      {turn.presentation ? (
        <AgentTurnCard turn={turn} presentation={turn.presentation} L={L} />
      ) : (
        <MarkdownBlock text={turn.body} />
      )}
      {!turn.presentation ? (
        <>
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
          {turn.rawBody ? (
            <AdvancedSection title={L("generated.technicalDetail")} className="conversation-raw-detail compact-advanced">
              <pre className="command-card conversation-raw-payload">{turn.rawBody}</pre>
            </AdvancedSection>
          ) : null}
        </>
      ) : null}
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
