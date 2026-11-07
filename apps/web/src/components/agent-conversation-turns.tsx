import type { ReactNode } from "react";
import { Button, Select, Space, Typography } from "antd";

import { Badge } from "./ui";
import { compact, runtimeTaskTone } from "../ui-format";
import { sessionControlReasonLabel } from "../product/run-vocabulary";

/**
 * Copy for a turn that carries a reflection/repair request.
 *
 * This used to be a nested ternary in which ``ready``, ``deferred``,
 * ``waiting_user``, ``blocked`` and ``failed`` ALL rendered
 * "正在自动重试，无需操作" — so a run that had exhausted its retries or was
 * parked on an operator gate told the operator to do nothing.  Each terminal
 * state now says what it actually means.
 */
function reflectionCopyKey(
  status: string,
  contextTimeout: boolean,
  contextRetryCount: number,
): string {
  if (contextTimeout) {
    return contextRetryCount > 0 ? "generated.systemRetryExhausted" : "generated.retryAvailable";
  }
  switch (status) {
    case "ready":
      return "generated.ready";
    case "completed":
      return "generated.repairSuggestions";
    case "deferred":
      return "generated.autoRetrying";
    case "waiting_user":
      return "generated.waitingUser";
    case "blocked":
      return "generated.blocked.5cc2193c";
    case "failed":
      return "generated.failed.a15f8ba3";
    default:
      return "generated.repairRequired";
  }
}
import { actionRequestPresentation } from "../product/action-request-presentation";
import {
  actorLabel,
  agentSummaryLabel,
  arrayField,
  cleanText,
  conversationSummaryLabel,
  enabledLabel,
  eventTypeLabel,
  failureCategoryLabel,
  intentLabel,
  nextActionLabel,
  numberField,
  phaseLabel,
  roleLabel,
  roleTitle,
  skillModeLabel,
  statusLabel,
  targetTypeLabel,
  toolCommand,
  toolInputSummary,
  toolName,
  toolOutputSummary,
  toolStatus,
} from "./agent-conversation-labels";
import { normalizeAgentTurnPresentation } from "./agent-conversation-presentation";
import { AdvancedSection } from "./product-workspace";
import type { AgentTurnPresentation } from "./agent-conversation-presentation";
import type {
  ActionRequest,
  AgentEvent,
  AgentRuntimeSessionCockpitResponse,
  AgentToolLoopHistoryResponse,
  AgentToolLoopTurnRecord,
  OperatorIntakeHistoryResponse,
  OperatorIntakePlan,
} from "../types";
import {
  ReflectionDetails,
  Stage1ResultDetails,
  ToolLifecycleDetails,
  ToolTurnDetails,
} from "./agent-execution-details";
import {
  nodeDisplayName,
  evidenceStatusLabel,
  evidenceStatusTone,
  FailureCard,
  humanizeChannelLabel,
  agentIntentText,
  NoticeCard,
  ReasoningBlock,
  RepairActionList,
  StepChainCard,
  SubagentCard,
  toolDisplayName,
  type StepChainEntry,
} from "./agent-conversation-parts";

/**
 * A task the agent will not drive again: finished, cancelled or failed.
 *
 * One predicate for every surface that answers "what next".  The current-task card and the
 * session activity card each decided this on their own, and only the first one learned the
 * lesson: on a cancelled session the second kept printing the fallback for an internal
 * English sentence -- "continue the agent execution for the current phase" -- directly above
 * "This run has finished; nothing is waiting on you" (measured 2026-09-19 on a cancelled
 * session in the browser).
 *
 * A task that still needs the operator (`waiting_user`) is deliberately *not* finished here:
 * whatever genuinely still needs a person keeps its place.
 */
export function isRunFinished(status: string): boolean {
  return ["completed", "succeeded", "budget_exhausted", "cancelled", "canceled", "failed"].includes(
    String(status || "").trim().toLowerCase(),
  );
}

export interface EvidenceVerificationView {
  total: number;
  recordMismatch: number;
  notRead: number;
  noRuledOut: number;
}

/**
 * Why this turn's conclusions were not accepted.
 *
 * The platform records it per turn: `metadata.evidence_replay` (the record and read gates)
 * and `metadata.judgement_self_review` (the counter-hypothesis gate).  Without this the
 * operator sees that something was downgraded but not what was wrong with it, and only the
 * report said why.
 */
export function evidenceVerification(
  turn: AgentToolLoopTurnRecord | undefined,
): EvidenceVerificationView {
  const metadata = turn?.metadata && typeof turn.metadata === "object"
    ? turn.metadata as Record<string, unknown>
    : {};
  const replay = metadata.evidence_replay && typeof metadata.evidence_replay === "object"
    ? metadata.evidence_replay as Record<string, unknown>
    : {};
  const selfReview = metadata.judgement_self_review && typeof metadata.judgement_self_review === "object"
    ? metadata.judgement_self_review as Record<string, unknown>
    : {};
  const recordMismatch = ["record_missing", "record_hash_missing", "record_integrity_failed"]
    .reduce((total, key) => total + Number(replay[key] || 0), 0);
  const notRead = Number(replay.artifact_not_read || 0);
  const noRuledOut =
    Number(selfReview.self_review_missing || 0) +
    Number(selfReview.counter_hypothesis_unresolved || 0);
  return { recordMismatch, notRead, noRuledOut, total: recordMismatch + notRead + noRuledOut };
}

/** The same reading, in the operator's language; empty when nothing was downgraded. */
export function evidenceVerificationText(
  turn: AgentToolLoopTurnRecord | undefined,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const verification = evidenceVerification(turn);
  if (!verification.total) return "";
  return [
    L("conversation.verification.summary", { count: verification.total }),
    verification.recordMismatch
      ? L("conversation.verification.recordMismatch", { count: verification.recordMismatch })
      : "",
    verification.notRead
      ? L("conversation.verification.notRead", { count: verification.notRead })
      : "",
    verification.noRuledOut
      ? L("conversation.verification.noRuledOut", { count: verification.noRuledOut })
      : "",
  ].filter(Boolean).join("\n");
}

/**
 * User-facing copy must never carry raw JSON, tool-loop verbs or internal ids.
 * Everything that reaches `ConversationTurnView.body` runs through this.
 */
export function sanitizeConversationText(value: unknown): string {
  let text = String(value ?? "");
  if (!text.trim()) return "";
  text = text.replace(/```(?:json)?[\s\S]*?```/gi, " ");
  const structured = /\{\s*[\x22']/.exec(text);
  if (structured && structured.index >= 0) text = text.slice(0, structured.index);
  text = text.replace(/\bexecute_tool_calls:[^\n]*/gi, " ");
  text = text.replace(/\bfinalize_node:[a-z_]+/gi, " ");
  text = text.replace(/\b(evt?|task|session|eng|scope|asset|mission|rpt|reportdoc|graph_run|toolenv|handoff)_[A-Za-z0-9_.:-]{4,}/g, " ");
  text = text.replace(/\b(?:sha256:)?[0-9a-f]{32,}\b/gi, " ");
  text = text.replace(/[ \t]{2,}/g, " ").replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n");
  return text.trim();
}

/** Collapse consecutive duplicate turns (same role + title + body prefix). */
function finalizeConversationTurns(turns: ConversationTurnView[]): ConversationTurnView[] {
  const out: ConversationTurnView[] = [];
  const seen = new Set<string>();
  for (const turn of turns) {
    const body = sanitizeConversationText(turn.body);
    const signature = `${turn.role}|${turn.title}|${body.slice(0, 180)}`;
    if (seen.has(signature)) continue;
    seen.add(signature);
    out.push({ ...turn, body });
  }
  return out;
}

function pauseReasonText(reason: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const text = cleanText(reason);
  if (!text) return "";
  // The console's own default reason for pausing is a code; the operator's typed reason is
  // theirs and stays exactly as typed.
  const control = sessionControlReasonLabel(L, text);
  if (control) return control;
  const budget = /uncached token budget exhausted \(([\d.]+)\s*>=\s*([\d.]+)\)/i.exec(text);
  if (budget) {
    return L("conv.pause.budget", { value1: compact(budget[1], 12), value2: compact(budget[2], 12) });
  }
  if (/budget/i.test(text)) return L("conv.pause.budgetGeneric");
  if (/human|approval|gate/i.test(text)) return L("conv.pause.humanGate");
  return text;
}

/** Turn provider/tool failures into a sentence; raw HTTP bodies never surface. */
function humanizeFailureText(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const text = cleanText(value);
  if (!text) return "";
  if (/HTTP Error 4\d\d|Unprocessable Content/i.test(text)) return L("conv.failure.providerRejected");
  if (/LLM stream exceeded|TimeoutError/i.test(text)) return L("conv.failure.modelTimeout");
  if (/Connection timed out|timed out after/i.test(text)) return L("conv.failure.networkTimeout");
  if (/token budget exhausted/i.test(text)) return L("conv.pause.budgetGeneric");
  return sanitizeConversationText(text) || L("conv.failure.generic");
}

export type ConversationTurnView = {
  id: string;
  role: "operator" | "agent" | "system" | "tool" | "gate";
  title: string;
  body: string;
  time?: string | null;
  tone?: string;
  /**
   * The badge's *word*, when the tone's own word would be untrue.
   *
   * The colour stays a colour; this carries the fact.  A turn that still reads
   * "running" on a run that has ended is the case it exists for: the run stopped
   * underneath it, so the honest badge is "unfinished (the run has ended)", not
   * "running" (measured 2026-09-19: three such badges on a cancelled session).
   */
  statusLabel?: string;
  tags?: string[];
  command?: string | null;
  refs?: string[];
  details?: ReactNode;
  rawBody?: string;
  presentation?: AgentTurnPresentation;
  toolTurn?: AgentToolLoopTurnRecord;
};

function cleanStructuredAgentSummary(value: string): string {
  const text = String(value || "").trim();
  if (!text) return "";
  const fenced = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(text);
  const candidate = (fenced?.[1]?.trim() || text).replace(/\\_/g, "_").replace(/\\"/g, '"');
  try {
    const payload = JSON.parse(candidate) as Record<string, unknown>;
    for (const key of ["summary", "thought_summary", "chosen_action", "next_action"]) {
      const field = payload[key];
      if (typeof field === "string" && field.trim()) return field.trim();
    }
    return "";
  } catch {
    // Not a complete JSON string; strip an embedded JSON tail and any fence
    // markers so raw contract objects never surface in the user-facing body.
  }
  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  if (start >= 0 && end > start) {
    const prefix = text.slice(0, start);
    const cleanedPrefix = cleanText(prefix.replace(/```(?:json)?/gi, ""));
    return cleanedPrefix;
  }
  return cleanText(text.replace(/```(?:json)?/gi, ""));
}

function parseStructuredAgentSummary(value: string): string {
  const trimmed = String(value || "").trim();
  if (!trimmed) return "";
  const fencedMatch = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(trimmed);
  const candidate = (fencedMatch?.[1]?.trim() || trimmed).replace(/\\_/g, "_");
  try {
    const payload = JSON.parse(candidate) as Record<string, unknown>;
    if (Array.isArray(payload)) {
      const pieces: string[] = [];
      for (const item of payload) {
        const record = item && typeof item === "object" ? item as Record<string, unknown> : {};
        for (const key of ["summary", "thought_summary", "chosen_action", "next_action", "content", "text"]) {
          const field = record[key];
          if (typeof field === "string" && field.trim()) {
            pieces.push(field.trim());
            break;
          }
        }
      }
      return pieces.join("\n").trim();
    }
    for (const key of ["summary", "thought_summary", "chosen_action", "next_action"]) {
      const field = payload[key];
      if (typeof field === "string" && field.trim()) return field.trim();
    }
  } catch {
    return "";
  }
  return "";
}

function modelContentText(content: unknown): string {
  if (typeof content === "string") return cleanText(content);
  if (Array.isArray(content)) {
    return content
      .map((part) => {
        if (typeof part === "string") return cleanText(part);
        if (part && typeof part === "object") {
          const record = part as Record<string, unknown>;
          if (typeof record.text === "string" && record.text.trim()) return cleanText(record.text);
          if (typeof record.content === "string" && record.content.trim()) return cleanText(record.content);
        }
        return "";
      })
      .filter(Boolean)
      .join("\n");
  }
  if (content && typeof content === "object") {
    const record = content as Record<string, unknown>;
    if (typeof record.text === "string") return cleanText(record.text);
    if (typeof record.content === "string") return cleanText(record.content);
  }
  return "";
}

function isRawAgentPayload(value: string): boolean {
  const trimmed = String(value || "").trim();
  return trimmed.length > 720 || trimmed.startsWith("```") || trimmed.startsWith("{") || trimmed.startsWith("[");
}

function parseAgentFinalPayload(value: string): Record<string, unknown> | null {
  const trimmed = String(value || "").trim();
  const fencedMatch = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(trimmed);
  const candidate = (fencedMatch?.[1]?.trim() || trimmed).replace(/\\_/g, "_");
  try {
    const parsed = JSON.parse(candidate) as Record<string, unknown>;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function parseEmbeddedAgentPayload(value: string): Record<string, unknown> | null {
  const trimmed = String(value || "").trim();
  if (!trimmed) return null;
  const start = trimmed.indexOf("{");
  const end = trimmed.lastIndexOf("}");
  if (start < 0 || end <= start) return null;
  try {
    const parsed = JSON.parse(trimmed.slice(start, end + 1)) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? parsed as Record<string, unknown>
      : null;
  } catch {
    return null;
  }
}

export function buildConversationTurns({
  L,
  plan,
  history,
  cockpit,
  toolLoop,
  events,
  promptValue,
  actions,
  taskCreated,
  targetOverrides,
  onTargetOverridesChange,
  onReplan,
  busy,
  onAdjustTargets,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  plan: OperatorIntakePlan | null;
  history: OperatorIntakeHistoryResponse | null;
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  toolLoop: AgentToolLoopHistoryResponse | null;
  events: AgentEvent[];
  promptValue: string;
  actions: ActionRequest[];
  taskCreated: boolean;
  targetOverrides: string[];
  onTargetOverridesChange: (values: string[]) => void;
  onReplan: () => void;
  busy: boolean;
  onAdjustTargets?: (() => void) | null;
}): ConversationTurnView[] {
  const turns: ConversationTurnView[] = [];
  const plannedTargets = plan?.targets.map((target) => target.value) || [];
  const normalizedOverrides = targetOverrides.map((value) => value.trim()).filter(Boolean);
  const targetsDirty =
    normalizedOverrides.length !== plannedTargets.length ||
    normalizedOverrides.some((value, index) => value !== plannedTargets[index]);

  const focusTask = cockpit?.focus_task?.task;
  // One predicate answers whether the run is over (the same one the two right-rail cards
  // use).  A turn whose record still says ``running`` on a finished run is not running:
  // nothing will drive it any more, and saying otherwise is a stale claim in the one place
  // the operator reads the workflow.
  const runFinished = isRunFinished(
    String(focusTask?.status || cockpit?.root_task?.status || cockpit?.session?.status || ""),
  );
  // A turn's record says ``running`` from the moment it starts; that is only *true* while
  // something is driving the run.  Measured 2026-09-19 on r7's Host session:
  // ``session.status = paused``, ``task.status = ready``, and three turns still read
  // ``running`` -- so the badge was describing a driver that was not there.  The states a
  // driver exists in are the runtime's own two.
  const runExecuting = ["running", "waiting_worker"].includes(
    String(focusTask?.status || cockpit?.root_task?.status || cockpit?.session?.status || ""),
  );
  const focusRunId = String(focusTask?.host_run_id || cockpit?.session?.host_run_id || "");
  const isBranchConversation = Boolean(focusTask?.branch_id || focusTask?.source_task_id);
  const visibleHistory = (focusRunId || isBranchConversation ? [] : history?.conversation_tail || []).filter((item) =>
    isUserFacingConversationEvent(item.event_type),
  );
  if (visibleHistory.length) {
    visibleHistory.slice(-4).forEach((item) => {
      turns.push({
        id: item.turn_id,
        role: item.role,
        title: eventTypeLabel(item.event_type, L) || roleTitle(item.role, L),
        body: conversationSummaryLabel(item.summary, item.event_type, L),
        time: item.created_at,
        tags: [actorLabel(item.actor, L)].filter(Boolean),
        details:
          ["operator_intake.planned", "operator_intake.committed"].includes(item.event_type) &&
          plan &&
          taskCreated &&
          onAdjustTargets
            ? (
                <div className="plan-adjust-row">
                  <span>{L("cockpit.plan.adjustAfterCreateHint")}</span>
                  <Button size="small" onClick={() => onAdjustTargets()}>
                    {L("cockpit.plan.adjustTargets")}
                  </Button>
                </div>
              )
            : undefined,
      });
    });
  } else if (plan) {
    turns.push({
      id: "operator-current-prompt",
      role: "operator",
      title: L("generated.you"),
      body: cleanText(plan.normalized_goal) || promptValue.trim() || L("generated.theTaskIsConfiguredThroughTheForm"),
      tags: [L("generated.authorizedInput")],
    });
  }

  const hasPlanSummaryInHistory = visibleHistory.some((item) => item.event_type === "operator_intake.planned");
  const showPlanInConversation = Boolean(plan && !taskCreated && !hasPlanSummaryInHistory);

  if (plan && showPlanInConversation) {
    const userWarnings = plan.warnings.filter((warning) => !isInternalPlanningDiagnostic(warning));
    const reviewNotes = [
      ...userWarnings.map((warning) => `${L("generated.warning")}: ${cleanText(warning)}`),
      ...plan.blockers.map((blocker) => `${L("generated.blocker")}: ${cleanText(blocker)}`),
    ];
    turns.push({
      id: `plan-${plan.plan_id}`,
      role: "agent",
      title: L("generated.agentPlanningSummary"),
      tone: plan.blockers.length ? "warn" : "ok",
      body:
        `${cleanText(plan.normalized_goal)}\n\n` +
        `${L("generated.recommendedStart")}: ${phaseLabel(plan.start_phase, L)}\n` +
        `${L("generated.intent")}: ${intentLabel(plan.inferred_intent, L)}\n` +
        `${L("generated.decisionBasis")}: ${L("generated.targetTypeScopeKnowledgeSkillsSettingsAndCurrentRiskMode")}` +
        (reviewNotes.length ? `\n\n${reviewNotes.join("\n")}` : ""),
      tags: [
        `${L("generated.targets.c5c917cf")} ${plan.targets.length}`,
        `${L("generated.confidence")} ${plan.intake_route.routing_confidence.toFixed(2)}`,
        roleLabel(plan.runtime_config.selected_entry_role, L),
        `Knowledge ${enabledLabel(plan.runtime_config.knowledge_default, L)}`,
        `Skills ${skillModeLabel(plan.runtime_config.skill_loading_default, L)}`,
      ],
      details: (
        <div className="inline-card-grid">
          {plan.targets.slice(0, 4).map((target) => (
            <div className="mini-target-card" key={`${target.target_type}-${target.value}-${target.port || ""}`}>
              <strong>{targetTypeLabel(target.target_type, L)}</strong>
              <span>
                {target.value}
                {target.port &&
                target.target_type !== "url" &&
                !/^https?:\/\//i.test(target.value) &&
                !target.value.endsWith(`:${target.port}`)
                  ? `:${target.port}`
                  : ""}
              </span>
              <small>{cleanText(target.reason)}</small>
            </div>
          ))}
          <div className="plan-target-editor">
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
            <small>{targetsDirty ? L("cockpit.plan.targetsChangedHelp") : L("cockpit.plan.targetsHelp")}</small>
          </div>
        </div>
      ),
    });

  }

  // The Conversation Timeline API already enforces Mission/Conversation
  // lineage.  Do not reconstruct scope here from run_id or missing fields;
  // that was the source of cross-session event leakage in the legacy UI.
  const scopedEvents = events.filter((event) => isOperationalConversationEvent(event.event_type));
  const operationEvents = compactOperationalEvents(scopedEvents);
  const modelLifecycleEvents = latestLifecycleEvents(operationEvents, "agent_runtime.model_call_");
  const toolLifecycleEvents = latestLifecycleEvents(operationEvents, "agent_runtime.tool_call_");
  const milestoneEvents = operationEvents.filter(
    (event) =>
      event.event_type !== "agent_runtime.tool_loop_turn_recorded" &&
      !event.event_type.startsWith("agent_runtime.model_call_") &&
      !event.event_type.startsWith("agent_runtime.tool_call_"),
  );
  const observedToolEvents = operationEvents.filter(isModelRelevantToolTurn);
  const concreteToolEvents = observedToolEvents.filter(hasConcreteToolObservation);
  const summaryToolEvents = observedToolEvents.filter((event) => !hasConcreteToolObservation(event));
  // Keep the task narrative useful: concrete stage transitions and actual
  // observations should not disappear behind routine no-op worker turns.
  // Full scheduler/heartbeat history remains available in diagnostics.
  const narrativeEvents = dedupeEvents([
    ...modelLifecycleEvents.slice(-20),
    ...toolLifecycleEvents.slice(-24),
    ...milestoneEvents.slice(-12),
    ...summaryToolEvents.slice(-12),
    ...concreteToolEvents.slice(-16),
  ]).sort((left, right) => {
    const leftTime = new Date(left.created_at).getTime();
    const rightTime = new Date(right.created_at).getTime();
    return (Number.isNaN(leftTime) ? 0 : leftTime) - (Number.isNaN(rightTime) ? 0 : rightTime);
  });
  narrativeEvents.forEach((event) => {
    turns.push(eventToConversationTurn(event, L, runFinished, runExecuting));
  });

  const toolTurns = toolLoop?.turns || (cockpit?.latest_tool_loop ? [cockpit.latest_tool_loop] : []);
  const visibleTurnIds = new Set(turns.map((turn) => turn.id));
  toolTurns.filter((turn) => !visibleTurnIds.has(turn.turn_id)).slice(-6).forEach((turn) => {
    turns.push(toolTurnToView(turn, L, runFinished, runExecuting));
  });

  actions.slice(0, 3).forEach((action) => {
    const presentation = actionRequestPresentation(action, L);
    const toolId = action.gate_type === "tool_execution" ? cleanText(String(action.resume_payload?.tool_id || "")) : "";
    turns.push({
      id: `action-${action.action_request_id}`,
      role: "gate",
      title: presentation.title,
      tone: action.risk === "high" ? "danger" : "warn",
      body: toolId
        ? `${presentation.description}\n\n${L("generated.tool")}: ${toolId}\n${L("generated.proposal")}: ${cleanText(action.proposed_action)}`
        : presentation.description,
      tags: [statusLabel(action.status, L), presentation.riskLabel, toolId].filter(Boolean),
    });
  });

  return finalizeConversationTurns(turns);
}

export function isUserFacingConversationEvent(eventType: string | null | undefined): boolean {
  return new Set([
    "operator_intake.planned",
    "operator_intake.committed",
    "engagement.created",
  ]).has(eventType || "");
}

export function isOperationalConversationEvent(eventType: string | null | undefined): boolean {
  return new Set([
    "operator.message",
    "agent_runtime.task_leased",
    "agent_runtime.context_assembly_started",
    "agent_runtime.context_assembly_completed",
    "agent_runtime.context_assembly_failed",
    "agent_runtime.task_released",
    "agent_runtime.worker_context_planned",
    "agent_runtime.production_service_handler_started",
    "agent_runtime.production_service_handler_completed",
    "agent_runtime.worker_reported",
    "agent_runtime.observation_feedback_recorded",
    "assets.ingested",
    "web_surface.assessed",
    "targets.selected",
    "host_run.prepared",
    "host_runs.prepared",
    "action_request.execution_failed",
    "handoffs.previewed",
    "agent_runtime.host_stage_run_completed",
    "agent_runtime.host_stage_materialized",
    "agent_runtime.host_stage_node_executed",
    "agent_runtime.host_stage_observation_feedback",
    "agent_action.candidates_created",
    "host_run.paused",
    "host_run.resumed",
    "host_run.started",
    "host_run.completed",
    "host_run.failed",
    "host_run.cancelled",
    "report.draft_created",
    "agent_runtime.tool_loop_turn_recorded",
    "agent_runtime.model_call_queued",
    "agent_runtime.model_call_started",
    "agent_runtime.model_call_completed",
    "agent_runtime.model_call_failed",
    "agent_runtime.tool_call_started",
    "agent_runtime.tool_call_completed",
    "agent_runtime.tool_call_failed",
    "agent_runtime.tool_call_waiting_user",
    "agent_framework.graph_start_queued",
    "agent_framework.graph_start_failed",
    "agent_framework.graph_run",
    "stage1.summary",
    "agent_runtime.host_graph_forked",
    "agent_runtime.session_paused",
    "agent_runtime.session_continued",
    "agent_runtime.session_forked",
    "agent_runtime.evidence_judge.completed",
    "agent_runtime.reflection.completed",
    "knowledge.search.completed",
    "skill.recommendation.completed",
    "skill.draft.created",
    "skill.published",
    "report.generated",
  ]).has(eventType || "");
}

export function compactOperationalEvents(events: AgentEvent[]): AgentEvent[] {
  const latestByType = new Map<string, AgentEvent>();
  const singletonTypes = new Set([
    "assets.ingested",
    "web_surface.assessed",
    "targets.selected",
    "host_run.prepared",
    "host_runs.prepared",
    "knowledge.search.completed",
    "skill.recommendation.completed",
    "report.generated",
  ]);
  events.forEach((event) => {
    if (
      event.event_type === "agent_runtime.host_stage_materialized" &&
      arrayField(event.payload?.created_task_ids).length === 0
    ) {
      // Older control planes emitted an audit event for every idempotent Host
      // graph synchronization.  Those no-op events are advanced/debug detail,
      // not separate user-visible proof-loop creation milestones.
      return;
    }
    const semanticType = event.event_type === "host_run.prepared"
      ? "host_runs.prepared"
      : event.event_type === "agent_runtime.host_graph_forked"
        ? "agent_runtime.session_forked"
        : event.event_type;
    const key = event.event_type === "agent_runtime.tool_loop_turn_recorded"
      ? `${event.event_type}:${String(event.payload?.turn_id || "")}:${String(event.payload?.task_id || "")}:${String(event.payload?.turn_index || event.event_id)}`
      : singletonTypes.has(event.event_type) || semanticType === "agent_runtime.session_forked"
        ? semanticType
        : event.event_id;
    latestByType.set(key, event);
  });
  return Array.from(latestByType.values()).sort((left, right) => {
    const leftTime = new Date(left.created_at).getTime();
    const rightTime = new Date(right.created_at).getTime();
    return (Number.isNaN(leftTime) ? 0 : leftTime) - (Number.isNaN(rightTime) ? 0 : rightTime);
  });
}

function contextAssemblySummary(
  eventType: string,
  error: string,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  if (eventType.endsWith("_started")) return L("cockpit.activity.contextStarting");
  if (eventType.endsWith("_completed")) return L("cockpit.activity.contextReady");
  if (error) return `${L("cockpit.activity.contextFailedDetail")} ${error}`;
  return L("cockpit.activity.contextFailedDetail");
}

export function eventToConversationTurn(
  event: AgentEvent,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
  runFinished = false,
  runExecuting = true,
): ConversationTurnView {
  const payload = event.payload || {};
  const eventType = event.event_type;
  const actor = actorLabel(event.actor, L);
  const baseTags = [actor, eventTypeLabel(eventType, L)].filter(Boolean);

  if (eventType === "operator.message") {
    return {
      id: event.event_id,
      role: "operator",
      title: L("generated.you"),
      body: cleanText(String(payload.message || payload.operator_message || "")),
      time: event.created_at,
      tags: [L("generated.missionMessage")],
    };
  }

  if (eventType === "agent_runtime.tool_loop_turn_recorded") {
    const toolCalls = Array.isArray(payload.tool_calls)
      ? payload.tool_calls.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object")
      : [];
    const evidenceJudgements = Array.isArray(payload.evidence_judgements)
      ? payload.evidence_judgements.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object")
      : [];
    const toolResultEnvelopes = Array.isArray(payload.tool_result_envelopes)
      ? payload.tool_result_envelopes.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object")
      : [];
    return toolTurnToView(
      {
        turn_id: String(payload.turn_id || event.event_id),
        task_id: String(payload.task_id || ""),
        event_id: event.event_id,
        host_run_id: String(payload.host_run_id || ""),
        execution_id: String(payload.execution_id || ""),
        turn_index: Number(payload.turn_index || 1),
        status: String(payload.status || "completed"),
        summary: String(payload.summary || ""),
        thought_summary: String(payload.thought_summary || ""),
        chosen_action: String(payload.chosen_action || ""),
        llm_message: payload.llm_message && typeof payload.llm_message === "object"
          ? payload.llm_message as Record<string, unknown>
          : {},
        tool_calls: toolCalls,
        tool_result_envelopes: toolResultEnvelopes,
        tool_result_envelope_refs: arrayField(payload.tool_result_envelope_refs),
        evidence_ref_ids: arrayField(payload.evidence_ref_ids),
        observation_evidence_ref_ids: arrayField(payload.observation_evidence_ref_ids),
        unresolved_evidence_ref_ids: arrayField(payload.unresolved_evidence_ref_ids),
        evidence_judgements: evidenceJudgements,
        failure_attribution: payload.failure_attribution && typeof payload.failure_attribution === "object"
          ? payload.failure_attribution as Record<string, unknown>
          : {},
        repair_actions: arrayField(payload.repair_actions),
        reflection_required: Boolean(payload.reflection_required),
        judge_required: Boolean(payload.judge_required),
        next_action: String(payload.next_action || ""),
        actor: event.actor,
        created_at: event.created_at,
        metadata: payload.metadata && typeof payload.metadata === "object"
          ? payload.metadata as Record<string, unknown>
          : {},
      },
      L,
      runFinished,
      runExecuting,
    );
  }

  if (eventType.startsWith("agent_runtime.model_call_")) {
    const status = cleanText(String(payload.status || eventType.replace("agent_runtime.model_call_", "")));
    const provider = cleanText(String(payload.provider || ""));
    const model = cleanText(String(payload.model || ""));
    const rawSummary = payload.summary ?? payload.error_message ?? "";
    let summary = "";
    if (typeof rawSummary === "string") {
      summary = cleanStructuredAgentSummary(rawSummary);
      if (!summary && rawSummary.trim().startsWith("{")) {
        try {
          const parsed = JSON.parse(rawSummary.replace(/\\"/g, '"')) as Record<string, unknown>;
          summary = cleanText(String(parsed.stdout || parsed.result_preview || parsed.summary || parsed.stderr || parsed.message || ""));
        } catch {
          summary = "";
        }
      }
    } else if (rawSummary && typeof rawSummary === "object") {
      summary = cleanText(String(
        (rawSummary as Record<string, unknown>).stdout ||
        (rawSummary as Record<string, unknown>).result_preview ||
        (rawSummary as Record<string, unknown>).summary ||
        (rawSummary as Record<string, unknown>).message ||
        ""
      ));
    }
    const duration = Number(payload.duration_ms || 0);
    const cacheStatus = cleanText(String(payload.cache_status || "unknown"));
    const errorType = cleanText(String(payload.error_type || ""));
    const failed = status === "failed";
    // What the model decided is the conversation; how long the call took, which prompt
    // cache answered it and which provider ran it are platform bookkeeping.  They used to be
    // chips on every single turn, which is what made the timeline read as a call log instead
    // of the operator's workflow (tool call / model turn / tool result / judgement).  The
    // bookkeeping is not lost -- it moves to the collapsed technical detail.
    const runtimeNotes = [
      [provider, model].filter(Boolean).join(" / "),
      duration > 0 ? `${duration} ms` : "",
      cacheStatus && cacheStatus !== "unknown"
        ? `${L("cockpit.activity.cache")} ${cacheStatus}`
        : "",
    ].filter(Boolean);
    return {
      id: event.event_id,
      role: "agent",
      // A failed call still says it failed: the module name describes the normal turn, and
      // losing "failed" behind a generic title would hide the one case an operator must see.
      title: failed ? eventTypeLabel(eventType, L) : L("conversation.module.modelTurn"),
      tone: failed ? "warn" : status === "completed" ? "ok" : "ready",
      body: [
        summary || L("cockpit.activity.modelCallProgress"),
        failed && errorType ? `${L("cockpit.activity.errorType")}: ${errorType}` : "",
      ].filter(Boolean).join("\n"),
      time: event.created_at,
      tags: [],
      details: runtimeNotes.length ? (
        <AdvancedSection
          title={L("generated.technicalDetail")}
          className="conversation-raw-detail compact-advanced"
        >
          <p>{runtimeNotes.join(" · ")}</p>
        </AdvancedSection>
      ) : undefined,
    };
  }

  if (eventType.startsWith("agent_runtime.context_assembly_")) {
    const status = cleanText(String(payload.status || eventType.replace("agent_runtime.context_assembly_", "")));
    const failed = status === "failed";
    const duration = Number(payload.duration_ms || 0);
    const warningCount = Number(payload.warning_count || 0);
    const error = cleanText(String(payload.error_message || ""));
    return {
      id: event.event_id,
      role: "agent",
      title: eventTypeLabel(eventType, L),
      tone: failed ? "warn" : status === "completed" ? "ok" : "ready",
      body: contextAssemblySummary(eventType, error, L),
      time: event.created_at,
      tags: [
        cleanText(String(payload.worker_kind || "")),
        duration > 0 ? `${duration} ms` : "",
        warningCount > 0 ? L("cockpit.activity.contextWarnings", { count: warningCount }) : "",
        payload.cache_hit ? L("cockpit.activity.contextCacheHit") : "",
      ].filter(Boolean),
    };
  }

  if (eventType.startsWith("agent_runtime.tool_call_")) {
    const status = cleanText(String(payload.status || eventType.replace("agent_runtime.tool_call_", "")));
    const tool = cleanText(String(payload.tool_id || L("generated.tool")));
    const rawSummary = payload.summary ?? payload.error_message ?? "";
    let summary = "";
    if (typeof rawSummary === "string") {
      summary = cleanStructuredAgentSummary(rawSummary);
      if (!summary && rawSummary.trim().startsWith("{")) {
        try {
          const parsed = JSON.parse(rawSummary.replace(/\\"/g, '"')) as Record<string, unknown>;
          summary = cleanText(String(parsed.stdout || parsed.result_preview || parsed.summary || parsed.stderr || parsed.message || ""));
        } catch {
          summary = "";
        }
      }
    } else if (rawSummary && typeof rawSummary === "object") {
      summary = cleanText(String(
        (rawSummary as Record<string, unknown>).stdout ||
        (rawSummary as Record<string, unknown>).result_preview ||
        (rawSummary as Record<string, unknown>).summary ||
        (rawSummary as Record<string, unknown>).message ||
        ""
      ));
    }
    const duration = Number(payload.duration_ms || 0);
    const metadata = payload.metadata && typeof payload.metadata === "object"
      ? payload.metadata as Record<string, unknown>
      : {};
    return {
      id: event.event_id,
      role: "tool",
      title: eventTypeLabel(eventType, L),
      tone: status === "failed" ? "warn" : status === "completed" ? "ok" : "ready",
      body: summary || L("cockpit.activity.toolCallProgress"),
      time: event.created_at,
      tags: [tool, duration > 0 ? `${duration} ms` : "", statusLabel(status, L)].filter(Boolean),
      details: <ToolLifecycleDetails metadata={metadata} L={L} />,
    };
  }

  if (eventType === "agent_framework.graph_start_queued") {
    return {
      id: event.event_id,
      role: "agent",
      title: L("generated.agentGraphCreated"),
      tone: "ready",
      body: L("cockpit.activity.waitingWorkerDetail"),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "agent_framework.graph_start_failed") {
    const error = cleanText(String(payload.error || payload.message || ""));
    return {
      id: event.event_id,
      role: "agent",
      title: L("generated.agentResumeFailed"),
      tone: "warn",
      body: error || L("cockpit.activity.failedDetail"),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "agent_framework.graph_run") {
    const status = cleanText(String(payload.status || "completed"));
    return {
      id: event.event_id,
      role: "agent",
      title: L("generated.agentGraphAdvanced"),
      tone: status.toLowerCase().includes("fail") ? "warn" : "ok",
      body: payload.next_action
        ? nextActionLabel(String(payload.next_action), L)
        : cleanStructuredAgentSummary(String(payload.current_node || payload.summary || "")) || L("generated.eventRecordedFullFieldsAreAvailableInReportsAndAdvancedAuditDetails"),
      time: event.created_at,
      tags: [...baseTags, statusLabel(status, L)].filter(Boolean),
    };
  }

  // ── Stage-2 host runtime: spawn / step / pause / failure ────────────────────
  if (eventType === "agent_runtime.task_created") {
    const task = payload.task && typeof payload.task === "object" ? payload.task as Record<string, unknown> : {};
    const metadata = task.metadata && typeof task.metadata === "object" ? task.metadata as Record<string, unknown> : {};
    const envelope = metadata.agent_execution_envelope && typeof metadata.agent_execution_envelope === "object"
      ? metadata.agent_execution_envelope as Record<string, unknown>
      : {};
    const budget = envelope.budget && typeof envelope.budget === "object" ? envelope.budget as Record<string, unknown> : {};
    const objective = cleanText(String(envelope.objective || task.objective || ""));
    const nodeTitle = cleanText(String(metadata.host_stage_node_title || ""));
    const hasParent = Boolean(String(task.parent_task_id || ""));
    return {
      id: event.event_id,
      role: "agent",
      title: L("conv.subagent.title"),
      tone: "ready",
      body: objective,
      time: event.created_at,
      tags: [roleLabel(String(task.agent_role || ""), L), phaseLabel(String(task.phase || ""), L)].filter(Boolean),
      details: (
        <SubagentCard
          title={nodeTitle || cleanText(String(task.title || "")) || L("conv.subagent.title")}
          objective={objective}
          role={roleLabel(String(task.agent_role || ""), L)}
          phase={phaseLabel(String(task.phase || ""), L)}
          parentLabel={hasParent ? L("conv.subagent.hasParent") : ""}
          evidenceCount={arrayField(task.evidence_refs).length}
          toolBudget={Number(budget.max_tool_calls || 0)}
          L={L}
        />
      ),
    };
  }

  if (eventType === "agent_runtime.host_stage_node_executed") {
    const nodeId = cleanText(String(payload.node_id || ""));
    const status = cleanText(String(payload.status || "completed"));
    const summary = cleanText(String(payload.summary || ""));
    const nextAction = cleanText(String(payload.next_action || ""));
    const blockers = arrayField(payload.blockers);
    const failed = /fail|error|blocked/i.test(status);
    const entry: StepChainEntry = {
      key: event.event_id,
      title: nodeDisplayName(nodeId, L),
      description: summary || undefined,
      status: failed ? "error" : /running|started/i.test(status) ? "loading" : "success",
      detail: nextAction ? nextActionLabel(nextAction, L) : undefined,
    };
    return {
      id: event.event_id,
      role: "system",
      title: L("conv.step.title"),
      tone: failed ? "warn" : "ok",
      body: summary || nextActionLabel(nextAction, L),
      time: event.created_at,
      tags: [statusLabel(status, L), blockers.length ? `${L("generated.blocker")} ${blockers.length}` : ""].filter(Boolean),
      details: <StepChainCard entries={[entry]} L={L} />,
    };
  }

  if (eventType === "host_run.paused" || eventType === "host_run.resumed" || eventType === "host_run.started") {
    const paused = eventType === "host_run.paused";
    const humanReason = pauseReasonText(String(payload.reason || payload.message || ""), L);
    return {
      id: event.event_id,
      role: "system",
      title: paused ? L("conv.event.hostRunPaused") : eventType === "host_run.resumed" ? L("conv.event.hostRunResumed") : L("conv.event.hostRunStarted"),
      tone: paused ? "warn" : "ready",
      body: humanReason,
      time: event.created_at,
      tags: [statusLabel(String(payload.status || ""), L), humanReason ? L("conv.failure.reason") : ""].filter(Boolean),
      details: humanReason ? <NoticeCard tone={paused ? "warn" : "info"} title={paused ? L("conv.event.hostRunPaused") : L("conv.event.hostRunResumed")} detail={humanReason} L={L} /> : undefined,
    };
  }

  if (eventType === "agent_runtime.model_call_failed" || eventType === "agent_runtime.tool_call_failed") {
    const errorMessage = cleanText(String(payload.error_message || ""));
    const summary = cleanText(String(payload.summary || ""));
    const reason = humanizeFailureText(summary || errorMessage, L);
    const retryable = Boolean(payload.retryable);
    return {
      id: event.event_id,
      role: "system",
      title: L("generated.failed"),
      tone: "danger",
      body: reason,
      time: event.created_at,
      tags: [statusLabel("failed", L), retryable ? L("conv.failure.yes") : L("conv.failure.no")].filter(Boolean),
      details: (
        <FailureCard
          title={eventType === "agent_runtime.model_call_failed" ? L("cockpit.activity.event.modelFailed") : L("cockpit.activity.event.toolFailed")}
          reason={reason}
          category={cleanText(String(payload.failure_stage || payload.error_type || ""))}
          retryable={retryable}
          attempts={Number(payload.metadata && typeof payload.metadata === "object" ? (payload.metadata as Record<string, unknown>).fallback_count || 0 : 0)}
          retryLabel=""
          L={L}
        />
      ),
    };
  }

  if (eventType === "agent_action.candidates_created") {
    const candidates = Array.isArray(payload.candidates) ? payload.candidates.length : arrayField(payload.candidate_ids).length;
    return {
      id: event.event_id,
      role: "agent",
      title: L("conv.event.actionCandidates"),
      tone: "ready",
      body: L("conv.candidates.body", { count: candidates || 1 }),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "report.draft_created") {
    return {
      id: event.event_id,
      role: "agent",
      title: L("conv.event.reportDraft"),
      tone: "ok",
      body: L("conv.report.draftBody"),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "stage1.summary") {
    const status = cleanText(String(payload.status || "completed"));
    const candidateCount = arrayField(payload.candidate_asset_ids).length;
    const approvedCount = arrayField(payload.approved_asset_ids).length;
    const readyCount = arrayField(payload.stage2_ready_asset_ids).length;
    const evidenceCount = arrayField(payload.evidence_refs).length;
    const nextAction = payload.next_action ? nextActionLabel(String(payload.next_action), L) : "";
    const coverage = payload.coverage && typeof payload.coverage === "object"
      ? payload.coverage as Record<string, unknown>
      : {};
    const webSurface = payload.web_surface && typeof payload.web_surface === "object"
      ? payload.web_surface as Record<string, unknown>
      : {};
    const candidateFindings = Array.isArray(payload.candidate_findings)
      ? payload.candidate_findings.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object")
      : [];
    const toolFailures = Array.isArray(payload.tool_failures)
      ? payload.tool_failures.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object")
      : [];
    const workerFailures = Array.isArray(payload.worker_failures)
      ? payload.worker_failures.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object")
      : [];
    return {
      id: event.event_id,
      role: "agent",
      title: L("generated.evidenceSummary"),
      tone: status === "handoff_ready" ? "ok" : status === "blocked" ? "warn" : "ready",
      body: [
        `${L("generated.candidates")}: ${candidateCount} / ${L("generated.approved")}: ${approvedCount}`,
        `${L("generated.hostReady")}: ${readyCount} / ${L("generated.evidence")}: ${evidenceCount}`,
        nextAction ? `${L("generated.next")}: ${nextAction}` : "",
      ].filter(Boolean).join("\n"),
      time: event.created_at,
      tags: [...baseTags, statusLabel(status, L)].filter(Boolean),
      details: (
        <Stage1ResultDetails
          status={status}
          coverage={coverage}
          webSurface={webSurface}
          candidateFindings={candidateFindings}
          toolFailures={toolFailures}
          workerFailures={workerFailures}
          blockers={arrayField(payload.blockers)}
          L={L}
        />
      ),
    };
  }

  if (eventType === "web_surface.assessed") {
    const assetCount = numberField(payload, "assessed_asset_ids", "asset_ids");
    const urlCount = numberField(payload, "url_count", "urls");
    const findingCount = Number(payload.finding_count || 0);
    const plannedCommands = Number(payload.planned_command_count || 0);
    const dryRun = Boolean(payload.dry_run);
    return {
      id: event.event_id,
      role: "tool",
      title: L("generated.webSurfaceProbe"),
      tone: findingCount ? "ready" : "ok",
      body:
        L("generated.webAssetAgentRanNonDestructiveWebApiProbingForApprovedAsset", { value1: assetCount || 1, value2: urlCount, value3: findingCount }) +
        "\n\n" +
        L(dryRun ? "conversation.tool.dryRun" : "conversation.tool.executed", { count: plannedCommands }),
      time: event.created_at,
      tags: [...baseTags, dryRun ? "dry-run" : L("generated.executed"), `${plannedCommands} ${L("generated.toolActions")}`],
      details: (
        <div className="tool-call-list compact">
          {plannedCommands ? (
            <div className="tool-call-card">
              <strong>{L("generated.plannedToolchain")}</strong>
              <span>{L("generated.httpxTlsxWafw00fNucleiSafeTemplatesAreOrchestratedByConfiguration")}</span>
            </div>
          ) : null}
        </div>
      ),
    };
  }

  if (eventType === "targets.selected") {
    const assetIds = arrayField(payload.asset_ids);
    return {
      id: event.event_id,
      role: "system",
      title: L("generated.targetsSelected.4c5e7cad"),
      tone: "ok",
      body: L("generated.assetSSelectedForTheNextStepExecutionRemainsLockedToThe", { value1: assetIds.length || 1 }),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "handoffs.previewed") {
    const targets = arrayField(payload.invocation_targets);
    const handoffs = arrayField(payload.handoff_ids);
    return {
      id: event.event_id,
      role: "agent",
      title: L("generated.hostHandoffPreview"),
      tone: "ready",
      body: L("generated.preparedHostHandoffPreviewForWithHandoffPackageSReviewTargetScope", { value1: targets.join(", ") || "所选资产", value2: handoffs.length || 1, value3: targets.join(", ") || "selected assets" }),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "host_run.prepared" || eventType === "host_runs.prepared") {
    const target = payload.target && typeof payload.target === "object" ? (payload.target as Record<string, unknown>) : {};
    const targetValue = String(target.host || target.ip || target.url || L("generated.selectedTarget"));
    const executionRequested = Boolean(payload.execution_requested);
    return {
      id: event.event_id,
      role: "agent",
      title: L("generated.hostRunPrepared"),
      tone: "ready",
      body: L("generated.anIsolatedStage2HostMissionWasCreatedForItIsAutomatically", { value1: targetValue }),
      time: event.created_at,
      tags: [...baseTags, executionRequested ? L("generated.running.145ef09c") : L("generated.scheduled")],
    };
  }

  if (eventType === "agent_runtime.host_stage_materialized") {
    const createdCount = arrayField(payload.created_task_ids).length;
    return {
      id: event.event_id,
      role: "system",
      title: L("generated.hostProofLoopMaterialized"),
      tone: "ready",
      body: L("generated.hostAgentMaterializedProofLoopNodeSIncludingServiceRecheckHypothesisSafe", { value1: createdCount || 13 }),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "assets.ingested") {
    const assetCount = numberField(payload, "asset_count", "candidate_asset_count", "assets");
    return {
      id: event.event_id,
      role: "agent",
      title: L("generated.candidateAssetsImported"),
      tone: "ok",
      body: L("generated.candidateAssetSImportedAndReadyForOwnershipReviewScopeApprovalAnd", { value1: assetCount || 1 }),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "action_request.execution_failed") {
    const error = cleanText(String(payload.error || payload.message || ""));
    return {
      id: event.event_id,
      role: "agent",
      title: L("generated.agentResumeFailed"),
      tone: "warn",
      body: error
        ? L("generated.thisResumeDidNotCompleteTheHumanGateRemainsAvailableForA", { value1: error })
        : L("generated.thisResumeDidNotCompleteTheHumanGateRemainsAvailableForRetry"),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "agent_runtime.host_stage_run_completed") {
    const phase = cleanText(String(payload.phase || payload.node_id || payload.current_phase || "Host proof-loop"));
    const status = cleanText(String(payload.status || "completed"));
    // What the pass executed, what it skipped and what it still owed.  The card used to say
    // only "completed", which read as a clean pass for a run that had skipped its validation
    // spine and left obligations undecided (measured on the fourth acceptance run, 2026-09-21).
    const executed = Array.isArray(payload.executed_node_ids) ? payload.executed_node_ids.length : null;
    const skipped = Array.isArray(payload.skipped_node_ids) ? payload.skipped_node_ids.length : null;
    const openObligations =
      typeof payload.open_obligation_count === "number" ? payload.open_obligation_count : null;
    const readings: string[] = [];
    if (executed !== null && skipped !== null) {
      readings.push(L("generated.hostRunExecutedAndSkipped", { value1: executed, value2: skipped }));
    }
    if (openObligations !== null) {
      readings.push(L("generated.hostRunClosedWithOpenObligations", { value1: openObligations }));
    }
    return {
      id: event.event_id,
      role: "agent",
      title: L("generated.hostAgentStageUpdate"),
      tone: status.includes("fail") ? "warn" : "ok",
      body: [
        L("generated.hostAgentCompletedTheStageWithStatus", { value1: phase, value2: statusLabel(status, L) }),
        ...readings,
      ].join(" "),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (["agent_runtime.host_graph_forked", "agent_runtime.session_forked"].includes(eventType)) {
    return {
      id: event.event_id,
      role: "agent",
      title: L("generated.independentMissionBranchCreated"),
      tone: "ready",
      body: L("generated.anIsolatedConversationBranchWasCreatedFromTheCurrentCheckpointFutureMessages"),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (["agent_runtime.session_paused", "agent_runtime.session_continued"].includes(eventType)) {
    const resumed = eventType.endsWith("continued");
    return {
      id: event.event_id,
      role: "system",
      title: resumed ? L("generated.missionResumed") : L("generated.missionPaused"),
      tone: resumed ? "ok" : "warn",
      body: resumed
        ? L("generated.theAgentResumedFromItsDurableState")
        : L("generated.theAgentIsPausedAtItsCurrentStateAndCanBeResumed"),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (["agent_runtime.evidence_judge.completed", "agent_runtime.reflection.completed"].includes(eventType)) {
    const isJudge = eventType.includes("evidence_judge");
    const summary = cleanStructuredAgentSummary(String(payload.summary || payload.verdict || payload.reason || payload.next_action || ""));
    return {
      id: event.event_id,
      role: "agent",
      title: isJudge ? "Evidence Judge" : "Reflection",
      tone: isJudge ? "ok" : "warn",
      body: summary || (isJudge
        ? L("generated.evidenceJudgeReviewedTheCurrentObservationsAndClaim")
        : L("generated.theAgentCompletedFailureAttributionAndProducedARepairPath")),
      time: event.created_at,
      tags: baseTags,
      details: isJudge ? null : <ReflectionDetails payload={payload} L={L} />,
    };
  }

  if (eventType === "knowledge.search.completed") {
    return {
      id: event.event_id,
      role: "agent",
      title: L("generated.knowledgeRetrievalCompleted"),
      tone: "ok",
      body: L("generated.relevantCitedKnowledgeResultsWereAddedToTheCurrentMissionContext"),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (["skill.recommendation.completed", "skill.draft.created", "skill.published"].includes(eventType)) {
    return {
      id: event.event_id,
      role: "agent",
      title: eventType === "skill.published" ? L("generated.skillPublished") : eventType === "skill.draft.created" ? L("generated.skillDraftCreated") : L("generated.skillRecommendationsUpdated"),
      tone: "ready",
      body: L("generated.missionExperienceIsNowAvailableForSkillReviewLoadingAndCrossRun"),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "report.generated") {
    return {
      id: event.event_id,
      role: "agent",
      title: L("generated.missionReportGenerated"),
      tone: "ready",
      body: L("generated.theReadableReportAndFullAuditDetailsAreAvailableInReports"),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "agent_runtime.asset_discoveries_committed") {
    const discoveryCount = numberField(payload, "discovery_count");
    const assetIds = arrayField(payload.asset_ids);
    return {
      id: event.event_id,
      role: "system",
      title: eventTypeLabel(eventType, L),
      tone: "ok",
      body: `${L("cockpit.activity.event.assetDiscoveriesCommitted")}${discoveryCount > 0 ? ` · ${discoveryCount}` : ""}`,
      time: event.created_at,
      tags: [...baseTags, discoveryCount > 0 ? `${discoveryCount} ${L("generated.assets")}` : ""].filter(Boolean),
      refs: assetIds.slice(0, 8),
      details: assetIds.length ? (
        <Space wrap size={4}>
          {assetIds.slice(0, 12).map((id) => <code key={id}>{compact(id, 36)}</code>)}
        </Space>
      ) : undefined,
    };
  }

  if (eventType === "agent_runtime.web_output_rejected") {
    const rejectReason = cleanText(String(payload.reason || ""));
    const validationError = cleanText(String(payload.validation_error || ""));
    return {
      id: event.event_id,
      role: "system",
      title: eventTypeLabel(eventType, L),
      tone: "warn",
      body: [
        L("cockpit.activity.event.webOutputRejected"),
        rejectReason,
        validationError ? compact(validationError, 180) : "",
      ].filter(Boolean).join(" · "),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "agent_runtime.web_assessment_committed") {
    const urlCount = numberField(payload, "url_count", "urls");
    const findingCount = numberField(payload, "finding_count", "candidate_findings");
    return {
      id: event.event_id,
      role: "system",
      title: eventTypeLabel(eventType, L),
      tone: "ok",
      body: [
        L("cockpit.activity.event.webAssessmentCommitted"),
        urlCount > 0 ? `${urlCount} ${L("conversation.stage1.urls")}` : "",
        findingCount > 0 ? `${findingCount} ${L("conversation.stage1.candidateFindings")}` : "",
      ].filter(Boolean).join(" · "),
      time: event.created_at,
      tags: baseTags,
    };
  }

  return {
    id: event.event_id,
    role: "system",
    title: eventTypeLabel(eventType, L),
    tone: "neutral",
    body: L("generated.eventRecordedFullFieldsAreAvailableInReportsAndAdvancedAuditDetails"),
    time: event.created_at,
    tags: baseTags,
  };
}

export function toolTurnToView(
  turn: AgentToolLoopTurnRecord,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
  runFinished = false,
  runExecuting = true,
): ConversationTurnView {
  const presentation = normalizeAgentTurnPresentation(turn);
  const effectiveToolCalls = presentation.toolCalls;
  const primaryTool = effectiveToolCalls[0] || {};
  const command = toolCommand(primaryTool);
  const rawSummary = presentation.rawPayload || presentation.narrative || presentation.thinking || presentation.intent || "";
  const summaryText = [presentation.narrative, presentation.thinking].filter(Boolean).join("\n\n");
  const chosenActionText = agentIntentText(presentation, L);
  const summary = presentation.rawPayload && !presentation.narrative && !presentation.thinking
    ? L("generated.agentExecutionSummary")
    : agentSummaryLabel(summaryText || rawSummary || L("generated.toolObservationRecorded.5ac83d9f"), L);
  const llmMessage = turn.llm_message && typeof turn.llm_message === "object" ? turn.llm_message : {};
  const rawModelText = modelContentText(llmMessage.content);
  const repairActions = presentation.repairs;
  const evidenceJudgements = presentation.evidence;
  const modelJsonStart = rawModelText.indexOf("{");
  const modelNarrative = modelJsonStart >= 0
    ? cleanText(rawModelText.slice(0, modelJsonStart).replace(/\s+$/, ""))
    : cleanText(rawModelText);
  const finalPayload = parseEmbeddedAgentPayload(rawModelText) || parseAgentFinalPayload(rawModelText);
  const isFinalContract = Boolean(
    finalPayload &&
      (finalPayload.status || finalPayload.summary || finalPayload.thought_summary ||
        finalPayload.next_action || finalPayload.chosen_action || Array.isArray(finalPayload.evidence_judgements)),
  );
  const visibleModelText = isFinalContract ? modelNarrative : rawModelText;
  const conclusionText = cleanText(String(finalPayload?.thought_summary || finalPayload?.summary || ""));
  const discoveryCount = Array.isArray(finalPayload?.asset_discoveries) ? finalPayload.asset_discoveries.length : 0;
  const ownershipCount = Array.isArray(finalPayload?.ownership_conclusions) ? finalPayload.ownership_conclusions.length : 0;
  const findingCount = Array.isArray(finalPayload?.candidate_findings) ? finalPayload.candidate_findings.length : 0;
  const finalNextAction = cleanText(String(finalPayload?.next_action || turn.next_action || ""));
  const finalRepairs = Array.isArray(finalPayload?.repair_actions)
    ? finalPayload.repair_actions.map((item) => cleanText(String(item))).filter(Boolean)
    : repairActions;
  const nextAction = turn.next_action ? nextActionLabel(String(turn.next_action), L) : "";
  const failureCategory = turn.failure_attribution?.category ? failureCategoryLabel(String(turn.failure_attribution.category), L) : "";
  const failureStage = String(turn.failure_attribution?.failure_stage || "");
  const failureError = String(turn.failure_attribution?.error || "");
  const contextRetryCount = Number(turn.failure_attribution?.context_retry_count || 0);
  const contextTimeout = failureStage === "context_assembly" || /timed out|timeout/i.test(failureError);
  const timeoutHint =
    contextTimeout
      ? `${L(contextRetryCount > 0 ? "generated.transientTimeoutHint" : "generated.contextTimeoutRetryAvailable")}\n`
      : "";
  const envelopeRefs = turn.tool_result_envelope_refs ?? [];
  const envelopes = turn.tool_result_envelopes ?? [];
  const verification = evidenceVerification(turn);
  const verificationLines = evidenceVerificationText(turn, L);
  const resultCounts = [
    discoveryCount > 0 ? `${discoveryCount} ${L("generated.assets")}` : "",
    ownershipCount > 0 ? `${ownershipCount} ${L("generated.ownership")}` : "",
    findingCount > 0 ? `${findingCount} ${L("conversation.stage1.candidateFindings")}` : "",
    evidenceJudgements.length ? `${evidenceJudgements.length} ${L("generated.evidenceJudge.2a3356fd")}` : "",
  ].filter(Boolean).join(" · ");
  const findingTitles = Array.isArray(finalPayload?.candidate_findings)
    ? finalPayload.candidate_findings.map((item) => {
        const record = item && typeof item === "object" ? item as Record<string, unknown> : null;
        return cleanText(String(record?.title || record?.finding_id || ""));
      }).filter(Boolean)
    : [];
  const discoveryValues = Array.isArray(finalPayload?.asset_discoveries)
    ? finalPayload.asset_discoveries.map((item) => {
        const record = item && typeof item === "object" ? item as Record<string, unknown> : null;
        return cleanText(String(record?.value || ""));
      }).filter(Boolean)
    : [];
  const surfaceUrls = (() => {
    const assessment = finalPayload?.web_assessment;
    if (!assessment || typeof assessment !== "object") return [] as string[];
    const webSurface = (assessment as Record<string, unknown>).web_surface;
    if (!webSurface || typeof webSurface !== "object") return [] as string[];
    const urls = (webSurface as Record<string, unknown>).urls;
    return Array.isArray(urls) ? urls.map((url) => cleanText(String(url))).filter(Boolean) : [] as string[];
  })();
  const thoughtBlock = summaryText ? (
    <div className="model-thought-block">
      <Typography.Text strong>{L("generated.modelThinking")}</Typography.Text>
      <Typography.Paragraph style={{ whiteSpace: "pre-wrap", marginBlock: 4 }}>{summaryText}</Typography.Paragraph>
    </div>
  ) : null;
  const intentBlock = chosenActionText ? (
    <div className="model-intent-block">
      <Typography.Text strong>{L("generated.agentIntent")}</Typography.Text>
      <Typography.Text>{chosenActionText}</Typography.Text>
    </div>
  ) : null;
  return {
    id: turn.turn_id,
    role: visibleModelText ? "agent" : "tool",
    title: isFinalContract
      ? L("generated.agentConclusion")
      : visibleModelText
        ? L("generated.agentModelAnalysis")
        : L("generated.toolExecutionTurn", { value1: turn.turn_index }),
    tone: runtimeTaskTone(turn.status),
    // A turn the run stopped underneath still carries ``running`` in the record.  Saying
    // "进行中" about it afterwards is a stale claim -- the run is over and nothing will
    // finish it -- so the badge says what happened instead.  (Measured 2026-09-19: three
    // such badges on a cancelled session, read in the browser after the label fix made
    // them legible.)
    statusLabel:
      runtimeTaskTone(turn.status) === "running" && !runExecuting
        ? L(
            runFinished
              ? "conversation.tone.unfinished"
              : "conversation.tone.unfinishedPaused",
          )
        : undefined,
    body: [
      presentation.narrative || presentation.thinking || conclusionText,
      resultCounts ? `${L("generated.agentResultSummary")}: ${resultCounts}` : "",
      chosenActionText ? `${L("generated.agentIntent")}: ${chosenActionText}` : "",
      finalNextAction || nextAction ? `${L("generated.next")}: ${finalNextAction || nextAction}` : "",
      failureCategory ? `${L("generated.failureAttribution")}: ${failureCategory}` : "",
      finalRepairs.length ? `${L("generated.repairActions")}: ${finalRepairs.slice(0, 2).map((item) => compact(item, 46)).join(" / ")}` : "",
      timeoutHint,
      turn.reflection_required
        ? L(
            reflectionCopyKey(String(turn.status), contextTimeout, contextRetryCount),
          )
        : "",
      turn.judge_required ? L("generated.evidenceJudgeRequired") : "",
      verificationLines,
    ].filter(Boolean).join("\n\n"),
    command,
    time: turn.created_at,
    tags: [
      turn.tool_calls.length ? `${turn.tool_calls.length} ${L("generated.tools")}` : "",
      turn.evidence_ref_ids.length ? `${turn.evidence_ref_ids.length} ${L("generated.evidence")}` : "",
      envelopeRefs.length ? `${envelopeRefs.length} ${L("generated.toolResults")}` : "",
      evidenceJudgements.length ? `${evidenceJudgements.length} ${L("generated.judge")}` : "",
      repairActions.length ? `${repairActions.length} ${L("generated.repair")}` : "",
      verification.total
        ? `${L("conversation.verification.title")} ${verification.total}`
        : "",
      failureCategory,
    ].filter(Boolean),
    refs: turn.evidence_ref_ids.slice(0, 4),
    rawBody: presentation.rawPayload ? rawSummary : undefined,
    presentation,
    toolTurn: turn,
    details: isFinalContract && (findingTitles.length || discoveryValues.length || surfaceUrls.length) ? (
      <div className="tool-turn-details">
        {thoughtBlock}
        {intentBlock}
        {findingTitles.length ? (
          <div className="tool-finding-chips">
            <Typography.Text strong>{L("conversation.stage1.candidateFindings")}</Typography.Text>
            <Space wrap>
              {findingTitles.slice(0, 8).map((title, index) => (
                <Badge key={`finding-${index}`} tone="warn">{compact(title, 56)}</Badge>
              ))}
            </Space>
          </div>
        ) : null}
        {discoveryValues.length ? (
          <div className="tool-finding-chips">
            <Typography.Text strong>{L("generated.assets")}</Typography.Text>
            <Space wrap>
              {discoveryValues.slice(0, 12).map((value, index) => (
                <Badge key={`asset-${index}`} tone="neutral">{compact(value, 44)}</Badge>
              ))}
            </Space>
          </div>
        ) : null}
        {surfaceUrls.length ? (
          <div className="tool-finding-chips">
            <Typography.Text strong>{L("conversation.stage1.urls")}</Typography.Text>
            <Space wrap>
              {surfaceUrls.slice(0, 6).map((url, index) => (
                <Badge key={`url-${index}`} tone="neutral">{compact(url, 48)}</Badge>
              ))}
            </Space>
          </div>
        ) : null}
      </div>
    ) : effectiveToolCalls.length || envelopes.length || envelopeRefs.length || evidenceJudgements.length || repairActions.length ? (
      <div className="tool-turn-details">
        {thoughtBlock}
        {intentBlock}
        <ToolTurnDetails turn={{ ...turn, tool_calls: effectiveToolCalls }} L={L} />
        {evidenceJudgements.length ? (
          <div className="tool-judge-strip">
            {evidenceJudgements.slice(0, 4).map((judgement, index) => {
              const channel = humanizeChannelLabel(judgement.channel_finding_id || judgement.channel || judgement.level || judgement.evidence_level);
              const status = evidenceStatusLabel(cleanText(String(judgement.status || "")), L) || L("generated.pending");
              return (
                <Badge key={`${turn.turn_id}-judge-${index}`} tone={evidenceStatusTone(cleanText(String(judgement.status || "")))}>
                  {compact(channel ? `${channel} · ${status}` : status, 48)}
                </Badge>
              );
            })}
          </div>
        ) : null}
        {repairActions.length ? (
          <div className="tool-repair-list">
            <strong>{L("generated.repairActions")}</strong>
            {repairActions.slice(0, 4).map((action) => (
              <span key={action}>{compact(cleanText(action), 64)}</span>
            ))}
          </div>
        ) : null}
        {envelopeRefs.length ? (
          <div className="tool-ref-strip">
            {envelopeRefs.slice(0, 6).map((ref) => (
              <code key={ref}>{compact(ref, 34)}</code>
            ))}
          </div>
        ) : null}
      </div>
    ) : null,
  };
}

function isInternalPlanningDiagnostic(value: string): boolean {
  const normalized = String(value || "").toLowerCase();
  return (
    normalized.includes("runtimeerror") ||
    normalized.includes("deterministic fallback") ||
    normalized.includes("invalid_llm_fallback") ||
    normalized.includes("intake router") ||
    normalized.includes("router output")
  );
}

function isModelRelevantToolTurn(event: AgentEvent): boolean {
  if (event.event_type !== "agent_runtime.tool_loop_turn_recorded") return false;
  const payload = event.payload || {};
  const toolCalls = Array.isArray(payload.tool_calls) ? payload.tool_calls : [];
  const envelopes = arrayField(payload.tool_result_envelope_refs);
  const evidence = arrayField(payload.evidence_ref_ids);
  const judgements = Array.isArray(payload.evidence_judgements) ? payload.evidence_judgements : [];
  const repairs = arrayField(payload.repair_actions);
  const summary = String(payload.summary || payload.thought_summary || "").trim();
  const isRoutineRunnerMessage = /^recorded provider completed the production agent worker turn/i.test(summary);
  return Boolean(
    toolCalls.length ||
      envelopes.length ||
      evidence.length ||
      judgements.length ||
      repairs.length ||
      (summary && !isRoutineRunnerMessage),
  );
}

function hasConcreteToolObservation(event: AgentEvent): boolean {
  if (event.event_type !== "agent_runtime.tool_loop_turn_recorded") return false;
  const payload = event.payload || {};
  return Boolean(
    (Array.isArray(payload.tool_calls) && payload.tool_calls.length) ||
      arrayField(payload.tool_result_envelope_refs).length ||
      arrayField(payload.evidence_ref_ids).length ||
      (Array.isArray(payload.evidence_judgements) && payload.evidence_judgements.length) ||
      arrayField(payload.repair_actions).length,
  );
}

function dedupeEvents(events: AgentEvent[]): AgentEvent[] {
  return Array.from(new Map(events.map((event) => [event.event_id, event])).values());
}

function latestLifecycleEvents(events: AgentEvent[], prefix: string): AgentEvent[] {
  const latest = new Map<string, AgentEvent>();
  events
    .filter((event) => event.event_type.startsWith(prefix))
    .forEach((event) => {
      const payload = event.payload || {};
      const operationId = prefix.includes("model_call")
        ? `${String(payload.execution_id || "")}:${String(payload.turn_index || "")}`
        : `${String(payload.execution_id || "")}:${String(payload.turn_index || "")}:${String(payload.tool_call_id || payload.tool_id || "")}`;
      const key = operationId === "::" || operationId.endsWith("::") ? event.event_id : operationId;
      latest.set(key, event);
    });
  return [...latest.values()].sort((left, right) => {
    const leftTime = new Date(left.created_at).getTime();
    const rightTime = new Date(right.created_at).getTime();
    return (Number.isNaN(leftTime) ? 0 : leftTime) - (Number.isNaN(rightTime) ? 0 : rightTime);
  });
}
