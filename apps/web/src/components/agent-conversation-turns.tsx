import type { ReactNode } from "react";

import { Badge } from "./ui";
import { compact, runtimeTaskTone } from "../ui-format";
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
import type {
  ActionRequest,
  AgentEvent,
  AgentRuntimeSessionCockpitResponse,
  AgentToolLoopHistoryResponse,
  AgentToolLoopTurnRecord,
  OperatorIntakeHistoryResponse,
  OperatorIntakePlan,
} from "../types";

export type ConversationTurnView = {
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
  rawBody?: string;
};

function parseStructuredAgentSummary(value: string): string {
  const trimmed = String(value || "").trim();
  if (!trimmed) return "";
  const fencedMatch = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(trimmed);
  const candidate = fencedMatch?.[1]?.trim() || trimmed;
  if (!candidate.startsWith("{") || !candidate.endsWith("}")) return "";
  try {
    const payload = JSON.parse(candidate) as Record<string, unknown>;
    for (const key of ["summary", "thought_summary", "chosen_action", "next_action"]) {
      const field = payload[key];
      if (typeof field === "string" && field.trim()) return field.trim();
    }
  } catch {
    return "";
  }
  return "";
}

function isRawAgentPayload(value: string): boolean {
  const trimmed = String(value || "").trim();
  return trimmed.length > 720 || trimmed.startsWith("```") || trimmed.startsWith("{") || trimmed.startsWith("[");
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
}): ConversationTurnView[] {
  const turns: ConversationTurnView[] = [];

  const focusTask = cockpit?.focus_task?.task;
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
        </div>
      ),
    });

  }

  // The Conversation Timeline API already enforces Mission/Conversation
  // lineage.  Do not reconstruct scope here from run_id or missing fields;
  // that was the source of cross-session event leakage in the legacy UI.
  const scopedEvents = events.filter((event) => isOperationalConversationEvent(event.event_type));
  const operationEvents = compactOperationalEvents(scopedEvents);
  const milestoneEvents = operationEvents.filter((event) => event.event_type !== "agent_runtime.tool_loop_turn_recorded");
  const observedToolEvents = operationEvents.filter(isModelRelevantToolTurn);
  const concreteToolEvents = observedToolEvents.filter(hasConcreteToolObservation);
  const summaryToolEvents = observedToolEvents.filter((event) => !hasConcreteToolObservation(event));
  // Keep the task narrative useful: concrete stage transitions and actual
  // observations should not disappear behind routine no-op worker turns.
  // Full scheduler/heartbeat history remains available in diagnostics.
  const narrativeEvents = dedupeEvents([
    ...milestoneEvents.slice(-4),
    ...summaryToolEvents.slice(-5),
    ...concreteToolEvents.slice(-8),
  ]).sort((left, right) => {
    const leftTime = new Date(left.created_at).getTime();
    const rightTime = new Date(right.created_at).getTime();
    return (Number.isNaN(leftTime) ? 0 : leftTime) - (Number.isNaN(rightTime) ? 0 : rightTime);
  });
  narrativeEvents.forEach((event) => {
    turns.push(eventToConversationTurn(event, L));
  });

  const toolTurns = toolLoop?.turns || (cockpit?.latest_tool_loop ? [cockpit.latest_tool_loop] : []);
  const visibleTurnIds = new Set(turns.map((turn) => turn.id));
  toolTurns.filter((turn) => !visibleTurnIds.has(turn.turn_id)).slice(-6).forEach((turn) => {
    turns.push(toolTurnToView(turn, L));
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

  return turns;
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
    "assets.ingested",
    "web_surface.assessed",
    "targets.selected",
    "host_run.prepared",
    "host_runs.prepared",
    "action_request.execution_failed",
    "handoffs.previewed",
    "agent_runtime.host_stage_run_completed",
    "agent_runtime.host_stage_materialized",
    "agent_runtime.tool_loop_turn_recorded",
    "agent_runtime.model_call_queued",
    "agent_runtime.model_call_started",
    "agent_runtime.model_call_completed",
    "agent_runtime.model_call_failed",
    "agent_runtime.tool_call_started",
    "agent_runtime.tool_call_completed",
    "agent_runtime.tool_call_failed",
    "agent_runtime.tool_call_waiting_user",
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

export function eventToConversationTurn(event: AgentEvent, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): ConversationTurnView {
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
        tool_calls: toolCalls,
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
    );
  }

  if (eventType.startsWith("agent_runtime.model_call_")) {
    const status = cleanText(String(payload.status || eventType.replace("agent_runtime.model_call_", "")));
    const provider = cleanText(String(payload.provider || ""));
    const model = cleanText(String(payload.model || ""));
    const summary = cleanText(String(payload.summary || payload.error_message || ""));
    const duration = Number(payload.duration_ms || 0);
    const cacheStatus = cleanText(String(payload.cache_status || "unknown"));
    const errorType = cleanText(String(payload.error_type || ""));
    const failed = status === "failed";
    return {
      id: event.event_id,
      role: "agent",
      title: eventTypeLabel(eventType, L),
      tone: failed ? "warn" : status === "completed" ? "ok" : "ready",
      body: [
        summary || L("cockpit.activity.modelCallProgress"),
        failed && errorType ? `${L("cockpit.activity.errorType")}: ${errorType}` : "",
      ].filter(Boolean).join("\n"),
      time: event.created_at,
      tags: [
        [provider, model].filter(Boolean).join(" / "),
        duration > 0 ? `${duration} ms` : "",
        cacheStatus && cacheStatus !== "unknown" ? `${L("cockpit.activity.cache")} ${cacheStatus}` : "",
      ].filter(Boolean),
    };
  }

  if (eventType.startsWith("agent_runtime.tool_call_")) {
    const status = cleanText(String(payload.status || eventType.replace("agent_runtime.tool_call_", "")));
    const tool = cleanText(String(payload.tool_id || L("generated.tool")));
    const summary = cleanText(String(payload.summary || payload.error_message || ""));
    const duration = Number(payload.duration_ms || 0);
    return {
      id: event.event_id,
      role: "tool",
      title: eventTypeLabel(eventType, L),
      tone: status === "failed" ? "warn" : status === "completed" ? "ok" : "ready",
      body: summary || L("cockpit.activity.toolCallProgress"),
      time: event.created_at,
      tags: [tool, duration > 0 ? `${duration} ms` : "", statusLabel(status, L)].filter(Boolean),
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
    return {
      id: event.event_id,
      role: "agent",
      title: L("generated.hostAgentStageUpdate"),
      tone: status.includes("fail") ? "warn" : "ok",
      body: L("generated.hostAgentCompletedTheStageWithStatus", { value1: phase, value2: statusLabel(status, L) }),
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
    const summary = cleanText(String(payload.summary || payload.verdict || payload.reason || payload.next_action || ""));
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

export function toolTurnToView(turn: AgentToolLoopTurnRecord, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): ConversationTurnView {
  const primaryTool = turn.tool_calls[0] || {};
  const command = toolCommand(primaryTool);
  const rawSummary = turn.summary || turn.thought_summary || turn.chosen_action || "";
  const structuredSummary = parseStructuredAgentSummary(rawSummary);
  const rawPayload = isRawAgentPayload(rawSummary);
  const summary = rawPayload && !structuredSummary
    ? L("generated.agentExecutionSummary")
    : agentSummaryLabel(structuredSummary || rawSummary || L("generated.toolObservationRecorded.5ac83d9f"), L);
  const nextAction = turn.next_action ? nextActionLabel(String(turn.next_action), L) : "";
  const failureCategory = turn.failure_attribution?.category ? failureCategoryLabel(String(turn.failure_attribution.category), L) : "";
  const envelopeRefs = turn.tool_result_envelope_refs ?? [];
  const repairActions = turn.repair_actions ?? [];
  const evidenceJudgements = turn.evidence_judgements ?? [];
  return {
    id: turn.turn_id,
    role: "tool",
    title: L("generated.toolExecutionTurn", { value1: turn.turn_index }),
    tone: runtimeTaskTone(turn.status),
    body:
      `${L("generated.agentIntent")}: ${summary}\n\n` +
      (nextAction ? `${L("generated.next")}: ${nextAction}\n` : "") +
      (failureCategory ? `${L("generated.failureAttribution")}: ${failureCategory}\n` : "") +
      (evidenceJudgements.length ? `${L("generated.evidenceJudge.2a3356fd")}: ${evidenceJudgements.length}\n` : "") +
      (repairActions.length ? `${L("generated.repairActions")}: ${repairActions.slice(0, 2).map((item) => compact(cleanText(item), 42)).join(" / ")}\n` : "") +
      (turn.reflection_required ? `${L("generated.repairRequired")}\n` : "") +
      (turn.judge_required ? `${L("generated.evidenceJudgeRequired")}\n` : ""),
    command,
    time: turn.created_at,
    tags: [
      `${turn.tool_calls.length} ${L("generated.tools")}`,
      `${turn.evidence_ref_ids.length} ${L("generated.evidence")}`,
      envelopeRefs.length ? `${envelopeRefs.length} ${L("generated.toolResults")}` : "",
      evidenceJudgements.length ? `${evidenceJudgements.length} ${L("generated.judge")}` : "",
      repairActions.length ? `${repairActions.length} ${L("generated.repair")}` : "",
      failureCategory,
    ].filter(Boolean),
    refs: turn.evidence_ref_ids.slice(0, 4),
    rawBody: rawPayload ? rawSummary : undefined,
    details: turn.tool_calls.length || envelopeRefs.length || evidenceJudgements.length || repairActions.length ? (
      <div className="tool-turn-details">
        {turn.tool_calls.length ? (
          <div className="tool-call-list">
            {turn.tool_calls.slice(0, 5).map((call, index) => (
              <div className="tool-call-card" key={`${turn.turn_id}-tool-${index}`}>
                <div className="tool-call-head">
                  <strong>{compact(toolName(call), 42)}</strong>
                  <Badge tone={runtimeTaskTone(toolStatus(call))}>{statusLabel(toolStatus(call), L)}</Badge>
                </div>
                {toolCommand(call) ? <code>{compact(toolCommand(call), 150)}</code> : null}
                {toolInputSummary(call) ? <span>{compact(toolInputSummary(call), 140)}</span> : null}
                {toolOutputSummary(call) ? <small>{compact(toolOutputSummary(call), 160)}</small> : null}
              </div>
            ))}
          </div>
        ) : null}
        {evidenceJudgements.length ? (
          <div className="tool-judge-strip">
            {evidenceJudgements.slice(0, 4).map((judgement, index) => {
              const level = cleanText(String(judgement.level || judgement.evidence_level || L("generated.evidence")));
              const status = cleanText(String(judgement.status || L("generated.pending")));
              return (
                <Badge key={`${turn.turn_id}-judge-${index}`} tone={status.includes("accepted") || status.includes("通过") ? "ok" : status.includes("needs") || status.includes("缺") ? "warn" : "neutral"}>
                  {compact(`${level} · ${status}`, 48)}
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
