import type { ReactNode } from "react";

import { Badge } from "./ui";
import { compact, runtimeTaskTone } from "../ui-format";
import { actionRequestPresentation } from "../product/action-request-presentation";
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
};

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
  L: (zh: string, en: string) => string;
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
      title: L("你", "You"),
      body: cleanText(plan.normalized_goal) || promptValue.trim() || L("已通过表单配置任务参数。", "The task is configured through the form."),
      tags: [L("授权输入", "authorized input")],
    });
  }

  const hasPlanSummaryInHistory = visibleHistory.some((item) => item.event_type === "operator_intake.planned");
  const showPlanInConversation = Boolean(plan && !taskCreated && !hasPlanSummaryInHistory);

  if (plan && showPlanInConversation) {
    const userWarnings = plan.warnings.filter((warning) => !isInternalPlanningDiagnostic(warning));
    const reviewNotes = [
      ...userWarnings.map((warning) => `${L("提醒", "Warning")}: ${cleanText(warning)}`),
      ...plan.blockers.map((blocker) => `${L("阻断", "Blocker")}: ${cleanText(blocker)}`),
    ];
    turns.push({
      id: `plan-${plan.plan_id}`,
      role: "agent",
      title: L("Agent 规划摘要", "Agent planning summary"),
      tone: plan.blockers.length ? "warn" : "ok",
      body:
        `${cleanText(plan.normalized_goal)}\n\n` +
        `${L("推荐起点", "Recommended start")}: ${phaseLabel(plan.start_phase, L)}\n` +
        `${L("任务意图", "Intent")}: ${intentLabel(plan.inferred_intent, L)}\n` +
        `${L("决策依据", "Decision basis")}: ${L("目标类型、Scope、Knowledge/Skills 配置和当前风险模式。", "Target type, scope, Knowledge/Skills settings and current risk mode.")}` +
        (reviewNotes.length ? `\n\n${reviewNotes.join("\n")}` : ""),
      tags: [
        `${L("目标", "targets")} ${plan.targets.length}`,
        `${L("置信度", "confidence")} ${plan.intake_route.routing_confidence.toFixed(2)}`,
        roleLabel(plan.runtime_config.selected_entry_role, L),
        `Knowledge ${enabledLabel(plan.runtime_config.knowledge_default, L)}`,
        `Skills ${skillModeLabel(plan.runtime_config.skill_loading_default, L)}`,
      ],
      details: (
        <div className="inline-card-grid">
          {plan.targets.slice(0, 4).map((target) => (
            <div className="mini-target-card" key={`${target.target_type}-${target.value}-${target.port || ""}`}>
              <strong>{targetTypeLabel(target.target_type, L)}</strong>
              <span>{target.value}{target.port ? `:${target.port}` : ""}</span>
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
  operationEvents.slice(-5).forEach((event) => {
    turns.push(eventToConversationTurn(event, L));
  });

  const toolTurns = toolLoop?.turns || (cockpit?.latest_tool_loop ? [cockpit.latest_tool_loop] : []);
  toolTurns.slice(-6).forEach((turn) => {
    turns.push(toolTurnToView(turn, L));
  });

  actions.slice(0, 3).forEach((action) => {
    const presentation = actionRequestPresentation(action, L);
    turns.push({
      id: `action-${action.action_request_id}`,
      role: "gate",
      title: presentation.title,
      tone: action.risk === "high" ? "danger" : "warn",
      body: presentation.description,
      tags: [statusLabel(action.status, L), presentation.riskLabel].filter(Boolean),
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
    "agent_runtime.host_stage_run_completed",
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
    const semanticType = event.event_type === "host_run.prepared"
      ? "host_runs.prepared"
      : event.event_type === "agent_runtime.host_graph_forked"
        ? "agent_runtime.session_forked"
        : event.event_type;
    const key = singletonTypes.has(event.event_type) || semanticType === "agent_runtime.session_forked"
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

export function eventToConversationTurn(event: AgentEvent, L: (zh: string, en: string) => string): ConversationTurnView {
  const payload = event.payload || {};
  const eventType = event.event_type;
  const actor = actorLabel(event.actor, L);
  const baseTags = [actor, eventTypeLabel(eventType, L)].filter(Boolean);

  if (eventType === "operator.message") {
    return {
      id: event.event_id,
      role: "operator",
      title: L("你", "You"),
      body: cleanText(String(payload.message || payload.operator_message || "")),
      time: event.created_at,
      tags: [L("任务消息", "Mission message")],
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
      title: L("Web 探测执行", "Web surface probe"),
      tone: findingCount ? "ready" : "ok",
      body:
        L(
          `Web Asset Agent 已对 ${assetCount || 1} 个已批准资产执行非破坏性 Web/API 探测，观测到 ${urlCount} 个 URL，候选发现 ${findingCount} 条。`,
          `Web Asset Agent ran non-destructive Web/API probing for ${assetCount || 1} approved asset(s), observed ${urlCount} URL(s), and produced ${findingCount} candidate finding(s).`,
        ) +
        "\n\n" +
        L(
          dryRun
            ? `当前为 dry-run：已生成 ${plannedCommands} 条计划工具动作，尚未调用 Kali 实机工具。`
            : `已记录工具执行结果；详细输出保留在证据和高级详情中。`,
          dryRun
            ? `Dry-run mode: ${plannedCommands} planned tool action(s) were produced; Kali tools were not invoked.`
            : "Tool results were recorded; full output stays in evidence and advanced details.",
        ),
      time: event.created_at,
      tags: [...baseTags, dryRun ? "dry-run" : L("已执行", "executed"), `${plannedCommands} ${L("个工具动作", "tool actions")}`],
      details: (
        <div className="tool-call-list compact">
          {plannedCommands ? (
            <div className="tool-call-card">
              <strong>{L("计划工具链", "Planned toolchain")}</strong>
              <span>{L("httpx / tlsx / wafw00f / nuclei safe templates 等按配置编排。", "httpx / tlsx / wafw00f / nuclei safe templates are orchestrated by configuration.")}</span>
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
      title: L("目标已由用户选择", "Targets selected"),
      tone: "ok",
      body: L(
        `已选择 ${assetIds.length || 1} 个资产进入下一步。后续执行会锁定在已确认目标范围内。`,
        `${assetIds.length || 1} asset(s) selected for the next step. Execution remains locked to the approved scope.`,
      ),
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
      title: L("Host Handoff 预览", "Host handoff preview"),
      tone: "ready",
      body: L(
        `已为 ${targets.join(", ") || "所选资产"} 生成 Host 交接预览，共 ${handoffs.length || 1} 个交接包。请确认目标、Scope、模型和证据覆盖后再创建 Host run。`,
        `Prepared Host handoff preview for ${targets.join(", ") || "selected assets"} with ${handoffs.length || 1} handoff package(s). Review target, scope, model and evidence coverage before creating Host runs.`,
      ),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "host_run.prepared" || eventType === "host_runs.prepared") {
    const target = payload.target && typeof payload.target === "object" ? (payload.target as Record<string, unknown>) : {};
    const targetValue = String(target.host || target.ip || target.url || L("所选目标", "selected target"));
    const executionRequested = Boolean(payload.execution_requested);
    return {
      id: event.event_id,
      role: "agent",
      title: L("Host run 已准备", "Host run prepared"),
      tone: executionRequested ? "ready" : "warn",
      body: L(
        `已为 ${targetValue} 准备 Stage 2 Host run。当前尚未启动真实深测，继续前请确认 Host Agent 模型、目标范围和风险模式。`,
        `Stage 2 Host run is prepared for ${targetValue}. Real Host execution has not started yet; confirm Host Agent model, scope and risk mode before continuing.`,
      ),
      time: event.created_at,
      tags: [...baseTags, executionRequested ? L("已请求执行", "execution requested") : L("等待启动", "waiting to start")],
    };
  }

  if (eventType === "agent_runtime.host_stage_materialized") {
    const createdCount = arrayField(payload.created_task_ids).length;
    return {
      id: event.event_id,
      role: "system",
      title: L("Host proof-loop 已生成", "Host proof-loop materialized"),
      tone: "ready",
      body: L(
        `Host Agent 已生成 ${createdCount || 13} 个 proof-loop 阶段节点，包括服务复核、漏洞假设、安全验证、PoC 策略、Human Gate、Command Primitive 和报告沉淀。`,
        `Host Agent materialized ${createdCount || 13} proof-loop node(s), including service recheck, hypothesis, safe validation, PoC strategy, Human Gate, Command Primitive and reporting.`,
      ),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "assets.ingested") {
    const assetCount = numberField(payload, "asset_count", "candidate_asset_count", "assets");
    return {
      id: event.event_id,
      role: "agent",
      title: L("候选资产已导入", "Candidate assets imported"),
      tone: "ok",
      body: L(
        `已导入 ${assetCount || 1} 个候选资产，等待归属判断、Scope 审批和 Web/API 攻击面识别。`,
        `${assetCount || 1} candidate asset(s) imported and ready for ownership review, scope approval and Web/API surface analysis.`,
      ),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "action_request.execution_failed") {
    const error = cleanText(String(payload.error || payload.message || ""));
    return {
      id: event.event_id,
      role: "agent",
      title: L("Agent 恢复失败", "Agent resume failed"),
      tone: "warn",
      body: error
        ? L(`本次恢复没有完成：${error}。人工确认仍保留，可修正后重试。`, `This resume did not complete: ${error}. The Human Gate remains available for a corrected retry.`)
        : L("本次恢复没有完成。人工确认仍保留，可修正后重试。", "This resume did not complete. The Human Gate remains available for retry."),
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
      title: L("Host Agent 阶段更新", "Host Agent stage update"),
      tone: status.includes("fail") ? "warn" : "ok",
      body: L(`Host Agent 已完成 ${phase} 阶段，本轮状态为 ${status}。`, `Host Agent completed the ${phase} stage with status ${status}.`),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (["agent_runtime.host_graph_forked", "agent_runtime.session_forked"].includes(eventType)) {
    return {
      id: event.event_id,
      role: "agent",
      title: L("已创建独立任务分支", "Independent mission branch created"),
      tone: "ready",
      body: L("已从当前 checkpoint 创建独立会话分支；原会话和分支会继续分别记录后续消息、Gate、证据与报告。", "An isolated conversation branch was created from the current checkpoint; future messages, gates, evidence and reports are tracked independently."),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (["agent_runtime.session_paused", "agent_runtime.session_continued"].includes(eventType)) {
    const resumed = eventType.endsWith("continued");
    return {
      id: event.event_id,
      role: "system",
      title: resumed ? L("任务已继续", "Mission resumed") : L("任务已暂停", "Mission paused"),
      tone: resumed ? "ok" : "warn",
      body: resumed
        ? L("Agent 已从持久化状态继续执行。", "The Agent resumed from its durable state.")
        : L("Agent 已在当前状态暂停，可稍后继续或从 checkpoint 创建分支。", "The Agent is paused at its current state and can be resumed or forked later."),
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
        ? L("Evidence Judge 已复核本轮观察与结论。", "Evidence Judge reviewed the current observations and claim.")
        : L("Agent 已完成失败归因并生成修复路径。", "The Agent completed failure attribution and produced a repair path.")),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "knowledge.search.completed") {
    return {
      id: event.event_id,
      role: "agent",
      title: L("Knowledge 检索完成", "Knowledge retrieval completed"),
      tone: "ok",
      body: L("已将与当前阶段相关且带引用的知识结果加入任务上下文。", "Relevant cited Knowledge results were added to the current mission context."),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (["skill.recommendation.completed", "skill.draft.created", "skill.published"].includes(eventType)) {
    return {
      id: event.event_id,
      role: "agent",
      title: eventType === "skill.published" ? L("Skill 已发布", "Skill published") : eventType === "skill.draft.created" ? L("Skill 草稿已生成", "Skill draft created") : L("Skill 推荐已更新", "Skill recommendations updated"),
      tone: "ready",
      body: L("任务经验已进入可审核、加载和跨任务复用的 Skill 流程。", "Mission experience is now available for Skill review, loading and cross-run reuse."),
      time: event.created_at,
      tags: baseTags,
    };
  }

  if (eventType === "report.generated") {
    return {
      id: event.event_id,
      role: "agent",
      title: L("任务报告已生成", "Mission report generated"),
      tone: "ready",
      body: L("报告阅读版和完整审计详情已保存，可从报告中心打开。", "The readable report and full audit details are available in Reports."),
      time: event.created_at,
      tags: baseTags,
    };
  }

  return {
    id: event.event_id,
    role: "system",
    title: eventTypeLabel(eventType, L),
    tone: "neutral",
    body: L("事件已记录，完整字段已保留在报告与高级审计详情中。", "Event recorded. Full fields are available in Reports and advanced audit details."),
    time: event.created_at,
    tags: baseTags,
  };
}

export function toolTurnToView(turn: AgentToolLoopTurnRecord, L: (zh: string, en: string) => string): ConversationTurnView {
  const primaryTool = turn.tool_calls[0] || {};
  const command = toolCommand(primaryTool);
  const summary = cleanText(turn.summary || turn.thought_summary || turn.chosen_action || L("工具观察已记录。", "Tool observation recorded."));
  const nextAction = turn.next_action ? nextActionLabel(String(turn.next_action), L) : "";
  const failureCategory = turn.failure_attribution?.category ? failureCategoryLabel(String(turn.failure_attribution.category), L) : "";
  const envelopeRefs = turn.tool_result_envelope_refs ?? [];
  const repairActions = turn.repair_actions ?? [];
  const evidenceJudgements = turn.evidence_judgements ?? [];
  return {
    id: turn.turn_id,
    role: "tool",
    title: L(`工具执行与观察 · 第 ${turn.turn_index} 轮`, `Tool execution · turn ${turn.turn_index}`),
    tone: runtimeTaskTone(turn.status),
    body:
      `${L("Agent 意图", "Agent intent")}: ${summary}\n\n` +
      (nextAction ? `${L("下一步", "Next")}: ${nextAction}\n` : "") +
      (failureCategory ? `${L("失败归因", "Failure attribution")}: ${failureCategory}\n` : "") +
      (evidenceJudgements.length ? `${L("证据裁判", "Evidence judge")}: ${evidenceJudgements.length}\n` : "") +
      (repairActions.length ? `${L("修复动作", "Repair actions")}: ${repairActions.slice(0, 2).map((item) => compact(cleanText(item), 42)).join(" / ")}\n` : "") +
      (turn.reflection_required ? `${L("需要失败修复", "Repair required")}\n` : "") +
      (turn.judge_required ? `${L("需要证据裁判", "Evidence judge required")}\n` : ""),
    command,
    time: turn.created_at,
    tags: [
      `${turn.tool_calls.length} ${L("个工具", "tools")}`,
      `${turn.evidence_ref_ids.length} Evidence`,
      envelopeRefs.length ? `${envelopeRefs.length} ToolResult` : "",
      evidenceJudgements.length ? `${evidenceJudgements.length} Judge` : "",
      repairActions.length ? `${repairActions.length} ${L("修复", "repair")}` : "",
      failureCategory,
    ].filter(Boolean),
    refs: turn.evidence_ref_ids.slice(0, 4),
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
              const level = cleanText(String(judgement.level || judgement.evidence_level || L("证据", "evidence")));
              const status = cleanText(String(judgement.status || L("待判断", "pending")));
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
            <strong>{L("修复动作", "Repair actions")}</strong>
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

export function numberField(payload: Record<string, unknown>, ...keys: string[]): number {
  for (const key of keys) {
    const value = payload[key];
    if (Array.isArray(value)) return value.length;
    if (typeof value === "number") return value;
    if (typeof value === "string" && value.trim() && !Number.isNaN(Number(value))) return Number(value);
  }
  return 0;
}

export function arrayField(value: unknown): string[] {
  if (Array.isArray(value)) return value.map((item) => String(item)).filter(Boolean);
  if (typeof value === "string" && value.trim()) return [value.trim()];
  return [];
}

export function journeyStageIndex(phase: string, taskCreated: boolean, hasPlan: boolean): number {
  const normalized = phase.toLowerCase();
  if (normalized.includes("report") || normalized.includes("skill") || normalized.includes("knowledge_distill")) return 4;
  if (normalized.includes("host") || normalized.includes("proof") || normalized.includes("command_primitive") || normalized.includes("poc")) return 3;
  if (normalized.includes("approval") || normalized.includes("review") || normalized.includes("gate") || normalized.includes("scope")) return 2;
  if (
    normalized.includes("asset") ||
    normalized.includes("surface") ||
    normalized.includes("recon") ||
    normalized.includes("dns") ||
    normalized.includes("waf") ||
    normalized.includes("validation")
  ) {
    return 1;
  }
  if (taskCreated && !hasPlan) return 1;
  return 0;
}

export function eventTypeLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    "engagement.created": L("任务已创建", "Engagement created"),
    "assets.ingested": L("候选资产已导入", "Candidate assets imported"),
    "operator_intake.committed": L("入口方案已确认", "Intake plan confirmed"),
    "operator_intake.planned": L("入口方案已生成", "Intake plan prepared"),
    "agent.runtime.task.created": L("Agent 任务已创建", "Agent task created"),
    "agent.runtime.session.created": L("Agent 会话已创建", "Agent session created"),
    "agent.runtime.task.updated": L("Agent 任务已更新", "Agent task updated"),
    "agent.runtime.tool_loop.turn": L("工具观察已记录", "Tool observation recorded"),
    "knowledge.search.completed": L("Knowledge 检索完成", "Knowledge search completed"),
    "skill.recommendation.completed": L("Skill 推荐完成", "Skill recommendation completed"),
    "host.run.created": L("Host 深测任务已创建", "Host run created"),
    "report.generated": L("报告已生成", "Report generated"),
    "agent_runtime.task_created": L("Agent 子任务已创建", "Agent subtask created"),
    "agent_runtime.host_stage_materialized": L("Host proof-loop 已生成", "Host proof-loop materialized"),
    "web_surface.assessed": L("Web 探测完成", "Web surface assessed"),
    "targets.selected": L("目标已选择", "Targets selected"),
    "handoffs.previewed": L("Host 交接预览已生成", "Host handoff previewed"),
    "host_run.prepared": L("Host run 已准备", "Host run prepared"),
    "host_runs.prepared": L("Host runs 已准备", "Host runs prepared"),
    "mission.created": L("任务已创建", "Mission created"),
    "conversation.created": L("会话已创建", "Conversation created"),
    "graph_run.created": L("Agent Graph 已创建", "Agent Graph created"),
    "action_request.created": L("等待人工确认", "Human review requested"),
    "action_request.decided": L("人工确认已处理", "Human review decided"),
    "action_request.execution_started": L("正在恢复 Agent", "Resuming Agent"),
    "action_request.execution_failed": L("Agent 恢复失败", "Agent resume failed"),
    "action_request.completed": L("确认操作已完成", "Reviewed action completed"),
    "agent_framework.graph_run": L("Agent Graph 已推进", "Agent Graph advanced"),
    "agent_runtime.host_stage_run_completed": L("Host Agent 已推进", "Host Agent advanced"),
    "agent_runtime.host_graph_forked": L("Host 会话已分叉", "Host conversation forked"),
    "agent_runtime.session_paused": L("会话已暂停", "Conversation paused"),
    "agent_runtime.session_continued": L("会话已继续", "Conversation continued"),
    "agent_runtime.session_forked": L("会话已分叉", "Conversation forked"),
    "operator.message": L("用户消息", "Operator message"),
  };
  return labels[value || ""] || cleanText(value || "");
}

export function actorLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    operator: L("用户", "Operator"),
    control_plane: L("控制面", "Control Plane"),
    supervisor: "Supervisor",
    web_asset_intelligence: L("Web Asset Agent", "Web Asset Agent"),
    web_asset_agent: L("Web Asset Agent", "Web Asset Agent"),
    host_pentest: L("Host Pentest Agent", "Host Pentest Agent"),
    evidence_judge: "Evidence Judge",
    skill_distiller: "Skill Distiller",
    knowledge: "Knowledge",
    runtime: L("运行时", "Runtime"),
    worker_pool: L("后台执行", "Background execution"),
  };
  return labels[value || ""] || cleanText(value || "");
}

export function conversationSummaryLabel(
  summary: string | null | undefined,
  eventType: string | null | undefined,
  L: (zh: string, en: string) => string,
): string {
  const raw = String(summary || "");
  const text = cleanText(raw);
  if (!text) return "";

  if (eventType === "engagement.created") {
    const roots = (/scope roots:\s*(.+)$/i.exec(raw)?.[1]?.trim() || "").replace(/\.$/, "");
    return L(`已创建任务，授权根范围：${roots || "未记录"}。`, text);
  }

  if (eventType === "assets.ingested") {
    const assetCount = /Candidate assets ingested:\s*(\d+)/i.exec(raw)?.[1] || "0";
    const boundaryCount = /boundary assessments recorded:\s*(\d+)/i.exec(raw)?.[1] || /boundary records=(\d+)/i.exec(raw)?.[1] || "0";
    return L(`已导入 ${assetCount} 个候选资产，并记录 ${boundaryCount} 条边界判断。`, text);
  }

  if (eventType === "operator_intake.committed") {
    const goal = /Operator intake committed:\s*(.*?);\s*start=/i.exec(raw)?.[1]?.trim();
    const start = /start=([^;]+)/i.exec(raw)?.[1]?.trim();
    const intent = /intent=([^;]+)/i.exec(raw)?.[1]?.trim();
    const targets = /targets=(\d+)/i.exec(raw)?.[1]?.trim();
    return L(
      `已确认入口方案：${goal || "任务目标已记录"}\n\n起点：${phaseLabel(start, L)}；意图：${intentLabel(intent, L)}；目标：${targets || "0"} 个。`,
      text,
    );
  }

  return text;
}

export function cleanText(value?: string | null): string {
  if (!value) return "";
  return String(value)
    .replace(
      /Keep attempted, candidate, vulnerability, command primitive, L4 and L5 claims distinct\./gi,
      "区分尝试执行、候选信号、漏洞成立、Command Primitive、L4 和 L5 证据层级。",
    )
    .replace(
      /Review Host context, model budget, Skills, Knowledge and tool manifest; then explicitly start the Host runtime\./gi,
      "检查 Host 上下文、模型预算、Skills、Knowledge 和工具清单，然后启动 Host 运行。",
    )
    .replace(
      /Use L1 service facts plus cited Knowledge\/Skills for hypothesis generation\./gi,
      "结合 L1 服务事实、Knowledge 引用和 Skills 生成漏洞假设。",
    )
    .replace(
      /Review ownership\/risk flags, then approve in-scope assets or reject out-of-scope assets\./gi,
      "复核资产归属和风险标记，然后批准范围内资产或排除范围外资产。",
    )
    .replace(
      /Start prepared Host runs only after checking target, scope, model provider and risk mode\./gi,
      "检查目标、Scope、模型供应商和风险模式后，再启动已准备的 Host run。",
    )
    .replace(
      /Configure the model provider key before starting real Host Agent runs\./gi,
      "启动真实 Host Agent 前，请先配置模型供应商 API Key。",
    )
    .replace(
      /Start or resume the Host runtime explicitly after reviewing this Host stage plan\./gi,
      "复核该 Host 阶段计划后，再明确启动或恢复 Host runtime。",
    )
    .replace(
      /Keep this node planned until prerequisite Host stage facts are available\./gi,
      "等待前置 Host 阶段事实满足后再推进该节点。",
    )
    .replace(
      /Review runtime context, model budget and tool catalog, then explicitly start Host run/gi,
      "复核运行上下文、模型预算和工具清单后，再明确启动 Host run",
    )
    .replace(
      /Retrieve cited knowledge and avoid injecting uncited raw web content into executable commands\./gi,
      "检索带引用的知识，避免把未引用的原始网页内容直接注入可执行命令。",
    )
    .replace(
      /Recommend approved Skills before execution; distill successful evidence-backed paths after runs\./gi,
      "执行前推荐已审核 Skills；运行后把有证据支撑的成功路径沉淀为 Skill。",
    )
    .replace(
      /Probe approved Web\/domain assets for HTTP\/Web\/API\/admin\/login\/exposure surface when the Supervisor selects the Web path\./gi,
      "当 Supervisor 选择 Web 路径时，对已批准 Web/域名资产执行 HTTP、Web、API、后台、登录和暴露面探测。",
    )
    .replace(/invalid_llm_fallback/g, "本地规划器")
    .replace(/deterministic_fallback/g, "本地规划器")
    .replace(/Domain-like target in operator request\./g, "从你的描述中识别到的域名目标。")
    .replace(/URL was explicitly supplied by the operator\./g, "你明确提供的 URL。")
    .replace(/IP address was explicitly supplied\./g, "你明确提供的 IP。")
    .replace(/Port was supplied near a host\/IP target\./g, "你在目标附近提供了端口线索。")
    .replace(/Port was supplied as part of a URL\./g, "URL 中包含端口线索。")
    .replace(/CIDR notation was explicitly supplied\./g, "你明确提供的 CIDR 范围。")
    .replace(/ASN notation was explicitly supplied\./g, "你明确提供的 ASN。")
    .replace(/llm_supervisor/g, "LLM Supervisor")
    .replace(/web_surface_assessment/g, "Web/API 攻击面识别")
    .replace(/asset_discovery/g, "资产发现")
    .replace(/host_pentest_direct_review/g, "Host 深测起点")
    .replace(/scope_confirmation/g, "Scope 确认")
    .replace(/operator_intake:commit/g, "确认并创建任务")
    .replace(/assets:approve_or_reject/g, "审核候选资产")
    .replace(/passive-discovery:run/g, "执行资产发现")
    .replace(/web-surface:probe/g, "执行 Web 安全探测")
    .replace(/handoffs:preview/g, "预览 Host 交接")
    .replace(/host-runs:prepare/g, "准备 Host 深测")
    .trim();
}

export function phaseLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    auto: L("由 Agent 判断", "Agent decides"),
    intake: L("任务规划", "Task planning"),
    operator_intake: L("任务规划", "Task planning"),
    asset_discovery: L("资产发现", "Asset discovery"),
    scope_confirmation: L("Scope 确认", "Scope confirmation"),
    asset_review: L("资产审核", "Asset review"),
    external_asset_discovery: L("外部资产发现", "External asset discovery"),
    passive_recon: L("被动发现", "Passive recon"),
    dns_ownership: L("DNS 与归属判断", "DNS & ownership"),
    web_surface: L("Web 攻击面", "Web surface"),
    technology_waf: L("技术栈与 WAF/CDN", "Technology & WAF/CDN"),
    safe_validation: L("安全验证", "Safe validation"),
    web_surface_assessment: L("Web/API 攻击面识别", "Web/API surface assessment"),
    web_surface_coverage: L("Web/API 攻击面复核", "Web/API surface review"),
    target_selection: L("目标选择", "Target selection"),
    stage2_handoff: L("Host 交接", "Host handoff"),
    host_handoff: L("Host 交接", "Host handoff"),
    host_pentest: L("Host 深测", "Host pentest"),
    host_pentest_direct_review: L("Host 深测起点", "Host pentest start"),
    host_run_start: L("Host 运行准备", "Host run start"),
    host_pentest_running: L("Host 深测执行中", "Host pentest running"),
    host_run_review: L("Host 运行复核", "Host run review"),
    host_context_bootstrap: L("Host 上下文启动", "Host context bootstrap"),
    l1_service_recheck: L("L1 服务复核", "L1 service recheck"),
    l2_hypothesis_generation: L("L2 漏洞假设", "L2 hypothesis"),
    l3_safe_validation: L("L3 安全验证", "L3 safe validation"),
    poc_strategy_selection: L("PoC 策略选择", "PoC strategy"),
    host_high_risk_gate: L("高风险确认", "High-risk gate"),
    command_primitive_verification: L("Command Primitive 验证", "Command Primitive validation"),
    l4_control_validation: L("L4 控制验证", "L4 control validation"),
    l5_impact_validation: L("L5 影响验证", "L5 impact validation"),
    host_evidence_judge: L("证据裁判", "Evidence Judge"),
    host_repair_reflection: L("失败归因与修复", "Repair reflection"),
    host_checkpoint_resume: L("Checkpoint 恢复", "Checkpoint resume"),
    host_report_recovery: L("报告与恢复沉淀", "Report and recovery"),
    knowledge_retriever: L("Knowledge 检索", "Knowledge retrieval"),
    skill_loader: L("Skill 加载", "Skill loading"),
    evidence_judge: L("证据判定", "Evidence judge"),
    proof_loop: L("证据验证循环", "Proof loop"),
    command_primitive: L("Command Primitive 验证", "Command Primitive validation"),
    report: L("报告生成", "Reporting"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function intentLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    external_asset_discovery: L("外部资产发现", "External asset discovery"),
    web_surface_assessment: L("Web/API 攻击面识别", "Web/API surface assessment"),
    direct_host_pentest_review: L("直接 Host 深测", "Direct Host pentest"),
    mixed_or_unclear: L("混合或待澄清", "Mixed or unclear"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function targetTypeLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    root_domain: L("根域名", "Root domain"),
    subdomain: L("子域名", "Subdomain"),
    cidr: "CIDR",
    asn: "ASN",
    ip: "IP",
    url: "URL",
    service: L("端口服务", "Service"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function roleLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    supervisor: "Supervisor",
    web_asset_intelligence: L("Web Asset Agent", "Web Asset Agent"),
    host_pentest: L("Host Pentest Agent", "Host Pentest Agent"),
    knowledge: "Knowledge",
    skill_distiller: "Skill Distiller",
    evidence_judge: "Evidence Judge",
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function workerLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    passive_recon: L("被动发现", "Passive recon"),
    dns_ownership: L("归属判断", "Ownership"),
    web_surface: L("Web 攻击面", "Web surface"),
    technology_waf: L("技术栈/WAF", "Technology/WAF"),
    safe_validation: L("安全验证", "Safe validation"),
    host_handoff: L("Host 交接", "Host handoff"),
    host_pentest: L("Host 深测", "Host pentest"),
    knowledge_retriever: "Knowledge",
    skill_loader: "Skill loader",
    skill_distiller: "Skill Distiller",
    evidence_judge: "Evidence Judge",
    supervisor: "Supervisor",
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function statusLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    planned: L("已规划", "Planned"),
    ready: L("就绪", "Ready"),
    active: L("可继续", "Active"),
    running: L("运行中", "Running"),
    waiting_user: L("等待用户", "Waiting for operator"),
    awaiting_user: L("等待用户", "Waiting for operator"),
    waiting_operator: L("等待用户", "Waiting for operator"),
    blocked: L("阻塞", "Blocked"),
    deferred: L("已延后", "Deferred"),
    completed: L("完成", "Completed"),
    succeeded: L("完成", "Succeeded"),
    failed: L("失败", "Failed"),
    error: L("异常", "Error"),
    cancelled: L("已取消", "Cancelled"),
    canceled: L("已取消", "Cancelled"),
    paused: L("暂停", "Paused"),
    idle: L("空闲", "Idle"),
    skipped: L("已跳过", "Skipped"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function enabledLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    enabled: L("开启", "enabled"),
    disabled: L("关闭", "disabled"),
    auto: L("自动", "auto"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function skillModeLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    auto: L("自动推荐", "auto"),
    manual: L("手动选择", "manual"),
    disabled: L("关闭", "disabled"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function contextStateLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    within_budget: L("预算内", "within budget"),
    overflow: L("已压缩", "compressed"),
    unknown: L("未知", "unknown"),
  };
  return labels[value || ""] || cleanText(value || "unknown");
}

export function decisionBackendLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    llm: "LLM",
    langgraph: "LangGraph",
    deterministic_fallback: L("本地规划器", "local planner"),
    invalid_llm_fallback: L("本地规划器（未使用模型路由）", "local planner"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function decisionOwnerLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    llm_supervisor: "LLM Supervisor",
    deterministic_fallback: L("本地规划器", "local planner"),
    platform_guard: L("平台边界", "platform guard"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function decisionSpaceLabel(value: string, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    start_asset_discovery: L("从资产发现开始", "start with discovery"),
    start_web_surface: L("从 Web 攻击面开始", "start with Web surface"),
    start_host_pentest: L("从 Host 深测开始", "start with Host pentest"),
    ask_operator_clarification: L("询问用户补充", "ask operator"),
  };
  return labels[value] || cleanText(value);
}

export function nextActionLabel(value: string, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    "operator_intake:commit": L("确认并创建任务", "Confirm and create task"),
    "passive-discovery:run": L("执行资产发现", "Run asset discovery"),
    "assets:approve_or_reject": L("审核候选资产", "Review candidate assets"),
    "web-surface:probe": L("执行 Web 安全探测", "Run Web safe probe"),
    "skills:recommend": L("推荐 Skills", "Recommend Skills"),
    "handoffs:preview": L("预览 Host 交接", "Preview Host handoff"),
    "host-runs:prepare": L("准备 Host 深测", "Prepare Host run"),
  };
  if (labels[value]) return labels[value];
  const normalized = cleanText(value).toLowerCase();
  if (normalized.includes("ownership/risk") || normalized.includes("approve in-scope assets")) {
    return L("复核资产归属与风险标记，并批准范围内资产。", "Review ownership and risk flags, then approve in-scope assets.");
  }
  if (normalized.includes("proof-loop") && normalized.includes("task")) {
    return L("生成并推进可恢复的 Host proof-loop 任务。", "Materialize and advance recoverable Host proof-loop tasks.");
  }
  if (normalized.includes("start prepared host runs")) {
    return L("核对目标、Scope、模型供应商和风险模式后，启动已准备的 Host run。", "Start prepared Host runs after checking target, scope, model provider and risk mode.");
  }
  if (normalized.includes("monitor host runs")) {
    return L("监控 Host run、审计事件和目标绑定证据。", "Monitor Host runs, audit events and target-bound evidence.");
  }
  if (normalized.includes("configure the model provider")) {
    return L("配置模型供应商和 API Key 后再开始真实 Host Agent 执行。", "Configure the model provider and API key before real Host Agent execution.");
  }
  if (normalized.includes("operator forked runtime session")) {
    return L("已从当前检查点创建独立分支；可在此分支继续测试，原会话保持不变。", "An independent branch was created from the current checkpoint; the original remains unchanged.");
  }
  if (normalized.includes("operator paused runtime session")) {
    return L("会话已暂停，可在准备好后继续。", "The session is paused and can be continued when ready.");
  }
  if (normalized.includes("operator continued runtime session")) {
    return L("会话已继续，Agent 将从保存的状态恢复。", "The session has resumed from its saved state.");
  }
  if (normalized.includes("continue the session") && normalized.includes("operator")) {
    return L("准备好后继续当前会话，或创建分支探索另一条路径。", "Continue the current session when ready, or fork it to explore an alternate path.");
  }
  return cleanText(value);
}

export function runtimeTaskTitleLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const raw = cleanText(value || "");
  const normalized = raw.toLowerCase();
  if (normalized === "supervisor runtime orchestration") return L("测试任务编排", "Test orchestration");
  if (/^fork:\s*supervisor runtime orchestration$/i.test(raw)) return L("测试任务分支", "Test branch");
  if (normalized.includes("web asset") && normalized.includes("orchestration")) return L("Web 资产任务编排", "Web asset orchestration");
  if (normalized.includes("host") && normalized.includes("proof")) return "Host proof-loop";
  return raw;
}

export function operationLabel(value: string, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    continue_session: L("继续会话", "Continue session"),
    pause_session: L("暂停会话", "Pause session"),
    fork_session: L("分叉会话", "Fork session"),
    load_cockpit: L("载入会话", "Load session"),
    load_envelope: L("查看执行摘要", "View execution summary"),
    dispatch_once: L("推进一次", "Dispatch once"),
    tick_worker_pool: L("让 Agent 继续", "Continue Agent"),
  };
  return labels[value] || cleanText(value);
}

export function optionLabel(value: string, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    create_engagement: L("创建任务", "create task"),
    edit_scope: L("调整 Scope", "edit scope"),
    cancel: L("取消", "cancel"),
    open_model_config: L("配置模型", "configure model"),
    continue_dry_run_only: L("仅 Dry-run", "dry-run only"),
    auto_recommend: L("自动推荐", "auto recommend"),
    manual_select: L("手动选择", "manual select"),
    skip: L("跳过", "skip"),
    use_current_catalog: L("使用当前知识库", "use current catalog"),
    import_more_knowledge: L("导入知识", "import knowledge"),
    reindex: L("重建索引", "reindex"),
    direct_http_ready: L("联网引用可用", "web citations ready"),
    dry_run_plan: L("只生成计划", "dry-run plan"),
    run_passive_connectors: L("运行发现工具", "run discovery"),
    skip_to_manual_assets: L("手动添加资产", "manual assets"),
    approve_then_dry_run_probe: L("批准后 Dry-run 探测", "approve then dry-run"),
    approve_then_run_safe_probe: L("批准后安全探测", "approve then probe"),
    edit_assets: L("调整资产", "edit assets"),
    create_candidate_and_review: L("创建候选并审核", "create candidate"),
    optional_web_probe_first: L("可先做 Web 探测", "optional Web probe"),
    keep_port_hints: L("保留端口线索", "keep port hints"),
    remove_port_hints: L("移除端口线索", "remove port hints"),
  };
  return labels[value] || cleanText(value);
}

export function confirmationTitle(
  title: string,
  actionType: string,
  L: (zh: string, en: string) => string,
): string {
  const labels: Record<string, string> = {
    confirm_scope: L("确认授权范围", "Confirm scope"),
    configure_model: L("配置模型路线", "Configure model route"),
    select_skills: L("选择 Skills", "Select Skills"),
    connect_knowledge: L("连接知识库", "Connect Knowledge"),
    run_passive_discovery: L("资产发现", "Asset discovery"),
    approve_assets: L("资产审批", "Asset approval"),
    run_web_surface_probe: L("Web 安全探测", "Web safe probe"),
    prepare_host_handoff: L("准备 Host 深测", "Prepare Host handoff"),
    inspect_host_recovery: L("检查 Host Agent 恢复状态", "Inspect Host Agent recovery state"),
    sync_host_evidence: L("同步或修复 Host 证据", "Sync or repair Host evidence"),
  };
  return labels[actionType] || cleanText(title);
}

export function confirmationSummary(
  summary: string,
  actionType: string,
  L: (zh: string, en: string) => string,
): string {
  const labels: Record<string, string> = {
    confirm_scope: L("确认这些目标属于授权范围；未批准资产不会进入主动测试。", "Confirm these targets are authorized; unapproved assets will not be actively tested."),
    configure_model: L("检查模型供应商、API Key 和角色模型路线。", "Check provider, API key and role model routes."),
    select_skills: L("可自动推荐，也可以手动选择本次任务要加载的经验。", "Use recommendations or manually select Skills for this run."),
    connect_knowledge: L("Knowledge 默认连接；可补充知识源或重建索引。", "Knowledge is connected by default; import sources or rebuild the index if needed."),
    run_passive_discovery: L("先做外部资产发现，发现结果进入候选列表。", "Run external discovery first; results enter the candidate list."),
    run_web_surface_probe: L("批准资产后执行非破坏性 Web/API 探测。", "After asset approval, run non-destructive Web/API probes."),
    prepare_host_handoff: L("直接 IP/端口可进入 Host 深测起点，仍锁定在用户给定目标内。", "Direct IP/port can start Host pentest while staying locked to the supplied target."),
    inspect_host_recovery: L("检查失败日志、模型与工具环境；如无可恢复 checkpoint，则从当前已批准资产重新创建 Host run。", "Inspect logs, model and tool readiness; create a new Host run from the approved asset when no checkpoint can be recovered."),
    sync_host_evidence: L("仅同步本地 Host 运行证据；没有目标绑定证据时不会推断测试成功。", "Synchronize local Host evidence only; do not infer success without target-bound evidence."),
    approve_assets: L("确认候选资产、端口或路径是否进入下一阶段。", "Approve candidate assets, ports or paths for the next stage."),
  };
  return labels[actionType] || cleanText(summary);
}

export function actionRiskLabel(value: string | null | undefined, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    low: L("低风险", "low"),
    medium: L("中风险", "medium"),
    high: L("高风险", "high"),
    local_environment: L("本地环境", "local environment"),
    high_risk_gate: L("高风险确认", "high-risk gate"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function failureCategoryLabel(value: string, L: (zh: string, en: string) => string): string {
  const labels: Record<string, string> = {
    dependency_missing: L("依赖缺失", "dependency missing"),
    target_unreachable: L("目标不可达", "target unreachable"),
    auth_failed: L("认证失败", "auth failed"),
    tool_misuse: L("工具使用需修正", "tool misuse"),
    evidence_insufficient: L("证据不足", "evidence insufficient"),
  };
  const normalized = String(value || "").toLowerCase();
  return labels[normalized] || normalized.replace(/_/g, " ");
}

export function roleTitle(role: ConversationTurnView["role"], L: (zh: string, en: string) => string): string {
  if (role === "operator") return L("你", "You");
  if (role === "tool") return L("工具", "Tool");
  if (role === "gate") return L("人工确认", "Operator gate");
  if (role === "system") return L("系统", "System");
  return "Agent";
}

export function avatarLabel(role: ConversationTurnView["role"]): string {
  if (role === "operator") return "U";
  if (role === "tool") return "T";
  if (role === "gate") return "!";
  if (role === "system") return "S";
  return "A";
}

export function toneLabel(tone: string, L: (zh: string, en: string) => string): string {
  return (
    {
      ok: L("正常", "ok"),
      warn: L("注意", "warn"),
      neutral: L("中性", "neutral"),
      danger: L("高风险", "danger"),
      ready: L("就绪", "ready"),
    }[tone] || tone
  );
}

export function formatTime(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

export function toolName(call: Record<string, unknown>): string {
  return String(call.tool_id || call.name || call.tool_name || call.call_id || "tool");
}

export function toolStatus(call: Record<string, unknown>): string {
  return String(call.status || call.result_status || call.state || "planned");
}

export function toolCommand(call: Record<string, unknown>): string {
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

export function toolInputSummary(call: Record<string, unknown>): string {
  const input = call.args || call.arguments || call.input || call.params;
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return "";
  }
  const record = input as Record<string, unknown>;
  const pairs = Object.entries(record)
    .filter(([key, value]) => value !== undefined && value !== null && !["api_key", "password", "secret", "token"].some((needle) => key.toLowerCase().includes(needle)))
    .slice(0, 4)
    .map(([key, value]) => `${key}: ${typeof value === "object" ? JSON.stringify(value).slice(0, 80) : String(value)}`);
  return pairs.length ? pairs.join(" · ") : "";
}

export function toolOutputSummary(call: Record<string, unknown>): string {
  const summary = call.summary || call.observation_summary || call.output_summary || call.stderr_tail || call.stdout_tail || call.result;
  if (typeof summary === "string" && summary.trim()) {
    return summary.trim();
  }
  if (summary && typeof summary === "object") {
    const record = summary as Record<string, unknown>;
    return String(record.summary || record.message || record.error || "").trim();
  }
  return "";
}
