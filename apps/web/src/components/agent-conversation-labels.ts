import type { ConversationTurnView } from "./agent-conversation-turns";
import { FLOW_RECOMMENDATION_KEYS } from "../product/flow-messages";
import { HOST_NEXT_ACTION_KEYS } from "../product/host-node-actions";
import { TASK_NEXT_ACTION_CODE_KEYS } from "../product/task-messages";
import { formatTimestamp } from "../product/time-format";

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

export function eventTypeLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    "engagement.created": L("generated.engagementCreated"),
    "assets.ingested": L("generated.candidateAssetsImported"),
    "operator_intake.committed": L("generated.intakePlanConfirmed"),
    "operator_intake.planned": L("generated.intakePlanPrepared"),
    "agent.runtime.task.created": L("generated.agentTaskCreated.0f745835"),
    "agent.runtime.session.created": L("generated.agentSessionCreated"),
    "agent.runtime.task.updated": L("generated.agentTaskUpdated"),
    "agent.runtime.tool_loop.turn": L("generated.toolObservationRecorded"),
    "knowledge.search.completed": L("generated.knowledgeSearchCompleted"),
    "skill.recommendation.completed": L("generated.skillRecommendationCompleted"),
    "host.run.created": L("generated.hostRunCreated.b9e2c15d"),
    "report.generated": L("generated.reportGenerated"),
    "agent_runtime.task_created": L("generated.agentSubtaskCreated"),
    "agent_runtime.task_updated": L("generated.agentTaskUpdated"),
    "agent_runtime.task_leased": L("cockpit.activity.event.taskLeased"),
    "agent_runtime.context_assembly_started": L("cockpit.activity.event.contextStarted"),
    "agent_runtime.context_assembly_completed": L("cockpit.activity.event.contextCompleted"),
    "agent_runtime.context_assembly_failed": L("cockpit.activity.event.contextFailed"),
    "agent_runtime.task_released": L("cockpit.activity.event.taskReleased"),
    "agent_runtime.worker_context_planned": L("cockpit.activity.event.contextPlanned"),
    "agent_runtime.production_service_handler_started": L("cockpit.activity.event.executionStarted"),
    "agent_runtime.production_service_handler_completed": L("cockpit.activity.event.executionCompleted"),
    "agent_runtime.model_call_queued": L("cockpit.activity.event.modelQueued"),
    "agent_runtime.model_call_started": L("cockpit.activity.event.modelStarted"),
    "agent_runtime.model_call_completed": L("cockpit.activity.event.modelCompleted"),
    "agent_runtime.model_call_failed": L("cockpit.activity.event.modelFailed"),
    "agent_runtime.tool_call_started": L("cockpit.activity.event.toolStarted"),
    "agent_runtime.tool_call_completed": L("cockpit.activity.event.toolCompleted"),
    "agent_runtime.tool_call_failed": L("cockpit.activity.event.toolFailed"),
    "agent_runtime.tool_call_waiting_user": L("cockpit.activity.event.toolWaitingUser"),
    "agent_runtime.worker_reported": L("cockpit.activity.event.workerReported"),
    "agent_runtime.asset_discoveries_committed": L("cockpit.activity.event.assetDiscoveriesCommitted"),
    "agent_runtime.web_assessment_committed": L("cockpit.activity.event.webAssessmentCommitted"),
    "agent_runtime.web_output_rejected": L("cockpit.activity.event.webOutputRejected"),
    "agent_runtime.tool_loop_turn_recorded": L("generated.toolObservationRecorded"),
    "agent_runtime.observation_feedback_recorded": L("cockpit.activity.event.evidenceFeedback"),
    "agent_runtime.host_stage_materialized": L("generated.hostProofLoopMaterialized"),
    "web_surface.assessed": L("generated.webSurfaceAssessed"),
    "targets.selected": L("generated.targetsSelected"),
    "handoffs.previewed": L("generated.hostHandoffPreviewed"),
    "host_run.prepared": L("generated.hostRunPrepared"),
    "host_runs.prepared": L("generated.hostRunsPrepared"),
    "mission.created": L("generated.missionCreated"),
    "conversation.created": L("generated.conversationCreated"),
    "graph_run.created": L("generated.agentGraphCreated"),
    "action_request.created": L("generated.humanReviewRequested"),
    "action_request.decided": L("generated.humanReviewDecided"),
    "action_request.execution_started": L("generated.resumingAgent"),
    "action_request.execution_failed": L("generated.agentResumeFailed"),
    "action_request.completed": L("generated.reviewedActionCompleted"),
    "agent_framework.graph_run": L("generated.agentGraphAdvanced"),
    "agent_framework.graph_start_queued": L("generated.agentGraphCreated"),
    "agent_framework.graph_start_failed": L("generated.agentResumeFailed"),
    "stage1.summary": L("generated.evidenceSummary"),
    "agent_runtime.host_stage_run_completed": L("generated.hostAgentAdvanced"),
    "agent_runtime.host_graph_forked": L("generated.hostConversationForked"),
    "agent_runtime.session_paused": L("generated.conversationPaused"),
    "agent_runtime.session_continued": L("generated.conversationContinued"),
    "agent_runtime.session_forked": L("generated.conversationForked"),
    "operator.message": L("generated.operatorMessage"),
    // Stage-2 host runtime / graph / evidence lifecycle.  These used to fall
    // through and print the raw event_type as the turn title.
    "agent_runtime.host_stage_node_executed": L("conv.event.hostStageNode"),
    "agent_runtime.host_stage_llm_execution_planned": L("conv.event.hostStagePlanned"),
    "agent_runtime.host_stage_observation_feedback": L("conv.event.hostStageFeedback"),
    "agent_runtime.host_stage_tool_loop_progress": L("conv.event.hostStageProgress"),
    "agent_runtime.host_stage_run_blocked": L("conv.event.hostStageBlocked"),
    "agent_runtime.host_stage_run_failed": L("conv.event.hostStageFailed"),
    "agent_runtime.host_stage_gates_approved": L("conv.event.stageGatesApproved"),
    "agent_runtime.task_execution_envelope_loaded": L("conv.event.executionEnvelope"),
    "agent_runtime.task_heartbeat": L("conv.event.taskHeartbeat"),
    "agent_runtime.task_blocked": L("conv.event.taskBlocked"),
    "agent_runtime.task_interrupt_requested": L("conv.event.taskInterrupt"),
    "agent_runtime.memory_snapshot_recorded": L("conv.event.memorySnapshot"),
    "agent_runtime.plan_materialized": L("conv.event.planMaterialized"),
    "agent_runtime.resource_read": L("conv.event.resourceRead"),
    "agent_runtime.evidence_judged": L("conv.event.evidenceJudged"),
    "agent_runtime.evidence_learning_distilled": L("conv.event.evidenceLearning"),
    "agent_runtime.evidence_judge.completed": L("conv.event.evidenceJudged"),
    "agent_runtime.reflection.completed": L("conv.event.reflection"),
    "agent_runtime.channel_terminal_states_recorded": L("conv.event.channelStates"),
    "agent_runtime.attack_paths_committed": L("conv.event.attackPaths"),
    "agent_runtime.attack_paths_degraded": L("conv.event.attackPathsDegraded"),
    "agent_runtime.capability_probe_executed": L("conv.event.capabilityProbe"),
    "agent_runtime.entity_observation_recorded": L("conv.event.entityObservation"),
    "agent_runtime.knowledge_retrieved": L("conv.event.knowledgeRetrieved"),
    "agent_runtime.knowledge_skipped": L("conv.event.knowledgeSkipped"),
    "agent_runtime.skill_usage_feedback_recorded": L("conv.event.skillFeedback"),
    "agent_runtime.report_writer_completed": L("conv.event.reportWriter"),
    "agent_runtime.web_output_degraded": L("conv.event.webOutputDegraded"),
    "agent_runtime.scheduler_tick": L("conv.event.schedulerTick"),
    "agent_runtime.dispatch_completed": L("conv.event.dispatch"),
    "agent_runtime.session_bootstrapped": L("conv.event.sessionBootstrapped"),
    "agent_runtime.session_restored": L("conv.event.sessionRestored"),
    "agent_runtime.session_archived": L("conv.event.sessionArchived"),
    "agent_runtime.benchmark_submission": L("conv.event.benchmarkSubmission"),
    "agent_runtime.benchmark_verdict": L("conv.event.benchmarkVerdict"),
    "agent_action.candidates_created": L("conv.event.actionCandidates"),
    "agent_action.approved": L("conv.event.actionApproved"),
    "agent_action.rejected": L("conv.event.actionRejected"),
    "agent_action.completed": L("conv.event.actionCompleted"),
    "host_run.paused": L("conv.event.hostRunPaused"),
    "host_run.resumed": L("conv.event.hostRunResumed"),
    "host_run.started": L("conv.event.hostRunStarted"),
    "host_run.completed": L("conv.event.hostRunCompleted"),
    "host_run.failed": L("conv.event.hostRunFailed"),
    "host_run.cancelled": L("conv.event.hostRunCancelled"),
    "host_run.updated": L("conv.event.hostRunUpdated"),
    "host_run.created": L("conv.event.hostRunCreated"),
    "host_run.evidence_synced": L("conv.event.evidenceSynced"),
    "host_run.evidence_sync_failed": L("conv.event.evidenceSyncFailed"),
    "report.draft_created": L("conv.event.reportDraft"),
    "report.finalized": L("conv.event.reportFinalized"),
    "report.generation_requested": L("conv.event.reportRequested"),
    "report.superseded": L("conv.event.reportSuperseded"),
    "report.review_submitted": L("conv.event.reportReview"),
    "agent_framework.service_handler_executed": L("conv.event.graphServiceHandler"),
    "agent_framework.gate_auto_approved": L("conv.event.gateAutoApproved"),
    "agent_framework.graph_dry_run": L("conv.event.graphDryRun"),
    "action_request.expired": L("conv.event.actionExpired"),
    "action_request.superseded": L("conv.event.actionSuperseded"),
    "action_request.gate_timeout_rejected": L("conv.event.actionGateTimeout"),
    "assets.approved": L("conv.event.assetApproved"),
    "assets.rejected": L("conv.event.assetRejected"),
    "assets.web_coverage_updated": L("conv.event.webCoverage"),
    "knowledge.search": L("conv.event.knowledgeSearch"),
    "knowledge.network_context_fetch_completed": L("conv.event.networkContext"),
    "skill.draft.created": L("conv.event.skillDraft"),
    "skill.published": L("conv.event.skillPublished"),
  };
  // Never print a raw event_type as user-facing copy: unknown types degrade to a
  // generic step label, with the raw value reserved for details/tooltips.
  return labels[value || ""] || (value ? L("conv.event.unknown") : "");
}

const INTERNAL_ID_PATTERNS = [
  /^evt?_/i,
  /^ev_/i,
  /^task[._]/i,
  /^session[._]/i,
  /^eng_/i,
  /^scope_/i,
  /^asset_/i,
  /^mission_/i,
  /^rpt_/i,
  /^reportdoc_/i,
  /^graph_?run[._]/i,
  /^toolenv_/i,
  /^handoff_/i,
  /^host_asset_/i,
  /^call_[0-9a-z_]/i,
  /^runtime-task-/i,
  /^operator\./i,
  /^system:/i,
  /^thread_/i,
  // ASM/candidate ids: technology/WAF findings without their own URL used to
  // bind as `candidate:<finding_id>` and leaked into the asset page's
  // hypothesis list.
  /^candidate:/i,
  /^asm-/i,
  /^finding_/i,
  /^redirect:/i,
  /^asset_/i,
];

/** True when a string is an internal identifier that must not reach main copy. */
export function isInternalId(value: string | null | undefined): boolean {
  const text = String(value || "").trim();
  if (!text) return false;
  if (INTERNAL_ID_PATTERNS.some((pattern) => pattern.test(text))) return true;
  return /^[0-9a-f]{24,}$/i.test(text) || /^sha256:/i.test(text);
}

/** Human-readable replacement for an internal identifier (empty when it must be hidden). */
export function maskInternalId(value: string | null | undefined, fallback = ""): string {
  const text = String(value || "").trim();
  if (!text) return "";
  return isInternalId(text) ? fallback : text;
}

/** `downgrade_to_evidence_only` → `downgrade to evidence only` (never raw snake_case). */
export function humanizeMachineToken(value: string | null | undefined): string {
  const text = String(value || "").trim();
  if (!text) return "";
  if (!isInternalId(text)) return text;
  return text
    .replace(/^(evt?|task|session|eng|scope|asset|mission|rpt|reportdoc|graph_?run|toolenv|handoff|call)_/i, "")
    .replace(/[._]+/g, " ")
    .trim();
}

export function actorLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    operator: L("generated.operator"),
    control_plane: L("generated.controlPlane"),
    supervisor: "Supervisor",
    web_asset_intelligence: L("generated.webAssetAgent"),
    web_asset_agent: L("generated.webAssetAgent"),
    host_pentest: L("generated.hostPentestAgent"),
    evidence_judge: "Evidence Judge",
    skill_distiller: "Skill Distiller",
    skill_reviewer: L("generated.skillReviewer"),
    knowledge: "Knowledge",
    runtime: L("generated.runtime"),
    worker_pool: L("generated.maintenanceExecution"),
    embedded_agent_worker: L("generated.embeddedAgentWorker"),
    system: L("generated.controlPlane"),
  };
  const key = String(value || "").trim();
  if (labels[key]) return labels[key];
  // `system:stage2_handoff` style actors: keep the readable half only.
  const stripped = key.replace(/^system[:.]/i, "").replace(/[:.](stage\d|handoff|scheduler|recovery)$/i, "");
  return isInternalId(stripped) ? maskInternalId(stripped) || L("generated.runtime") : humanizeMachineToken(stripped) || L("generated.runtime");
}

export function conversationSummaryLabel(
  summary: string | null | undefined,
  eventType: string | null | undefined,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const raw = String(summary || "");
  const text = cleanText(raw);
  if (!text) return "";

  if (eventType === "engagement.created") {
    const roots = (/scope roots:\s*(.+)$/i.exec(raw)?.[1]?.trim() || "").replace(/\.$/, "");
    return L("conversation.summary.engagementCreated", { roots: roots || L("generated.notRecorded") });
  }

  if (eventType === "assets.ingested") {
    const assetCount = /Candidate assets ingested:\s*(\d+)/i.exec(raw)?.[1] || "0";
    const boundaryCount = /boundary assessments recorded:\s*(\d+)/i.exec(raw)?.[1] || /boundary records=(\d+)/i.exec(raw)?.[1] || "0";
    return L("conversation.summary.assetsIngested", { assetCount, boundaryCount });
  }

  if (eventType === "operator_intake.committed") {
    const goal = /Operator intake committed:\s*(.*?);\s*start=/i.exec(raw)?.[1]?.trim();
    const start = /start=([^;]+)/i.exec(raw)?.[1]?.trim();
    const intent = /intent=([^;]+)/i.exec(raw)?.[1]?.trim();
    const targets = /targets=(\d+)/i.exec(raw)?.[1]?.trim();
    return L("conversation.summary.intakeCommitted", {
      goal: goal || L("generated.taskGoalRecorded"),
      phase: phaseLabel(start, L),
      intent: intentLabel(intent, L),
      targets: targets || "0",
    });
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
      "检查 Host 上下文、模型预算、Skills、Knowledge 和工具清单；随后在 Agent 对话中继续 Host run。",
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
      "检查目标、Scope、模型供应商和风险模式；确认后在 Agent 对话中继续 Host Mission。",
    )
    .replace(
      /Configure the model provider key before starting real Host Agent runs\./gi,
      "启动真实 Host Agent 前，请先配置模型供应商 API Key。",
    )
    .replace(
      /Start or resume the Host runtime explicitly after reviewing this Host stage plan\./gi,
      "复核该 Host 阶段计划；需要人工审核的动作会在执行前单独暂停。",
    )
    .replace(
      /Keep this node planned until prerequisite Host stage facts are available\./gi,
      "等待前置 Host 阶段事实满足后再推进该节点。",
    )
    .replace(
      /Review runtime context, model budget and tool catalog, then explicitly start Host run/gi,
      "复核运行上下文、模型预算和工具清单，随后在 Agent 对话中继续 Host Mission",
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

export function phaseLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    auto: L("generated.agentDecides"),
    intake: L("generated.taskPlanning"),
    operator_intake: L("generated.taskPlanning"),
    asset_discovery: L("generated.assetDiscovery"),
    scope_confirmation: L("generated.scopeConfirmation"),
    asset_review: L("generated.assetReview"),
    external_asset_discovery: L("generated.externalAssetDiscovery"),
    passive_recon: L("generated.passiveRecon"),
    dns_ownership: L("generated.dnsOwnership"),
    web_surface: L("generated.webSurface"),
    technology_waf: L("generated.technologyWafCdn"),
    safe_validation: L("generated.safeValidation"),
    web_surface_assessment: L("generated.webApiSurfaceAssessment"),
    web_surface_coverage: L("generated.webApiSurfaceReview"),
    target_selection: L("generated.targetSelection"),
    stage2_handoff: L("generated.hostHandoff"),
    host_handoff: L("generated.hostHandoff"),
    host_pentest: L("generated.hostPentest"),
    host_pentest_direct_review: L("generated.hostPentestStart"),
    host_run_start: L("generated.hostRunStart"),
    host_pentest_running: L("generated.hostPentestRunning"),
    host_run_review: L("generated.hostRunReview"),
    host_context_bootstrap: L("generated.hostContextBootstrap"),
    l1_service_recheck: L("generated.l1ServiceRecheck"),
    l2_hypothesis_generation: L("generated.l2Hypothesis"),
    l3_safe_validation: L("generated.l3SafeValidation"),
    poc_strategy_selection: L("generated.pocStrategy"),
    host_high_risk_gate: L("generated.highRiskGate"),
    command_primitive_verification: L("generated.commandPrimitiveValidation"),
    l4_control_validation: L("generated.l4ControlValidation"),
    l5_impact_validation: L("generated.l5ImpactValidation"),
    host_evidence_judge: L("generated.evidenceJudge"),
    host_repair_reflection: L("generated.repairReflection"),
    host_checkpoint_resume: L("generated.checkpointResume"),
    host_report_recovery: L("generated.reportAndRecovery"),
    knowledge_retriever: L("generated.knowledgeRetrieval"),
    skill_loader: L("generated.skillLoading"),
    evidence_judge: L("generated.evidenceJudge.74d3e73e"),
    proof_loop: L("generated.proofLoop"),
    command_primitive: L("generated.commandPrimitiveValidation"),
    report: L("generated.reporting"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function intentLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    external_asset_discovery: L("generated.externalAssetDiscovery"),
    web_surface_assessment: L("generated.webApiSurfaceAssessment"),
    direct_host_pentest_review: L("generated.directHostPentest"),
    mixed_or_unclear: L("generated.mixedOrUnclear"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function targetTypeLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    root_domain: L("generated.rootDomain"),
    subdomain: L("generated.subdomain"),
    cidr: "CIDR",
    asn: "ASN",
    ip: "IP",
    url: "URL",
    service: L("generated.service"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function roleLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    supervisor: "Supervisor",
    web_asset_intelligence: L("generated.webAssetAgent"),
    host_pentest: L("generated.hostPentestAgent"),
    knowledge: "Knowledge",
    skill_distiller: "Skill Distiller",
    skill_reviewer: L("generated.skillReviewer"),
    evidence_judge: "Evidence Judge",
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function workerLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    passive_recon: L("generated.passiveRecon"),
    dns_ownership: L("generated.ownership"),
    web_surface: L("generated.webSurface"),
    technology_waf: L("generated.technologyWaf"),
    safe_validation: L("generated.safeValidation"),
    host_handoff: L("generated.hostHandoff"),
    host_pentest: L("generated.hostPentest"),
    // The kinds a run actually reports.  Anything missing here used to fall through to the raw
    // id, which is how "attack_correlator" and "report_writer" reached the analytics table.
    attack_correlator: L("generated.asmCorrelationEyebrow"),
    stage1_asm: L("generated.stage1Asm"),
    report_writer: L("settings.role.report_writer.label"),
    knowledge_retriever: L("settings.role.knowledge.label"),
    skill_loader: L("settings.role.skill_distiller.label"),
    skill_distiller: L("settings.role.skill_distiller.label"),
    skill_reviewer: L("generated.skillReviewer"),
    evidence_judge: L("settings.role.evidence_judge.label"),
    supervisor: L("settings.role.supervisor.label"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function statusLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    planned: L("generated.planned"),
    ready: L("generated.ready"),
    active: L("generated.active"),
    running: L("generated.running"),
    waiting_user: L("generated.waitingForOperator"),
    awaiting_user: L("generated.waitingForOperator"),
    waiting_operator: L("generated.waitingForOperator"),
    blocked: L("generated.blocked"),
    step_budget_reached: L("generated.stepBudgetReached"),
    deferred: L("generated.deferred"),
    completed: L("generated.completed"),
    succeeded: L("generated.succeeded"),
    failed: L("generated.failed"),
    error: L("generated.error"),
    cancelled: L("generated.cancelled"),
    canceled: L("generated.cancelled"),
    paused: L("generated.paused.af6dad97"),
    interrupted: L("generated.interrupted.f2acde95"),
    idle: L("generated.idle"),
    skipped: L("generated.skipped"),
    handoff_ready: L("generated.hostHandoffReady"),
    waiting_worker: L("conv.status.waitingWorker"),
    waiting_model: L("conv.status.waitingModel"),
    waiting_tool: L("conv.status.waitingTool"),
    in_progress: L("generated.running"),
    pending: L("generated.planned"),
    leased: L("conv.status.leased"),
    released: L("conv.status.released"),
  };
  const key = String(value || "").trim();
  const mapped = labels[key.toLowerCase()];
  if (mapped) return mapped;
  if (!key) return "-";
  // Unknown statuses must never surface as raw snake_case enums.
  return humanizeMachineToken(key) || "-";
}

export function agentSummaryLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const raw = cleanText(value);
  const normalized = raw.toLowerCase();
  if (normalized.startsWith("agent worker failed before completing")) {
    return L("conversation.runtime.agentWorkerFailed");
  }
  if (normalized.startsWith("host context bootstrap refreshed")) {
    return L("conversation.runtime.hostContextBootstrap");
  }
  const l1Match = /l1 service recheck bound\s+(\d+)\s+service finding reference/i.exec(raw);
  if (l1Match) {
    return L("conversation.runtime.hostL1ServiceRecheck", { count: Number(l1Match[1]) });
  }
  if (normalized.startsWith("l2 hypothesis generation is waiting")) {
    const availability = /service facts available=(true|false)/i.exec(raw)?.[1]?.toLowerCase() || "false";
    return L("conversation.runtime.hostL2Waiting", {
      available: availability === "true" ? L("common.yes") : L("common.no"),
    });
  }
  return raw;
}

export function enabledLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    enabled: L("generated.enabled"),
    disabled: L("generated.disabled"),
    auto: L("generated.auto"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function skillModeLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    auto: L("generated.auto.5d07f7d4"),
    manual: L("generated.manual"),
    disabled: L("generated.disabled"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function contextStateLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    within_budget: L("generated.withinBudget"),
    overflow: L("generated.compressed"),
    unknown: L("generated.unknown"),
  };
  return labels[value || ""] || cleanText(value || "unknown");
}

export function decisionBackendLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    llm: "LLM",
    langgraph: "LangGraph",
    deterministic_fallback: L("generated.localPlanner"),
    invalid_llm_fallback: L("generated.localPlanner.164b639a"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function decisionOwnerLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    llm_supervisor: "LLM Supervisor",
    deterministic_fallback: L("generated.localPlanner"),
    platform_guard: L("generated.platformGuard"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function decisionSpaceLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    start_asset_discovery: L("generated.startWithDiscovery"),
    start_web_surface: L("generated.startWithWebSurface"),
    start_host_pentest: L("generated.startWithHostPentest"),
    ask_operator_clarification: L("generated.askOperator"),
  };
  return labels[value] || cleanText(value);
}

export function nextActionLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  // Code -> phrase key.  Two producers publish codes into this one field: the project flow and
  // the task records (ledger C.150 domains D1); every next-action renderer reads them here.
  const codeKeys: Record<string, string> = {
    ...FLOW_RECOMMENDATION_KEYS,
    ...TASK_NEXT_ACTION_CODE_KEYS,
    ...HOST_NEXT_ACTION_KEYS,
  };
  const labels: Record<string, string> = {
    "operator_intake:commit": L("generated.confirmAndCreateTask"),
    "passive-discovery:run": L("generated.runAssetDiscovery"),
    "assets:approve_or_reject": L("generated.reviewCandidateAssets"),
    "web-surface:probe": L("generated.runWebSafeProbe"),
    "handoffs:preview": L("generated.previewHostHandoff"),
    "host-runs:prepare": L("generated.prepareHostRun"),
    ...Object.fromEntries(Object.entries(codeKeys).map(([code, key]) => [code, L(key)])),
  };
  if (labels[value]) return labels[value];
  // A code may carry a fact its words need, written after a colon the way the flow's blockers
  // do (`monitor_host_run:host_run_x`): the head picks the phrase, the tail is the value.
  const [head, ...detail] = String(value || "").split(":");
  const headKey = codeKeys[head];
  if (detail.length && headKey) {
    const rest = detail.join(":").trim();
    return rest ? L(headKey, { value1: rest }) : L(headKey);
  }
  const normalized = cleanText(value).toLowerCase();
  if (normalized.includes("wait for passive discovery") && normalized.includes("ownership analysis")) {
    return L("conversation.stage1.waitDiscovery");
  }
  if (normalized.includes("run passive discovery") && normalized.includes("ownership analysis")) {
    return L("conversation.stage1.runDiscovery");
  }
  if (normalized.includes("normalize discovered assets")) {
    return L("conversation.stage1.normalizeDiscovery");
  }
  if (normalized.includes("review candidate ownership") && normalized.includes("discovered asset")) {
    return L("conversation.stage1.reviewAssets");
  }
  if (normalized.includes("assess approved web/api targets") && normalized.includes("calibrate coverage")) {
    return L("conversation.stage1.assessWeb");
  }
  if (normalized.includes("review the stage 1 coverage summary")) {
    return L("conversation.stage1.reviewSummary");
  }
  if (normalized.includes("review the stage 1 summary") && normalized.includes("eligible targets")) {
    return L("conversation.stage1.selectHandoffTargets");
  }
  if (normalized.includes("stage 1 is complete") && normalized.includes("no current target")) {
    return L("conversation.stage1.completedWithoutHandoff");
  }
  if (normalized.includes("resolve every discovered candidate asset")) {
    return L("conversation.stage1.resolveCandidates");
  }
  if (
    normalized.includes("stage 1 failure summary") ||
    normalized.includes("no usable stage 1 observation")
  ) {
    return L("conversation.stage1.resolveBlocker");
  }
  if (normalized.includes("ownership/risk") || normalized.includes("approve in-scope assets")) {
    return L("generated.reviewOwnershipAndRiskFlagsThenApproveInScopeAssets");
  }
  // Stage-1 hands over to target selection with a model-authored sentence; with
  // no rule it fell through to the raw English text in an otherwise Chinese UI.
  if (normalized.includes("web security candidates") && normalized.includes("skills")) {
    return L("generated.reviewWebSecurityCandidatesAndSelectSkills");
  }
  if (normalized.includes("proof-loop") && normalized.includes("task")) {
    return L("generated.materializeAndAdvanceRecoverableHostProofLoopTasks");
  }
  if (normalized.includes("start prepared host runs")) {
    return L("generated.theHostMissionIsScheduledAndWillBeActivatedAutomaticallyByThe");
  }
  if (normalized.includes("keep prepared host missions scheduled")) {
    return L("generated.theHostMissionIsScheduledAndWillBeActivatedAutomaticallyByThe");
  }
  if (normalized.includes("inspect worker logs/configuration")) {
    return L("generated.inspectHostAgentRecoveryState");
  }
  if (normalized.includes("host l2 agent") && normalized.includes("work_order_refs")) {
    return L("generated.generateVulnerabilityHypotheses");
  }
  if (normalized.includes("review the runtime report") && normalized.includes("retry")) {
    return L("generated.reviewBlockerAndRepair");
  }
  if (normalized.includes("open evidence explorer") && normalized.includes("target-bound proof")) {
    return L("agent.repair.collectTargetEvidence");
  }
  if (normalized.includes("retry requested from agent action")) {
    return L("agent.action.retry.sourceSuperseded");
  }
  if (normalized.includes("continue runtime session after agent action") && normalized.includes("retry task")) {
    return L("agent.action.retry.sessionContinued");
  }
  if (normalized.includes("monitor host runs")) {
    return L("generated.monitorHostRunsAuditEventsAndTargetBoundEvidence");
  }
  if (normalized.includes("configure the model provider")) {
    return L("generated.configureTheModelProviderAndApiKeyBeforeRealHostAgentExecution");
  }
  if (normalized.includes("operator forked runtime session")) {
    return L("generated.anIndependentBranchWasCreatedFromTheCurrentCheckpointTheOriginalRemains");
  }
  if (normalized.includes("operator paused runtime session")) {
    return L("generated.theSessionIsPausedAndCanBeContinuedWhenReady");
  }
  if (normalized.includes("operator continued runtime session")) {
    return L("generated.theSessionHasResumedFromItsSavedState");
  }
  // Platform-authored loop bookkeeping (not model output): the control plane
  // writes this sentence on every tool-loop turn, so the console renders the
  // localized form instead of the raw English payload.
  if (normalized.includes("continue the llm tool loop")) {
    return L("generated.platformNextActionLlmToolLoop");
  }
  if (normalized.includes("continue the session") && normalized.includes("operator")) {
    return L("generated.continueTheCurrentSessionWhenReadyOrForkItToExploreAn");
  }
  if (normalized.includes("continue to l1 service recheck") && normalized.includes("host runtime")) {
    return L("conversation.runtime.continueHostL1");
  }
  if (
    normalized.includes("host runtime is active") ||
    normalized.includes("follow the materialized langgraph node tasks") ||
    normalized.includes("approve the host runtime start request")
  ) {
    return L("conversation.runtime.hostActiveFollowGraph");
  }
  if (
    normalized.includes("continue host stage node") ||
    normalized.includes("run this graph-released host node")
  ) {
    return L("conversation.runtime.continueHostNode");
  }
  if (normalized.includes("keep this node planned until prerequisite host stage facts")) {
    return L("conversation.runtime.hostWaitingPrerequisite");
  }
  if (normalized.includes("re-read the worker report") && normalized.includes("same task/asset/host-run")) {
    return L("agent.repair.recheckSameHostTask");
  }
  // The control plane writes operator-facing recovery/repair guidance in
  // English and appends runtime facts ("Worker reported: ...", "Suggested next
  // action: ...") to the same string.  The console shows those runtime facts in
  // their own fields, so each rule below matches the stable guidance prefix and
  // returns the localized operator instruction instead of the raw sentence.
  for (const [needle, key] of PLATFORM_RECOVERY_RULES) {
    if (normalized.includes(needle)) return L(key);
  }
  if (normalized.includes("review report, recovery branches and skill draft candidates")) {
    return L("runtime.recovery.reportReview");
  }
  if (normalized.includes("execute host pentest stage through tool runtime")) {
    return L("conversation.runtime.continueHostNode");
  }
  if (normalized.includes("use supervisor judgement") || normalized.includes("use supervisor judgment")) {
    return L("conversation.runtime.supervisorRoute");
  }
  if (normalized.includes("proof-loop") && normalized.includes("bounded context")) {
    return L("conversation.runtime.continueHostNode");
  }
  // Fallback: internal protocol sentences are English-only bookkeeping.  Rather
  // than leaking them into a Chinese console, degrade to a neutral localized
  // instruction and keep the raw value for the audit/details views.
  const text = cleanText(value);
  if (text && !/[\u4e00-\u9fff]/.test(text) && /[a-z]{3,}\s+[a-z]{3,}/i.test(text)) {
    return L("conversation.runtime.generic");
  }
  return text;
}

/**
 * Localize the platform's own closed-vocabulary status sentences.
 *
 * These are written by the control plane with a fixed shape and raw field
 * names ("Host report/recovery summarized report=rpt_x, checkpoint_count=43,
 * evidence_refs=25."), which reads as internal plumbing in the console. The
 * function returns the input unchanged when it does not recognise the shape, so
 * callers keep their own fallback behaviour.
 */
export function platformSummaryLabel(
  value: string,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const text = String(value || "").trim();
  // Two shapes: the current one (no identifier in the sentence) and the one recorded before
  // 2026-09-21 (which carried the platform's report id in a user-visible line).
  const reportRecovery =
    /^Host report\/recovery summarized with (\d+) checkpoints and (\d+) evidence references\.$/i.exec(
      text,
    );
  if (reportRecovery) {
    return L("runtime.recovery.reportRecoverySummary", {
      checkpoints: reportRecovery[1],
      evidence: reportRecovery[2],
    });
  }
  const legacy = /^Host report\/recovery summarized report=([^,]+),\s*checkpoint_count=(\d+),\s*evidence_refs=(\d+)\.$/i.exec(
    text,
  );
  if (legacy) {
    return L("runtime.recovery.reportRecoverySummary", {
      checkpoints: legacy[2],
      evidence: legacy[3],
    });
  }
  return text;
}

const PLATFORM_RECOVERY_RULES: Array<[string, string]> = [
  ["check the selected role model route", "runtime.recovery.modelRoute"],
  ["retry the same runtime task or fork a new task from the runtime board", "runtime.recovery.runtimeRetry"],
  [
    "the control plane did not finish task context assembly",
    "runtime.recovery.contextAssembly",
  ],
  ["inspect the compact execution envelope", "runtime.recovery.promptAssembly"],
  ["inspect the approved tool gate", "runtime.recovery.approvedToolReplay"],
  ["inspect the provider response contract", "runtime.recovery.modelResponse"],
  ["open host run/recovery details", "runtime.recovery.hostRuntime"],
  [
    "repair or configure the local kali/tool/runtime dependency",
    "runtime.recovery.localEnvironment",
  ],
  [
    "repair model provider, api key, route or token budget settings",
    "runtime.recovery.modelProvider",
  ],
  ["review active quotas, scheduler capacity", "runtime.recovery.quotaCapacity"],
  ["review asset ownership, scope snapshot", "runtime.recovery.scopePolicy"],
  ["make the requested operator decision", "runtime.recovery.operatorGate"],
  ["update or reload knowledge/skill sources", "runtime.recovery.knowledgeSkill"],
  ["open evidence explorer and the worker report", "runtime.recovery.evidenceGap"],
  [
    "the platform already auto-corrected the worker output contract",
    "runtime.recovery.outputContract",
  ],
  [
    "review the runtime report and choose retry, fork, or manual completion",
    "runtime.recovery.runtimeReport",
  ],
];

export function runtimeTaskTitleLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const raw = cleanText(value || "");
  const normalized = raw.toLowerCase();
  if (normalized === "supervisor runtime orchestration") return L("generated.testOrchestration");
  if (/^fork:\s*supervisor runtime orchestration$/i.test(raw)) return L("generated.testBranch");
  if (normalized.includes("web asset") && normalized.includes("orchestration")) return L("generated.webAssetOrchestration");
  if (normalized.includes("host") && normalized.includes("proof")) return "Host proof-loop";
  return raw;
}

export function operationLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    continue_session: L("generated.continueSession"),
    pause_session: L("generated.pauseSession"),
    fork_session: L("generated.forkSession"),
    load_cockpit: L("generated.loadSession"),
    load_envelope: L("generated.viewExecutionSummary"),
    dispatch_once: L("generated.dispatchOnce"),
    tick_worker_pool: L("generated.continueAgent"),
  };
  return labels[value] || cleanText(value);
}

export function optionLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    create_engagement: L("generated.createTask"),
    edit_scope: L("generated.editScope"),
    cancel: L("generated.cancel"),
    open_model_config: L("generated.configureModel"),
    continue_dry_run_only: L("generated.dryRunOnly"),
    auto_recommend: L("generated.autoRecommend"),
    manual_select: L("generated.manualSelect"),
    skip: L("generated.skip"),
    use_current_catalog: L("generated.useCurrentCatalog"),
    import_more_knowledge: L("generated.importKnowledge"),
    reindex: L("generated.reindex"),
    direct_http_ready: L("generated.webCitationsReady"),
    dry_run_plan: L("generated.dryRunPlan"),
    run_passive_connectors: L("generated.runDiscovery"),
    skip_to_manual_assets: L("generated.manualAssets"),
    approve_then_dry_run_probe: L("generated.approveThenDryRun"),
    approve_then_run_safe_probe: L("generated.approveThenProbe"),
    edit_assets: L("generated.editAssets"),
    create_candidate_and_review: L("generated.createCandidate"),
    optional_web_probe_first: L("generated.optionalWebProbe"),
    keep_port_hints: L("generated.keepPortHints"),
    remove_port_hints: L("generated.removePortHints"),
  };
  return labels[value] || cleanText(value);
}

export function confirmationTitle(
  title: string,
  actionType: string,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const labels: Record<string, string> = {
    confirm_scope: L("generated.confirmScope"),
    configure_model: L("generated.configureModelRoute"),
    select_skills: L("generated.selectSkills"),
    connect_knowledge: L("generated.connectKnowledge"),
    run_passive_discovery: L("generated.assetDiscovery"),
    approve_assets: L("generated.assetApproval"),
    run_web_surface_probe: L("generated.webSafeProbe"),
    prepare_host_handoff: L("generated.prepareHostHandoff"),
    inspect_host_recovery: L("generated.inspectHostAgentRecoveryState"),
    sync_host_evidence: L("generated.syncOrRepairHostEvidence"),
  };
  return labels[actionType] || cleanText(title);
}

export function confirmationSummary(
  summary: string,
  actionType: string,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const labels: Record<string, string> = {
    confirm_scope: L("generated.confirmTheseTargetsAreAuthorizedUnapprovedAssetsWillNotBeActivelyTested"),
    configure_model: L("generated.checkProviderApiKeyAndRoleModelRoutes"),
    select_skills: L("generated.useRecommendationsOrManuallySelectSkillsForThisRun"),
    connect_knowledge: L("generated.knowledgeIsConnectedByDefaultImportSourcesOrRebuildTheIndexIf"),
    run_passive_discovery: L("generated.runExternalDiscoveryFirstResultsEnterTheCandidateList"),
    run_web_surface_probe: L("generated.afterAssetApprovalRunNonDestructiveWebApiProbes"),
    prepare_host_handoff: L("generated.directIpPortCanStartHostPentestWhileStayingLockedToThe"),
    inspect_host_recovery: L("generated.inspectLogsModelAndToolReadinessCreateANewHostRunFrom"),
    sync_host_evidence: L("generated.synchronizeLocalHostEvidenceOnlyDoNotInferSuccessWithoutTargetBound"),
    approve_assets: L("generated.approveCandidateAssetsPortsOrPathsForTheNextStage"),
  };
  return labels[actionType] || cleanText(summary);
}

export function actionRiskLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    low: L("generated.low"),
    medium: L("generated.medium"),
    high: L("generated.high"),
    local_environment: L("generated.localEnvironment"),
    high_risk_gate: L("generated.highRiskGate.ab2d39ee"),
  };
  return labels[value || ""] || cleanText(value || "-");
}

export function actionTypeLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    approve: L("generated.approve.b96f0dc7"),
    reject: L("generated.reject"),
    retry: L("generated.retry"),
    resume: L("generated.resume"),
    fork: L("generated.fork"),
    inspect: L("generated.inspect.62c826a6"),
    inspect_host_runtime: L("conversation.action.title.inspect_host_runtime"),
    install_or_configure_kali_tool: L("generated.localToolEnvironmentRepair"),
    repair_runtime_environment: L("conversation.action.title.repair_runtime_environment"),
    repair_model_provider: L("conversation.action.title.repair_model_provider"),
    adjust_runtime_quota: L("conversation.action.title.adjust_runtime_quota"),
    review_scope_or_policy: L("conversation.action.title.review_scope_or_policy"),
    review_operator_gate: L("conversation.action.title.review_operator_gate"),
    repair_knowledge_or_skill_context: L("conversation.action.title.repair_knowledge_or_skill_context"),
    collect_or_review_evidence: L("conversation.action.title.collect_or_review_evidence"),
    retry_runtime_task: L("conversation.action.title.retry_runtime_task"),
    host_runtime: L("generated.hostPentest"),
  };
  return labels[normalized] || cleanText(normalized.replace(/[_-]+/g, " ")) || "-";
}

const ACTION_GUIDANCE_KEYS: Record<string, string> = {
  inspect_host_runtime: "conversation.action.guidance.inspect_host_runtime",
  repair_runtime_environment: "conversation.action.guidance.repair_runtime_environment",
  install_or_configure_kali_tool: "conversation.action.guidance.repair_runtime_environment",
  repair_model_provider: "conversation.action.guidance.repair_model_provider",
  adjust_runtime_quota: "conversation.action.guidance.adjust_runtime_quota",
  review_scope_or_policy: "conversation.action.guidance.review_scope_or_policy",
  review_operator_gate: "conversation.action.guidance.review_operator_gate",
  repair_knowledge_or_skill_context: "conversation.action.guidance.repair_knowledge_or_skill_context",
  collect_or_review_evidence: "conversation.action.guidance.collect_or_review_evidence",
  retry_runtime_task: "conversation.action.guidance.retry_runtime_task",
};

/**
 * Operator guidance for an action candidate.  The control plane authors this
 * text in English (it is stored with the action event), so known action types
 * render their localized guidance and unknown ones fall back to the payload.
 */
export function actionGuidanceLabel(
  actionType: string | null | undefined,
  fallback: string,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const key = ACTION_GUIDANCE_KEYS[String(actionType || "").toLowerCase()];
  return key ? L(key) : cleanText(fallback);
}

export function actionTitleLabel(
  actionType: string | null | undefined,
  fallback: string,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const normalized = String(actionType || "").toLowerCase();
  if (!normalized || !ACTION_TYPE_KEYS.has(normalized)) return cleanText(fallback);
  return actionTypeLabel(normalized, L);
}

const ACTION_TYPE_KEYS = new Set([
  "inspect_host_runtime",
  "install_or_configure_kali_tool",
  "repair_runtime_environment",
  "repair_model_provider",
  "adjust_runtime_quota",
  "review_scope_or_policy",
  "review_operator_gate",
  "repair_knowledge_or_skill_context",
  "collect_or_review_evidence",
  "retry_runtime_task",
]);

export function failureCategoryLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const labels: Record<string, string> = {
    dependency_missing: L("generated.dependencyMissing"),
    target_unreachable: L("generated.targetUnreachable"),
    auth_failed: L("generated.authFailed"),
    tool_misuse: L("generated.toolMisuse"),
    evidence_insufficient: L("generated.evidenceInsufficient"),
    knowledge_skill: L("conversation.failure.knowledgeSkill"),
    evidence_gap: L("conversation.failure.evidenceGap"),
    llm_provider_error: L("conversation.failure.modelProvider"),
    operator_gate: L("conversation.failure.operatorGate"),
    no_progress: L("conversation.failure.noProgress"),
    structured_output_invalid: L("conversation.failure.structuredOutput"),
    agent_worker_runtime_error: L("conversation.failure.agentWorker"),
    tool_budget_exhausted: L("generated.budgetExhausted"),
    token_budget_exhausted: L("generated.budgetExhausted"),
    output_budget_exhausted: L("generated.budgetExhausted"),
  };
  const normalized = String(value || "").toLowerCase().trim().replace(/\s+/g, "_");
  return labels[normalized] || normalized.replace(/_/g, " ");
}

/**
 * The one reader for a blocker code.
 *
 * These codes are the platform's own names for "here is why this step stopped"
 * (task failure attribution, stage-1 result gaps, runtime budgets).  A known code
 * gets words; an unknown one is rendered as its own words rather than as a raw
 * snake_case token, because a token the operator cannot read is not a reading.
 */
export function blockerLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").trim().toLowerCase();
  const known: Record<string, string> = {
    missing_model_provider: "generated.missingModelProvider",
    missing_host_model: "generated.missingHostAgentModel",
    waiting_operator: "generated.waitingForOperator.2c71d14c",
    waiting_user: "generated.waitingForOperator.2c71d14c",
    no_approved_assets: "generated.noApprovedAsset",
    no_host_run: "generated.noHostRun",
    evidence_insufficient: "generated.evidenceInsufficient.e0e0056f",
    tool_unavailable: "generated.toolUnavailable",
    budget_exhausted: "generated.budgetExhausted",
    llm_token_budget_exhausted: "generated.budgetExhausted",
    token_budget_exhausted: "generated.budgetExhausted",
    tool_budget_exhausted: "generated.budgetExhausted",
    engagement_uncached_budget_exhausted: "generated.budgetExhausted",
    max_nodes_reached: "generated.stepBudgetReached",
  };
  const key = known[normalized];
  if (key) return L(key);
  const raw = String(value || "").trim();
  if (!raw) return "-";
  return raw.replace(/[_-]+/g, " ").slice(0, 120);
}

export function roleTitle(role: ConversationTurnView["role"], L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  if (role === "operator") return L("generated.you");
  if (role === "tool") return L("generated.tool");
  if (role === "gate") return L("generated.operatorGate");
  if (role === "system") return L("generated.system");
  return "Agent";
}

export function avatarLabel(role: ConversationTurnView["role"]): string {
  if (role === "operator") return "U";
  if (role === "tool") return "T";
  if (role === "gate") return "!";
  if (role === "system") return "S";
  return "A";
}

export function toneLabel(tone: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  return (
    {
      ok: L("generated.ok"),
      warn: L("generated.warn"),
      neutral: L("generated.neutral"),
      danger: L("generated.danger"),
      ready: L("generated.ready.a30bca2a"),
      // ``runtimeTaskTone`` maps a running task to this tone and the map had no entry for
      // it, so the badge fell through to the raw token: a Chinese console printed
      // "running" in English on every turn of a live session (measured 2026-09-19, reading
      // a session's timeline in a real browser).
      running: L("conversation.tone.running"),
    }[tone] || tone
  );
}

export function formatTime(value: string): string {
  // Delegates to the console's one timestamp format (see `product/time-format.ts`): this used
  // the browser's locale, which rendered US-style times in the Chinese console.
  return formatTimestamp(value);
}

export function toolName(call: Record<string, unknown>): string {
  const nested = call.arguments;
  if (
    String(call.tool_id || "") === "tool_call" &&
    nested &&
    typeof nested === "object" &&
    !Array.isArray(nested) &&
    typeof (nested as Record<string, unknown>).tool_id === "string"
  ) {
    return String((nested as Record<string, unknown>).tool_id);
  }
  return String(call.tool_id || call.name || call.tool_name || call.call_id || "tool");
}

// One map, one fallback: the tool-name table lives in product/tool-labels.ts, and this
// module used to keep a second copy that named the same tool differently (or, for a tool
// only the copy knew about, title-cased the raw id).
export { toolLabel } from "../product/tool-labels";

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
