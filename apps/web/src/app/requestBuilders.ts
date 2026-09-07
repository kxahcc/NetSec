import {
  blankToNull,
  csv,
  MCP_APPROVAL_STATUSES,
  optionalInt,
  parseNumberRecord,
  parseScalarRecord,
  parseStringArrayJson,
  splitListText,
  runtimeTaskSummary,
} from "../app-support";
import type {
  AgentRuntimeDispatchLoopRequest,
  AgentRuntimeDispatchRequest,
  AgentRuntimePlanRequest,
  AgentRuntimeSchedulerTickRequest,
  AgentRuntimeSession,
  AgentRuntimeSessionControlRequest,
  AgentRuntimeTask,
  AgentRuntimeTaskClaimRequest,
  AgentRuntimeTaskCreateRequest,
  AgentRuntimeTaskUpdateRequest,
  AgentRuntimeWorkerPoolUpdateRequest,
  AgentRuntimeWorkerReportRequest,
  Asset,
  ConversationMemoryQuery,
  MCPConnectorUpdateRequest,
  WebAssessmentResponse,
  WorkerPoolServicePreflightRequest,
} from "../types";

export interface RuntimeTaskDraftForm {
  agentRole: string;
  title: string;
  objective: string;
  workerKind: string;
  parentTaskId: string;
  dependsOnTaskIds: string;
  targetAssetIds: string;
  hostRunId: string;
  contextFingerprint: string;
  priority: string;
}

export interface RuntimeTaskUpdateForm {
  status: string;
  summary: string;
  nextAction: string;
  blockers: string;
  evidenceRefs: string;
  contextFingerprint: string;
}

export interface RuntimePlanForm {
  includeSupervisor: boolean;
  includeCompleted: boolean;
  workerKinds: string;
  maxTasks: string;
  reason: string;
}

export interface RuntimeClaimForm {
  agentRole: string;
  workerKind: string;
  workerId: string;
  holderId: string;
  ttlSeconds: string;
  targetAssetIds: string;
  hostRunId: string;
  includePlanned: boolean;
  includeWaitingUser: boolean;
  note: string;
}

export interface RuntimeSchedulerForm {
  ensurePlanMaterialized: boolean;
  includeSupervisor: boolean;
  includeCompleted: boolean;
  includePlanned: boolean;
  includeWaitingUser: boolean;
  agentRoles: string;
  workerKinds: string;
  targetAssetIds: string;
  hostRunId: string;
  maxClaims: string;
  maxActiveLeases: string;
  perRoleLimitJson: string;
  ttlSeconds: string;
  holderPrefix: string;
  workerIdPrefix: string;
  reason: string;
}

export interface RuntimeDispatchForm {
  ensurePlanMaterialized: boolean;
  includePlanned: boolean;
  includeWaitingUser: boolean;
  includeCompleted: boolean;
  agentRoles: string;
  workerKinds: string;
  targetAssetIds: string;
  hostRunId: string;
  maxTasks: string;
  maxActiveLeases: string;
  perRoleLimitJson: string;
  ttlSeconds: string;
  holderPrefix: string;
  workerIdPrefix: string;
  dryRun: boolean;
  ingestPassiveCandidates: boolean;
  loopMaxRounds: string;
  loopStopOnNoClaims: boolean;
  loopStopOnBlocker: boolean;
  loopStopOnWaitingUser: boolean;
  loopStopOnDeferred: boolean;
  reason: string;
}

export interface RuntimeWorkerPoolForm {
  enabled: boolean;
  paused: boolean;
  autoReapExpiredLeases: boolean;
  tickIntervalSeconds: string;
  notes: string;
}

export interface WorkerPoolPreflightForm {
  repoRoot: string;
  homeDir: string;
  pythonBin: string;
  controlPlaneUrl: string;
  staleAfterSeconds: string;
  requireOnlineRunner: boolean;
  checkSystemd: boolean;
}

export interface RuntimeLeaseForm {
  workerId: string;
  holderId: string;
}

export interface RuntimeWorkerReportForm {
  status: string;
  summary: string;
  nextAction: string;
  blockers: string;
  evidenceRefs: string;
  artifactRefs: string;
  metricsJson: string;
  releaseLease: boolean;
}

export interface RuntimeSessionForm {
  reason: string;
  includeChildTasks: boolean;
  workerPoolControl: string;
}

export interface ConversationMemoryForm {
  agentRole: NonNullable<ConversationMemoryQuery["agent_role"]>;
  query: string;
  tags: string;
  maxItems: string;
  maxMemoryTokens: string;
  includeDeferred: boolean;
}

export interface OperatorIntakeForm {
  message: string;
  explicitTargets: string[];
  engagementId: string;
  preferredStartPhase: string;
  riskMode: string;
  autonomyMode: string;
  skillMode: string;
  knowledgeEnabled: boolean;
  useContextCache: boolean;
}

export interface OperatorIntakeRequest {
  message: string;
  explicit_targets: string[];
  actor_id: string;
  engagement_id: string | null;
  preferred_start_phase: string;
  risk_mode: string;
  autonomy_mode: string;
  knowledge_enabled: boolean;
  skill_mode: string;
  use_context_cache: boolean;
  max_knowledge_hits: number;
  response_language: string;
}

export interface MCPConnectorForm {
  enabled: boolean;
  transport: string;
  commandJson: string;
  url: string;
  riskLevel: string;
  promptHint: string;
  notes: string;
  approvalStatus: string;
}

export interface KnowledgeForm {
  query: string;
}

export interface KnowledgeContextInput {
  knowledgeForm: KnowledgeForm;
  useContext: boolean;
  selectedAssets: Asset[];
  assetForm: { assetType: string };
  webAssessment?: WebAssessmentResponse | null;
}

export interface KnowledgeSearchRequest {
  query: string;
  technologies: string[];
  services: string[];
  vulnerability_families: string[];
  asset_types: string[];
  stages: string[];
  tags: string[];
  source_types: string[];
  include_untrusted: boolean;
  include_expired: boolean;
  max_results: number;
}

export interface SkillContextInput {
  query: string;
  selectedAssets: Asset[];
  assetForm: { assetType: string };
  engagementForm: { riskMode: string };
  webAssessment?: WebAssessmentResponse | null;
}

export interface SkillRecommendationContext {
  query: string;
  technologies: string[];
  services: string[];
  vulnerability_families: string[];
  asset_type: string;
  risk_mode: string;
  phase: string;
  max_results: number;
}

export function buildRuntimeTaskCreateRequest({
  draft,
  currentPhase,
  selectedAssetIds,
  selectedHostRunId,
  selectedRuntimeTask,
}: {
  draft: RuntimeTaskDraftForm;
  currentPhase?: string | null;
  selectedAssetIds: string[];
  selectedHostRunId: string;
  selectedRuntimeTask?: AgentRuntimeTask | null;
}): AgentRuntimeTaskCreateRequest {
  return {
    agent_role: draft.agentRole as AgentRuntimeTaskCreateRequest["agent_role"],
    title: draft.title.trim(),
    objective: draft.objective.trim(),
    phase: currentPhase || null,
    worker_kind: (draft.workerKind.trim() || null) as AgentRuntimeTaskCreateRequest["worker_kind"],
    parent_task_id: draft.parentTaskId.trim() || null,
    depends_on_task_ids: splitListText(draft.dependsOnTaskIds),
    target_asset_ids: draft.targetAssetIds.trim() ? splitListText(draft.targetAssetIds) : selectedAssetIds,
    host_run_id: draft.hostRunId.trim() || selectedHostRunId || null,
    context_fingerprint: draft.contextFingerprint.trim(),
    priority: optionalInt(draft.priority) ?? 50,
    actor_id: "operator",
    metadata: {
      draft_source: "operator_console",
      summary: runtimeTaskSummary(selectedRuntimeTask || null),
    },
  };
}

export function buildRuntimeTaskUpdateRequest({
  form,
  statusOverride,
}: {
  form: RuntimeTaskUpdateForm;
  statusOverride?: string | null;
}): AgentRuntimeTaskUpdateRequest {
  return {
    status: statusOverride ?? (form.status || null),
    summary: form.summary.trim(),
    next_action: form.nextAction.trim(),
    blockers: splitListText(form.blockers),
    evidence_refs: splitListText(form.evidenceRefs),
    context_fingerprint: form.contextFingerprint.trim(),
    actor_id: "operator",
    metadata: {
      summary: form.summary.trim(),
    },
  };
}

export function buildRuntimePlanRequest(form: RuntimePlanForm): AgentRuntimePlanRequest {
  return {
    actor_id: "operator",
    include_supervisor: form.includeSupervisor,
    include_completed: form.includeCompleted,
    worker_kinds: splitListText(form.workerKinds),
    max_tasks: optionalInt(form.maxTasks) ?? 12,
    reason: form.reason.trim() || "materialize current runtime worker plan",
  };
}

export function buildRuntimeClaimRequest({
  form,
  selectedAssetIds,
  selectedHostRunId,
}: {
  form: RuntimeClaimForm;
  selectedAssetIds: string[];
  selectedHostRunId: string;
}): AgentRuntimeTaskClaimRequest {
  return {
    actor_id: "operator",
    agent_role: form.agentRole === "auto" ? null : form.agentRole,
    worker_kind: form.workerKind.trim() || null,
    worker_id: form.workerId.trim(),
    holder_id: form.holderId.trim() || "operator",
    ttl_seconds: optionalInt(form.ttlSeconds) ?? 1800,
    target_asset_ids: form.targetAssetIds.trim() ? splitListText(form.targetAssetIds) : selectedAssetIds,
    host_run_id: form.hostRunId.trim() || selectedHostRunId || null,
    include_planned: form.includePlanned,
    include_waiting_user: form.includeWaitingUser,
    note: form.note.trim() || "claim next runtime task",
  };
}

export function buildRuntimeSchedulerTickRequest({
  form,
  selectedAssetIds,
  selectedHostRunId,
}: {
  form: RuntimeSchedulerForm;
  selectedAssetIds: string[];
  selectedHostRunId: string;
}): AgentRuntimeSchedulerTickRequest {
  return {
    actor_id: "runtime_scheduler",
    ensure_plan_materialized: form.ensurePlanMaterialized,
    include_supervisor: form.includeSupervisor,
    include_completed: form.includeCompleted,
    include_planned: form.includePlanned,
    include_waiting_user: form.includeWaitingUser,
    agent_roles: splitListText(form.agentRoles),
    worker_kinds: splitListText(form.workerKinds),
    target_asset_ids: form.targetAssetIds.trim() ? splitListText(form.targetAssetIds) : selectedAssetIds,
    host_run_id: form.hostRunId.trim() || selectedHostRunId || null,
    max_claims: optionalInt(form.maxClaims) ?? 4,
    max_active_leases: optionalInt(form.maxActiveLeases) ?? 8,
    per_role_limit: parseNumberRecord(form.perRoleLimitJson),
    ttl_seconds: optionalInt(form.ttlSeconds) ?? 1800,
    holder_prefix: form.holderPrefix.trim() || "worker",
    worker_id_prefix: form.workerIdPrefix.trim() || "worker",
    reason: form.reason.trim() || "scheduler tick",
  };
}

export function buildRuntimeDispatchRequest({
  form,
  selectedAssetIds,
  selectedHostRunId,
}: {
  form: RuntimeDispatchForm;
  selectedAssetIds: string[];
  selectedHostRunId: string;
}): AgentRuntimeDispatchRequest {
  return {
    actor_id: "runtime_dispatcher",
    ensure_plan_materialized: form.ensurePlanMaterialized,
    include_planned: form.includePlanned,
    include_waiting_user: form.includeWaitingUser,
    include_completed: form.includeCompleted,
    agent_roles: splitListText(form.agentRoles),
    worker_kinds: splitListText(form.workerKinds),
    target_asset_ids: form.targetAssetIds.trim() ? splitListText(form.targetAssetIds) : selectedAssetIds,
    host_run_id: form.hostRunId.trim() || selectedHostRunId || null,
    max_tasks: optionalInt(form.maxTasks) ?? 2,
    max_active_leases: optionalInt(form.maxActiveLeases) ?? 4,
    per_role_limit: parseNumberRecord(form.perRoleLimitJson),
    ttl_seconds: optionalInt(form.ttlSeconds) ?? 1800,
    holder_prefix: form.holderPrefix.trim() || "dispatcher",
    worker_id_prefix: form.workerIdPrefix.trim() || "dispatcher",
    dry_run: form.dryRun,
    ingest_passive_candidates: form.ingestPassiveCandidates,
    reason: form.reason.trim() || "run explicit maintenance runtime workers",
  };
}

export function buildRuntimeDispatchLoopRequest({
  form,
  dispatch,
}: {
  form: RuntimeDispatchForm;
  dispatch: AgentRuntimeDispatchRequest;
}): AgentRuntimeDispatchLoopRequest {
  return {
    actor_id: "runtime_dispatcher",
    dispatch,
    max_rounds: optionalInt(form.loopMaxRounds) ?? 3,
    stop_on_no_claims: form.loopStopOnNoClaims,
    stop_on_blocker: form.loopStopOnBlocker,
    stop_on_waiting_user: form.loopStopOnWaitingUser,
    stop_on_deferred: form.loopStopOnDeferred,
    reason: form.reason.trim() || "run bounded maintenance runtime dispatch loop",
  };
}

export function buildRuntimeWorkerPoolUpdateRequest({
  form,
  dispatchForm,
  dispatch,
}: {
  form: RuntimeWorkerPoolForm;
  dispatchForm: RuntimeDispatchForm;
  dispatch: AgentRuntimeDispatchRequest;
}): AgentRuntimeWorkerPoolUpdateRequest {
  return {
    actor_id: "operator",
    enabled: form.enabled,
    paused: form.enabled ? form.paused : true,
    auto_reap_expired_leases: form.autoReapExpiredLeases,
    dispatch,
    max_rounds: optionalInt(dispatchForm.loopMaxRounds) ?? 3,
    stop_on_no_claims: dispatchForm.loopStopOnNoClaims,
    stop_on_blocker: dispatchForm.loopStopOnBlocker,
    stop_on_waiting_user: dispatchForm.loopStopOnWaitingUser,
    stop_on_deferred: dispatchForm.loopStopOnDeferred,
    tick_interval_seconds: optionalInt(form.tickIntervalSeconds) ?? 10,
    notes: form.notes.trim(),
    reason: form.enabled ? (form.paused ? "pause maintenance dispatch" : "enable maintenance dispatch") : "disable maintenance dispatch",
  };
}

export function buildWorkerPoolServicePreflightRequest(form: WorkerPoolPreflightForm): WorkerPoolServicePreflightRequest {
  return {
    repo_root: blankToNull(form.repoRoot),
    home_dir: blankToNull(form.homeDir),
    python_bin: blankToNull(form.pythonBin),
    control_plane_url: form.controlPlaneUrl.trim() || "http://127.0.0.1:8000",
    stale_after_seconds: optionalInt(form.staleAfterSeconds) ?? 120,
    require_online_runner: form.requireOnlineRunner,
    check_systemd: form.checkSystemd,
  };
}

export function buildRuntimeWorkerReportRequest({
  task,
  leaseForm,
  reportForm,
}: {
  task: AgentRuntimeTask;
  leaseForm: RuntimeLeaseForm;
  reportForm: RuntimeWorkerReportForm;
}): AgentRuntimeWorkerReportRequest {
  return {
    lease_id: task.lease?.lease_id || "",
    worker_id: task.lease?.worker_id || leaseForm.workerId.trim() || task.worker_kind,
    holder_id: task.lease?.holder_id || leaseForm.holderId.trim() || "operator",
    status: reportForm.status,
    summary: reportForm.summary.trim(),
    next_action: reportForm.nextAction.trim(),
    blockers: splitListText(reportForm.blockers),
    evidence_refs: splitListText(reportForm.evidenceRefs),
    artifact_refs: splitListText(reportForm.artifactRefs),
    metrics: parseScalarRecord(reportForm.metricsJson),
    release_lease: reportForm.releaseLease,
    actor_id: task.lease?.holder_id || "worker",
    metadata: {
      reported_from_web: true,
    },
  };
}

export function buildRuntimeSessionControlRequest({
  action,
  sourceTaskIdOverride = "",
  operatorMessage = "",
  form,
  selectedRuntimeTask,
  selectedRuntimeSession,
}: {
  action: "pause" | "continue" | "fork";
  sourceTaskIdOverride?: string;
  operatorMessage?: string;
  form: RuntimeSessionForm;
  selectedRuntimeTask?: AgentRuntimeTask | null;
  selectedRuntimeSession?: AgentRuntimeSession | null;
}): AgentRuntimeSessionControlRequest {
  const sourceTaskId =
    action === "fork" ? sourceTaskIdOverride || selectedRuntimeTask?.task_id || selectedRuntimeSession?.root_task_id || "" : "";
  return {
    actor_id: "operator",
    operator_message: action === "continue" ? operatorMessage.trim() : "",
    reason:
      form.reason.trim() ||
      (action === "pause"
        ? "operator paused runtime session from Web console"
        : action === "continue"
          ? "operator continued runtime session from Web console"
          : "operator forked runtime session from Web console"),
    include_child_tasks: form.includeChildTasks,
    source_task_id: sourceTaskId || undefined,
    worker_pool_control:
      action === "pause"
        ? "pause"
        : action === "continue"
          ? "resume"
          : "unchanged",
    metadata: {
      controlled_from_web: true,
      control_action: action,
      source_task_id: sourceTaskId || undefined,
    },
  };
}

export function buildConversationMemoryQuery({
  form,
  selectedMissionId,
  selectedConversationId,
  selectedGraphRunId,
  selectedAssetIds,
  selectedHostRunId,
}: {
  form: ConversationMemoryForm;
  selectedMissionId: string;
  selectedConversationId: string;
  selectedGraphRunId: string;
  selectedAssetIds: string[];
  selectedHostRunId: string;
}): ConversationMemoryQuery {
  const resolvedRole = form.agentRole === "auto" ? (selectedHostRunId ? "host_pentest" : "auto") : form.agentRole;
  return {
    agent_role: resolvedRole,
    mission_id: selectedMissionId,
    conversation_id: selectedConversationId,
    graph_run_id: selectedGraphRunId,
    query: form.query.trim(),
    asset_ids: selectedAssetIds,
    host_run_id: selectedHostRunId || null,
    tags: splitListText(form.tags),
    max_items: optionalInt(form.maxItems) ?? 32,
    max_memory_tokens: optionalInt(form.maxMemoryTokens) ?? 6000,
    include_deferred: form.includeDeferred,
    include_annotations: true,
  };
}

export function buildOperatorIntakeRequest({
  form,
  responseLanguage,
  streamId,
}: {
  form: OperatorIntakeForm;
  responseLanguage: string;
  streamId?: string;
}): OperatorIntakeRequest {
  return {
    message: form.message,
    explicit_targets: form.explicitTargets,
    actor_id: "operator",
    // The composer always creates a NEW authorized task.  Inheriting the
    // currently open engagement would resume its old graph state (e.g. a
    // stale stage1_summary/target_selection) instead of starting fresh
    // discovery, which looks like "no mapping and straight to Host".
    engagement_id: null,
    preferred_start_phase: form.preferredStartPhase,
    risk_mode: form.riskMode,
    autonomy_mode: form.autonomyMode,
    knowledge_enabled: form.knowledgeEnabled,
    skill_mode: form.skillMode,
    use_context_cache: form.useContextCache,
    max_knowledge_hits: 6,
    response_language: responseLanguage,
    ...(streamId ? { stream_id: streamId } : {}),
  };
}

export function buildMcpConnectorUpdateRequest(form: MCPConnectorForm): MCPConnectorUpdateRequest {
  const approvalStatus = MCP_APPROVAL_STATUSES.includes(form.approvalStatus)
    ? (form.approvalStatus as MCPConnectorUpdateRequest["approval_status"])
    : "pending";
  return {
    enabled: form.enabled,
    transport: form.transport === "http" ? "http" : "stdio",
    command: form.transport === "stdio" ? parseStringArrayJson(form.commandJson, "MCP command") : [],
    url: form.transport === "http" ? blankToNull(form.url) : null,
    risk_level: form.riskLevel === "high" || form.riskLevel === "medium" ? form.riskLevel : "low",
    prompt_hint: form.promptHint,
    notes: form.notes,
    approval_status: approvalStatus,
    actor_id: "operator",
    reason: "operator updated external MCP connector from Web console",
  };
}

export function buildKnowledgeSearchRequest({
  knowledgeForm,
  useContext,
  selectedAssets,
  assetForm,
  webAssessment,
}: KnowledgeContextInput): KnowledgeSearchRequest {
  const selectedAssetType = selectedAssets[0]?.asset_type || assetForm.assetType || "subdomain";
  const surface = webAssessment?.web_surface;
  const observedServices = surface?.service_observations?.map((item) => item.service).filter(Boolean) || [];
  const findingFamilies = webAssessment?.candidate_findings?.map((finding) => finding.category).filter(Boolean) || [];
  const queryTerms = [
    ...(surface?.technologies || []),
    ...(surface?.services || []),
    ...observedServices,
    ...findingFamilies,
  ].filter(Boolean);
  return {
    query: useContext ? knowledgeForm.query || queryTerms.join(" ") || "web asset intelligence" : knowledgeForm.query,
    technologies: useContext && surface?.technologies?.length ? surface.technologies : ["generic-web"],
    services:
      useContext && (surface?.services?.length || observedServices.length)
        ? Array.from(new Set([...(surface?.services || []), ...observedServices]))
        : ["http", "https"],
    vulnerability_families: useContext && findingFamilies.length ? Array.from(new Set(findingFamilies)) : ["exposure"],
    asset_types: [selectedAssetType],
    stages: ["web_asset", "scope_confirmation", "reporting"],
    tags: ["web"],
    source_types: ["builtin", "upstream", "tool_doc", "imported_file", "web", "experiment"],
    include_untrusted: true,
    include_expired: false,
    max_results: 8,
  };
}

export function buildSkillRecommendationContext({
  query,
  selectedAssets,
  assetForm,
  engagementForm,
  webAssessment,
}: SkillContextInput): SkillRecommendationContext {
  const surface = webAssessment?.web_surface;
  const observedServices = surface?.service_observations?.map((item) => item.service).filter(Boolean) || [];
  const findingFamilies = webAssessment?.candidate_findings?.map((finding) => finding.category).filter(Boolean) || [];
  return {
    query: query.trim(),
    technologies: surface?.technologies?.length ? surface.technologies : ["generic-web"],
    services:
      surface?.services?.length || observedServices.length
        ? Array.from(new Set([...(surface?.services || []), ...observedServices]))
        : ["http", "https"],
    vulnerability_families: findingFamilies.length ? Array.from(new Set(findingFamilies)) : ["exposure"],
    asset_type: selectedAssets[0]?.asset_type || assetForm.assetType || "subdomain",
    risk_mode: engagementForm.riskMode,
    phase: "",
    max_results: 8,
  };
}

export function buildKnowledgeOnlineAppliesTo(contextQuery: KnowledgeSearchRequest) {
  return {
    technologies: contextQuery.technologies,
    services: contextQuery.services,
    vulnerability_families: contextQuery.vulnerability_families,
    asset_types: contextQuery.asset_types,
    stages: contextQuery.stages,
  };
}

export function buildKnowledgeTags(tags: string): string[] {
  return csv(tags);
}
