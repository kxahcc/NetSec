import type { RoleModelProviderStatus } from "./system";

export interface RuntimeV3RunSummary {
  run_id: string;
  task_id: string;
  project_id?: string;
  objective: string;
  task_type: string;
  agent_role?: string;
  agent_profile_id?: string;
  agent_profile_version?: string;
  preset_id?: string;
  preset_version?: string;
  target_context?: string;
  continuity_mode?: string;
  agent_instance_id?: string;
  parent_agent_instance_id?: string;
  effective_profile_hash?: string;
  scope_targets?: string[];
  resource_scope_targets?: string[];
  capability_packs?: string[];
  environment_profile?: string;
  environment_id?: string;
  environment_kind?: string;
  effective_approval_policy?: string;
  model_route_id?: string;
  reasoning_effort?: string;
  model_selection_source?: string;
  reasoning_selection_source?: string;
  max_cost_usd?: number | null;
  max_uncached_tokens?: number | null;
  max_tool_calls?: number | null;
  max_total_tokens?: number | null;
  max_steps?: number;
  adapter_id?: string;
  target_lifecycle?: "persistent" | "ephemeral";
  task_package?: string;
  project_materials?: RuntimeV3ProjectMaterialContextEntry[];
  status: "planned" | "running" | "paused" | "succeeded" | "partial" | "failed" | "cancelled";
  terminal_reason: string | null;
  turn_count: number;
  observation_count: number;
  evidence_count: number;
  provider_identity?: string;
  model_identity?: string;
  model_calls?: number;
  tool_call_count?: number;
  prompt_tokens?: number;
  cached_prompt_tokens?: number;
  uncached_prompt_tokens?: number;
  completion_tokens?: number;
  cache_hit_rate?: number;
  estimated_cost_usd?: number;
  contract_failure_count?: number;
  duplicate_action_count?: number;
  report_status: "not_started" | "pending" | "final" | "failed";
  revision: number;
  accepted_result_present?: boolean;
  accepted_result?: string;
  accepted_result_sha256?: string;
  accepted_result_source?: string;
  accepted_result_sequence?: number;
}

export interface RuntimeV3ProjectMaterialContextEntry {
  name: string;
  kind: "file" | "archive" | "git_repository";
  workspace_path: string;
  content_sha256: string;
  source_ref: string;
  resolved_commit: string;
}

export interface RuntimeV3CapabilityCallView {
  call_id: string;
  capability_id: string;
  provider: string;
  status: string;
  started_sequence: number;
  finished_sequence: number | null;
}

export interface RuntimeV3HarnessContextMetrics {
  model_decisions: number;
  samples: number;
  missing_samples: number;
  malformed_samples: number;
  agent_instances: number;
  stable_prefix_changes: number;
  compaction_count: number;
  max_context_generation: number;
  max_history_entries: number;
  max_observation_pointers: number;
  max_evidence_pointers: number;
  max_prompt_tokens: number | null;
  mean_prompt_tokens: number | null;
  window_tokens: number | null;
  watermark_tokens: number | null;
  over_watermark_samples: number;
  max_prompt_to_watermark_ratio: number | null;
  max_compaction_retained_ratio: number | null;
  compaction_target_overrun_count: number;
}

export interface RuntimeV3HarnessMetrics {
  schema_version: string;
  status: "passed" | "failed" | "incomplete";
  model_usage: {
    model_calls: number;
    prompt_tokens: number;
    cached_prompt_tokens: number;
    uncached_prompt_tokens: number;
    completion_tokens: number;
    estimated_cost_usd: number;
    provider_identities: string[];
    model_identities: string[];
  };
  cache: {
    agent_invocations: number;
    measured_samples: number;
    agent_cache_samples: number;
    missing_telemetry_samples: number;
    measured_prompt_tokens: number;
    measured_cached_prompt_tokens: number;
    overall_cache_hit_rate: number | null;
    cold_start_samples: number;
    steady_state_samples: number;
    steady_state_prompt_tokens: number;
    steady_state_cached_prompt_tokens: number;
    steady_state_cache_hit_rate: number | null;
  };
  context: RuntimeV3HarnessContextMetrics;
  active_tools: {
    samples: number;
    min_active_tools: number | null;
    max_active_tools: number | null;
    mean_active_tools: number | null;
    min_resident_tools: number | null;
    max_resident_tools: number | null;
    max_control_actions: number;
    tool_surface_changes: number;
    distinct_tool_surfaces: number;
  };
  tool_latency: {
    samples: number;
    failed_samples: number;
    in_flight_samples: number;
    missing_samples: number;
    min_ms: number | null;
    mean_ms: number | null;
    p50_ms: number | null;
    p95_ms: number | null;
    max_ms: number | null;
    total_ms: number;
    slowest_capability_id: string;
  };
  delegation: {
    requests: number;
    rejected_requests: number;
    outcomes: number;
    completed: number;
    partial: number;
    blocked: number;
    unavailable: number;
    cancelled: number;
    failed: number;
    unknown: number;
    malformed_results: number;
    completed_rate: number | null;
    evidence_bearing_results: number;
    evidence_bearing_rate: number | null;
    evidence_refs_returned: number;
    unresolved_gap_count: number;
    steps_used: number;
    prompt_tokens: number;
    distinct_role_count: number;
    max_depth: number;
  };
  memory: {
    policy_mode: string;
    cross_run_policy_enabled: boolean;
    recall_samples: number;
    turns_with_recalls: number;
    recall_record_samples: number;
    agent_instance_record_samples: number;
    work_session_record_samples: number;
    project_record_samples: number;
    global_knowledge_record_samples: number;
    cross_run_record_samples: number;
    max_records_per_turn: number;
    scope_violation_count: number;
  };
  recovery: {
    resume_count: number;
    tool_recovery_count: number;
    delegation_recovery_count: number;
    evaluator_recovery_count: number;
    replayed_pending_action_count: number;
    cleanup_unverified_terminal_events: number;
  };
}

export interface ProjectAnalyticsAnomaly {
  schema_version: string;
  anomaly_id: string;
  kind: string;
  severity: "info" | "warning" | "error";
  count: number;
  run_ids: string[];
  gate_id: string;
  observed: number | null;
  threshold: number | null;
  unit: "count" | "ratio" | "tokens";
  source: string;
}

export interface ProjectRunAnalyticsRow {
  run_id: string;
  title: string;
  status: string;
  task_type: string;
  harness_status: "passed" | "failed" | "incomplete";
  has_model_telemetry: boolean;
  model_calls: number;
  prompt_tokens: number;
  cached_prompt_tokens: number;
  uncached_prompt_tokens: number;
  completion_tokens: number;
  estimated_cost_usd: number;
  cache_hit_rate: number | null;
  steady_state_cache_hit_rate: number | null;
  cache_measured_samples: number;
  cache_missing_samples: number;
  contract_failure_count: number;
  duplicate_action_count: number;
  anomaly_kinds: string[];
}

export interface ProjectRunAnalyticsView {
  schema_version: string;
  project_id: string;
  generated_at: string;
  scope: {
    run_count: number;
    active_run_count: number;
    completed_run_count: number;
    attention_run_count: number;
    final_report_count: number;
  };
  model_usage: {
    model_calls: number;
    prompt_tokens: number;
    cached_prompt_tokens: number;
    uncached_prompt_tokens: number;
    completion_tokens: number;
    estimated_cost_usd: number;
    measured_runs: number;
    missing_telemetry_runs: number;
  };
  harness: {
    cache_measured_samples: number;
    cache_missing_samples: number;
    cache_cold_start_samples: number;
    cache_steady_samples: number;
    overall_cache_hit_rate: number | null;
    steady_state_cache_hit_rate: number | null;
    context_samples: number;
    context_missing_samples: number;
    stable_prefix_changes: number;
    compaction_count: number;
    max_prompt_tokens: number | null;
    max_context_watermark_tokens: number | null;
    context_over_watermark_samples: number;
    max_compaction_retained_ratio: number | null;
    compaction_target_overrun_count: number;
    active_tool_samples: number;
    mean_active_tools: number | null;
    max_active_tools: number | null;
    tool_surface_changes: number;
    tool_latency_samples: number;
    failed_tool_latency_samples: number;
    max_tool_p95_ms: number | null;
    slowest_tool_latency_ms: number | null;
    slowest_capability_id: string;
    delegation_requests: number;
    delegation_completed: number;
    delegation_blocked: number;
    delegation_failed: number;
    max_delegation_depth: number;
    memory_recall_samples: number;
    memory_scope_violation_count: number;
    recovery_resume_count: number;
    tool_recovery_count: number;
    delegation_recovery_count: number;
    evaluator_recovery_count: number;
    replayed_pending_action_count: number;
    cleanup_unverified_count: number;
    harness_passed_runs: number;
    harness_failed_runs: number;
    harness_incomplete_runs: number;
  };
  anomalies: ProjectAnalyticsAnomaly[];
  runs: ProjectRunAnalyticsRow[];
  projection_sha256: string;
}
export interface RuntimeV3TimelineEvent {
  sequence: number;
  event_type: string;
  occurred_at: string;
  actor: string;
  summary: string;
  observation_id: string;
  action_id: string;
  evidence_id: string;
}

export interface RuntimeV3Action {
  action_id: string;
  sequence: number;
  kind: string;
  status: "accepted" | "rejected";
  summary: string;
  occurred_at: string;
}

export interface RuntimeV3Observation {
  observation_id: string;
  sequence: number;
  kind: string;
  status: string;
  summary: string;
  action_summary?: string;
  target: string;
  trust_level: string;
  occurred_at: string;
}

export interface RuntimeV3Evidence {
  evidence_id: string;
  observation_id: string;
  kind: string;
  summary: string;
  action_summary?: string;
  target: string;
  artifact_id: string;
  observed_at: string;
}

export interface RuntimeV3Claim {
  claim_id: string;
  step: number;
  summary: string;
  evidence_ids: string[];
  created_at: string;
}

export interface RuntimeV3Verdict {
  verdict_id: string;
  claim_id: string;
  canonical_finding_id: string;
  status: "accepted" | "rejected" | "inconclusive" | "pending";
  reason: string;
  evidence_ids: string[];
  verifier_id: string;
  created_at: string;
}

export interface RuntimeV3Finding {
  finding_id: string;
  title: string;
  summary: string;
  verified_result: string;
  verified_result_source: string;
  evidence_ids: string[];
  verdict_ids: string[];
  aliases: string[];
  provenance_ids: string[];
  created_at: string;
}

export interface RuntimeV3EvaluatorReceipt {
  evaluator_id: string;
  disposition: "accepted" | "duplicate" | "rejected" | "pending" | "unknown" | "unreachable";
  completion: "complete" | "partial" | "none" | "unknown";
  accepted_answer: string;
  completed_count: number | null;
  total_count: number | null;
  fields: Record<string, string | number | boolean | null>;
}

export interface RuntimeV3Artifact {
  artifact_id: string;
  media_type: string;
  size: number;
  sha256: string;
  summary: string;
  download_uri: string;
}

export interface RuntimeV3Approval {
  approval_id: string;
  action_id: string;
  action_sha256: string;
  target: string;
  risk: string;
  scope_hash: string;
  status: "not_required" | "pending" | "approved" | "rejected" | "expired";
  expires_at: string | null;
}

export interface RuntimeV3EvaluatorFeedback {
  status: "accepted" | "rejected" | "pending" | "unknown" | "unreachable";
  message: string;
  submission_id: string;
  score: number | null;
  receipt?: RuntimeV3EvaluatorReceipt | null;
  sequence: number;
  artifact_id: string;
  download_uri: string;
}

export interface RuntimeV3Report {
  report_id: string;
  status: "not_started" | "pending" | "final" | "failed";
  markdown: string;
  provenance_ids: string[];
  source_event_ids: string[];
  source_revision: number;
  source_sha256: string;
  content_sha256: string;
  generated_at: string | null;
}

export interface RuntimeV3WorkspaceSync {
  schema_version: string;
  status: "synced" | "failed";
  revision: number;
  sequence: number;
  verified: boolean;
  sync_mode: "full" | "incremental" | "unknown";
  added: number;
  modified: number;
  deleted: number;
  conflicts: number;
  added_paths: string[];
  modified_paths: string[];
  deleted_paths: string[];
  conflict_paths: string[];
  conflict_backup_available: boolean;
  remote_tree_sha256: string;
  local_workspace_sha256: string;
  error: string;
  last_synced_at: string | null;
}

export interface RuntimeV3RunViewModel {
  summary: RuntimeV3RunSummary;
  timeline: RuntimeV3TimelineEvent[];
  actions: RuntimeV3Action[];
  capability_calls?: RuntimeV3CapabilityCallView[];
  observations: RuntimeV3Observation[];
  evidence: RuntimeV3Evidence[];
  claims: RuntimeV3Claim[];
  verdicts: RuntimeV3Verdict[];
  findings: RuntimeV3Finding[];
  artifacts: RuntimeV3Artifact[];
  approvals: RuntimeV3Approval[];
  evaluator_feedback: RuntimeV3EvaluatorFeedback[];
  report: RuntimeV3Report;
  harness_metrics?: RuntimeV3HarnessMetrics | null;
  workspace_sync?: RuntimeV3WorkspaceSync | null;
}

export interface TaskSolvingBudget {
  cost_usd: number;
  total_tokens: number;
  uncached_tokens?: number;
  tool_calls: number;
  wall_seconds?: number;
}

export interface TaskSolvingMetrics {
  schema_version: string;
  run_id: string;
  task_solving_enabled: boolean;
  goal_count: number;
  fact_count: number;
  facts_by_trust: Record<string, number>;
  intent_count: number;
  intents_by_status: Record<string, number>;
  active_lease_count: number;
  expired_lease_count: number;
  revoked_lease_count: number;
  unreconciled_reservation_count: number;
  reserved_cost_usd: number;
  reserved_total_tokens: number;
  reserved_uncached_tokens: number;
  reserved_tool_calls: number;
  pending_hint_count: number;
  worker_trace_count: number;
}

export interface TaskSolvingIntentView {
  intent_id: string;
  title: string;
  hypothesis: string;
  status: string;
  effect_class: "read_only" | "mutating" | "unknown" | string;
  target: string;
  target_generation: number;
  priority: number;
  attempts: number;
  max_attempts: number;
  blocked_reason: string;
  current_worker_slot: number;
  depends_on_count: number;
  reserved_budget: TaskSolvingBudget;
  reconciled_usage: TaskSolvingBudget;
  updated_at: string;
}

export interface TaskSolvingWorkerView {
  slot: number;
  status: string;
  intent_id: string;
  intent_title: string;
  effect_class: string;
  attempt: number;
  target_generation: number;
  started_at: string | null;
  heartbeat_at: string | null;
  expires_at: string | null;
  reserved_budget: TaskSolvingBudget;
  reconciled_usage: TaskSolvingBudget;
  reservation_status: string;
  tool_calls: number;
  model_calls: number;
  last_summary: string;
  unresolved_questions: string[];
}

export interface TaskSolvingGoalView {
  title: string;
  description: string;
  status: string;
  scope_targets: string[];
  acceptance_conditions: string[];
  constraints: Array<{
    kind: string;
    statement: string;
    immutable: boolean;
  }>;
}

export interface TaskSolvingFactView {
  trust_level: string;
  kind: string;
  summary: string;
  target: string;
  target_generation: number;
  stale: boolean;
  evidence_count: number;
  artifact_count: number;
  created_at: string;
}

export interface TaskSolvingHintView {
  source: string;
  message: string;
  scope: string;
  kind: string;
  intent_id: string;
  drained: boolean;
  created_at: string;
}

export interface RuntimeV3TaskBoardView {
  schema_version: string;
  run_id: string;
  enabled: boolean;
  mode?: string;
  target_generations?: Array<{ target: string; generation: number }>;
  metrics?: TaskSolvingMetrics;
  overview?: {
    goal_count: number;
    fact_count: number;
    intent_count: number;
    active_worker_count: number;
    blocking_reasons: string[];
    target_health: string;
  };
  goals?: TaskSolvingGoalView[];
  facts?: TaskSolvingFactView[];
  intents?: TaskSolvingIntentView[];
  workers?: TaskSolvingWorkerView[];
  hints?: TaskSolvingHintView[];
}

export interface RuntimeV3CatalogCapability {
  capability_id: string;
  description: string;
  domains: string[];
  scope_type: string;
  effect_class: string;
  risk: string;
}

export interface RuntimeV3CatalogPack {
  pack_id: string;
  description: string;
  domains: string[];
  dependencies: string[];
  capabilities: RuntimeV3CatalogCapability[];
}

export interface RuntimeV3CatalogRole {
  role: string;
  profile_id: string;
  domains: string[];
  task_types: string[];
  summary: string;
  skills: string[];
  delegation_enabled: boolean;
}

export interface RuntimeV3CatalogPreset {
  preset_id: string;
  version: string;
  title: string;
  summary: string;
  allowed_target_contexts: string[];
  allowed_continuity_modes: string[];
  delegation_enabled: boolean;
}

export interface RuntimeV3CatalogEnvironment {
  profile_id: string;
  environment_id: string;
  kind: string;
  network_policy: string;
  filesystem_policy: string;
  supports_shell: boolean;
  supports_browser: boolean;
  supports_binary_execution: boolean;
  supports_long_running_process: boolean;
  supports_persistent_workspace: boolean;
  allowed_packs: string[];
}

export type RuntimeV3AdapterTargetMode = "fixed" | "dynamic" | "none";
export type RuntimeV3AdapterTargetLifecycle = "persistent" | "ephemeral";

export interface RuntimeV3CatalogAdapter {
  adapter_id: string;
  version: string;
  task_type: string;
  objective: string;
  target?: string;
  capability_packs: string[];
  has_evaluator: boolean;
  target_mode?: RuntimeV3AdapterTargetMode;
  target_lifecycle?: RuntimeV3AdapterTargetLifecycle;
  environment_id?: string;
  source?: "config" | "task_package";
  binding_mode?: "self_contained" | "task_manifest";
  profile_id?: string;
  manifest_id?: string;
  title?: string;
  task_package?: string;
  available?: boolean;
  error?: string;
}

export interface RuntimeV3CatalogResponse {
  schema_version: "netsec.runtime_v3_catalog/1";
  task_types: string[];
  roles: RuntimeV3CatalogRole[];
  presets: RuntimeV3CatalogPreset[];
  capability_packs: RuntimeV3CatalogPack[];
  environments: RuntimeV3CatalogEnvironment[];
  adapters: RuntimeV3CatalogAdapter[];
  target_contexts: string[];
  continuity_modes: string[];
  delivery_modes: string[];
  default_preset_id: string;
  default_target_context: string;
  default_continuity_mode: string;
  default_delivery_mode: string;
  default_capability_packs: string[];
  default_environment_profile: string;
  default_task_type: string;
  default_max_steps: number;
  max_steps_limit: number;
  task_package_enabled: boolean;
}

export interface RuntimeV3PackageInstallResponse {
  schema_version: "netsec.runtime_v3_package_install/1";
  package_name: string;
  filename: string;
  sha256: string;
  archive_bytes: number;
  file_count: number;
  extracted_bytes: number;
  task_manifest_id?: string;
  adapter_id?: string;
}

export type RuntimeV3BenchmarkBriefStatus =
  | "compiled"
  | "running"
  | "completed"
  | "failed";

export interface RuntimeV3BenchmarkBriefSubmission {
  brief_text: string;
  target_scopes?: string[];
  budget_overrides?: Record<string, number>;
  execute?: boolean;
}

export interface RuntimeV3BenchmarkBriefJob {
  schema_version: "netsec.runtime_v3_benchmark_brief_job/1";
  job_id: string;
  status: RuntimeV3BenchmarkBriefStatus;
  benchmark_id: string;
  created_at: string;
  updated_at: string;
  compilation?: Record<string, unknown> | null;
  result?: Record<string, unknown> | null;
  error: string;
}

export interface RuntimeV3PreflightCheck {
  name: string;
  status: "passed" | "failed" | "skipped";
  message: string;
}

export interface RuntimeV3AdapterPreflightResponse {
  schema_version: "netsec.runtime_v3_adapter_preflight/1";
  adapter_id: string;
  task_type: string;
  task_package: string;
  manifest_id: string;
  passed: boolean;
  checks: RuntimeV3PreflightCheck[];
}

export interface RuntimeV3ModelRoleDefinition {
  role: string;
  group: "core" | "domain";
  profile_id: string;
  domains: string[];
  task_types: string[];
  summary: string;
  skills: string[];
  delegation_enabled: boolean;
}

export interface RuntimeV3ModelRoleCatalogResponse {
  schema_version: string;
  roles: RuntimeV3ModelRoleDefinition[];
  role_profiles: RoleModelProviderStatus[];
}

export type RuntimeV3TraceExchangeStatus = "pending" | "completed" | "failed";
export type RuntimeV3TraceCaptureStatus =
  | "complete"
  | "incomplete"
  | "unavailable";

export interface RuntimeV3TraceSegment {
  schema_version: "netsec.runtime_v3_trace_exchange/1";
  exchange_id: string;
  position: number;
  kind: "message" | "tool_catalog" | "request_options" | "provider_response";
  label: string;
  artifact: {
    artifact_id: string;
    uri: string;
    sha256: string;
    media_type: string;
    size: number;
    summary: string;
  };
  original_sha256: string;
  original_size_bytes: number;
  truncated: boolean;
  omitted: boolean;
  metadata: Record<string, unknown>;
}

export interface RuntimeV3ModelExchangeTrace {
  schema_version: "netsec.runtime_v3_trace_exchange/1";
  exchange_id: string;
  trace_id: string;
  run_id: string;
  project_id: string;
  work_session_id: string;
  agent_instance_id: string;
  parent_agent_instance_id: string;
  operation_id: string;
  step: number;
  attempt: number;
  role: string;
  provider_identity: string;
  model_identity: string;
  status: RuntimeV3TraceExchangeStatus;
  capture_status: RuntimeV3TraceCaptureStatus;
  provider_request_id: string;
  error_code: string;
  error_summary: string;
  retryable: boolean;
  request_sha256: string;
  response_sha256: string;
  prompt_tokens: number;
  cached_prompt_tokens: number;
  completion_tokens: number;
  estimated_cost_usd: number | null;
  started_at: string;
  completed_at: string | null;
  segments: RuntimeV3TraceSegment[];
  metadata: Record<string, unknown>;
}

export interface RuntimeV3TraceExchangeListResponse {
  run_id: string;
  schema_available: boolean;
  exchanges: RuntimeV3ModelExchangeTrace[];
  next_cursor: string;
}

export interface RuntimeV3TraceExchangeResponse {
  run_id: string;
  exchange: RuntimeV3ModelExchangeTrace;
}

export interface RuntimeV3TraceRequestView {
  exchange_id: string;
  messages: Record<string, unknown>[];
  request_options: Record<string, unknown>;
  complete: boolean;
  truncated: boolean;
  missing_positions: number[];
}

export interface RuntimeV3TraceRequestResponse {
  run_id: string;
  request: RuntimeV3TraceRequestView;
}

export interface RuntimeV3TraceResponseView {
  exchange_id: string;
  payload: Record<string, unknown> | null;
  complete: boolean;
  truncated: boolean;
  missing_segment: boolean;
}

export interface RuntimeV3TraceResponseResponse {
  run_id: string;
  response: RuntimeV3TraceResponseView;
}

export interface RuntimeV3TraceFacetValue {
  value: string | number;
  count: number;
}

export interface RuntimeV3TraceFacetsResponse {
  run_id: string;
  schema_available: boolean;
  agents: RuntimeV3TraceFacetValue[];
  roles: RuntimeV3TraceFacetValue[];
  providers: RuntimeV3TraceFacetValue[];
  models: RuntimeV3TraceFacetValue[];
  statuses: RuntimeV3TraceFacetValue[];
  error_codes: RuntimeV3TraceFacetValue[];
  steps: RuntimeV3TraceFacetValue[];
}

export interface RuntimeV3TraceQuery {
  agent_instance_id?: string;
  role?: string;
  provider_identity?: string;
  model_identity?: string;
  status?: RuntimeV3TraceExchangeStatus;
  error_code?: string;
  step?: number;
  cursor?: string;
  limit?: number;
}

export type RuntimeV3ToolTraceOutcome =
  | "running"
  | "ok"
  | "blocked"
  | "error"
  | "pending"
  | "unknown"
  | "crashed";

export interface RuntimeV3ToolTrace {
  schema_version: "netsec.runtime_v3_tool_invocation_trace/1";
  trace_id: string;
  run_id: string;
  project_id: string;
  work_session_id: string;
  agent_instance_id: string;
  step: number;
  action_id: string;
  tool_call_id: string;
  capability_id: string;
  provider: string;
  provider_version: string;
  effect_class: string;
  target: string;
  arguments_sha256: string;
  argument_keys: string[];
  arguments: Record<string, unknown>;
  intent_id: string;
  lease_id: string;
  fencing_token: number | null;
  target_generation: number | null;
  outcome: RuntimeV3ToolTraceOutcome;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number;
  retry_count: number | null;
  timeout: boolean;
  reused_cache: boolean;
  budget_decision: string;
  policy_decision: string;
  side_effect_possible: boolean;
  cleanup_required: boolean;
  cleanup_verified: boolean | null;
  observation_id: string;
  evidence_ids: string[];
  artifact_ids: string[];
  error_code: string | null;
  error_summary: string;
}

export interface RuntimeV3ToolTraceItem {
  sequence: number;
  event_type: string;
  trace: RuntimeV3ToolTrace;
}

export interface RuntimeV3ToolTraceListResponse {
  run_id: string;
  schema_available: boolean;
  items: RuntimeV3ToolTraceItem[];
  next_cursor: string;
}

export interface RuntimeV3ToolTraceQuery {
  capability_id?: string;
  outcome?: RuntimeV3ToolTraceOutcome;
  agent_instance_id?: string;
  error_code?: string;
  before_sequence?: number;
  limit?: number;
}

export type RuntimeV3RuntimeLogSeverity =
  | "debug"
  | "info"
  | "warning"
  | "error"
  | "critical";

export interface RuntimeV3RuntimeLog {
  schema_version: "netsec.runtime_v3_runtime_log/1";
  log_id: string;
  trace_id: string;
  run_id: string;
  project_id: string;
  work_session_id: string;
  agent_instance_id: string;
  sequence: number;
  step: number | null;
  occurred_at: string;
  actor: string;
  event_type: string;
  severity: RuntimeV3RuntimeLogSeverity;
  category: string;
  error_code: string;
  message_template: string;
  summary: string;
  action_id: string;
  tool_call_id: string;
  observation_id: string;
  evidence_id: string;
  lease_id: string;
  target_generation: number | null;
  arguments: Record<string, unknown>;
}

export interface RuntimeV3RuntimeLogListResponse {
  run_id: string;
  logs: RuntimeV3RuntimeLog[];
  next_cursor: string;
}

export interface RuntimeV3RuntimeLogQuery {
  severity?: RuntimeV3RuntimeLogSeverity;
  category?: string;
  error_code?: string;
  agent_instance_id?: string;
  before_sequence?: number;
  limit?: number;
}
