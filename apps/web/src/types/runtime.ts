/** runtime API contracts. Generated once by scripts/split-types.mjs; maintain this domain directly. */
import type { AgentEvent } from "./host-reports";
export interface AgentRuntimeContextSection {
  section_id: string;
  title: string;
  source: string;
  priority: "pinned" | "hot" | "retrieved" | "deferred";
  estimated_tokens: number;
  retained: boolean;
  reason: string;
  refs: string[];
}

export interface AgentRuntimeContextWindow {
  schema_version: string;
  strategy: string;
  max_context_tokens: number;
  estimated_input_tokens: number;
  retained_tokens: number;
  compressed_tokens: number;
  raw_item_count: number;
  retained_item_count: number;
  compressed_item_count: number;
  overflow_state: "ok" | "watch" | "compress" | "blocked";
  pinned_refs: string[];
  sections: AgentRuntimeContextSection[];
  compression_notes: string[];
  deferred_resource_hints: string[];
}

export interface AgentRuntimeWorkerDescriptor {
  worker_id: string;
  worker_kind: string;
  agent_role: string;
  status: string;
  owns_tools: boolean;
  owns_attack_tools: boolean;
  target_asset_ids: string[];
  host_run_id?: string | null;
  input_contract: string;
  output_contract: string;
  next_action: string;
  notes: string[];
}

export interface AgentRuntimeTaskLease {
  lease_id: string;
  task_id: string;
  worker_id: string;
  holder_id: string;
  status: "active" | "released" | "expired";
  acquired_at: string;
  heartbeat_at: string;
  expires_at: string;
  heartbeat_count: number;
  release_reason: string;
}

export interface AgentRuntimeTask {
  task_id: string;
  engagement_id: string;
  mission_id: string;
  conversation_id: string;
  graph_run_id: string;
  parent_mission_id: string;
  agent_role: string;
  title: string;
  objective: string;
  status: string;
  execution_class?: "product" | "support" | "maintenance" | "derived";
  operator_visible?: boolean;
  phase: string;
  worker_kind: string;
  parent_task_id?: string | null;
  child_task_ids: string[];
  depends_on_task_ids: string[];
  target_asset_ids: string[];
  host_run_id?: string | null;
  runtime_v3_run_id?: string;
  context_fingerprint: string;
  session_id: string;
  priority: number;
  attempt: number;
  branch_id: string;
  source_task_id?: string | null;
  lease?: AgentRuntimeTaskLease | null;
  next_action: string;
  blockers: string[];
  evidence_refs: string[];
  /** True only when the platform is waiting on a human for this task. */
  needs_operator?: boolean;
  /** What the operator is expected to do, when `needs_operator` is true. */
  operator_action?: string;
  created_at: string;
  updated_at: string;
  metadata: Record<string, unknown>;
}

export interface AgentRuntimeSession {
  session_id: string;
  engagement_id: string;
  mission_id: string;
  conversation_id: string;
  graph_run_id: string;
  parent_mission_id: string;
  agent_role: string;
  status: string;
  session_kind?: "recon" | "target" | "support" | "maintenance";
  operator_visible?: boolean;
  root_task_id: string;
  host_run_id?: string | null;
  model_route: string;
  context_fingerprint: string;
  context_window: AgentRuntimeContextWindow;
  conversation_turn_count: number;
  event_count: number;
  checkpoint_refs: string[];
  evidence_refs: string[];
  budget: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface AgentRuntimeContext {
  schema_version: string;
  engagement_id: string;
  mission_id: string;
  conversation_id: string;
  graph_run_id: string;
  agent_role: string;
  current_phase: string;
  session_id: string;
  current_task_id: string;
  parent_task_id?: string | null;
  worker_kind: string;
  context_fingerprint: string;
  context_window: AgentRuntimeContextWindow;
  worker_plan: AgentRuntimeWorkerDescriptor[];
  task_refs: string[];
  session_refs: string[];
  orchestration_policy: string[];
}

export interface AgentRuntimeSnapshot {
  schema_version: string;
  engagement_id: string;
  generated_at: string;
  current_phase: string;
  current_task_id: string;
  sessions: AgentRuntimeSession[];
  archived_session_ids: string[];
  tasks: AgentRuntimeTask[];
  workers: AgentRuntimeWorkerDescriptor[];
  context_window: AgentRuntimeContextWindow;
  metrics: Record<string, string | number | boolean>;
  warnings: string[];
  recommended_actions: string[];
}

export interface AgentGraphAgent {
  agent_id: string;
  engagement_id: string;
  parent_id?: string | null;
  name: string;
  role: string;
  worker_kind: string;
  task_id: string;
  skills: string[];
  objective: string;
  status: "running" | "waiting" | "completed" | "stopped" | "failed" | "crashed";
  pending_message_count: number;
  message_count: number;
  scope_snapshot_id: string;
  risk_mode: string;
  created_at: string;
  updated_at: string;
  metadata: Record<string, unknown>;
}

export interface AgentGraphMessage {
  message_id: string;
  engagement_id: string;
  target_agent_id: string;
  from_agent_id: string;
  message_type: "query" | "instruction" | "information" | "completion";
  priority: "low" | "normal" | "high" | "urgent";
  content: string;
  delivered_at: string;
  consumed_at?: string | null;
}

export interface AgentGraphSnapshot {
  schema_version: string;
  engagement_id: string;
  generated_at: string;
  agents: AgentGraphAgent[];
  messages: AgentGraphMessage[];
  roots: string[];
  summary: Record<string, number>;
}

export interface HttpExchange {
  exchange_id: string;
  engagement_id: string;
  task_id: string;
  worker_kind: string;
  tool_id: string;
  target: string;
  method: string;
  url: string;
  status: string;
  returncode?: number | null;
  summary: string;
  result_preview: string;
  artifact_uris: string[];
  observed_at: string;
}

export interface AgentRuntimeTaskCreateRequest {
  // Every role the runtime accepts, including the two the create form can send
  // last: `report_writer` and `subagent`.  This union listed seven, so a task
  // created for the report lane was typed as something the runtime does not
  // define.  `tests/guard/test_every_graph_node_names_a_real_role.py` reads this
  // list and the runtime's own literal and fails when they differ.
  agent_role:
    | "supervisor"
    | "web_asset_intelligence"
    | "host_pentest"
    | "knowledge"
    | "skill_distiller"
    | "skill_reviewer"
    | "evidence_judge"
    | "report_writer"
    | "subagent";
  mission_id?: string;
  conversation_id?: string;
  graph_run_id?: string;
  parent_mission_id?: string;
  title: string;
  objective: string;
  phase?: string | null;
  worker_kind?: string | null;
  parent_task_id?: string | null;
  depends_on_task_ids?: string[];
  target_asset_ids?: string[];
  host_run_id?: string | null;
  context_fingerprint?: string;
  priority?: number;
  actor_id?: string;
  metadata?: Record<string, unknown>;
}

export interface AgentRuntimeTaskUpdateRequest {
  status?: string | null;
  summary?: string;
  next_action?: string;
  blockers?: string[];
  evidence_refs?: string[];
  context_fingerprint?: string;
  actor_id?: string;
  metadata?: Record<string, unknown>;
}

export interface AgentRuntimeTaskLeaseRequest {
  worker_id?: string;
  holder_id?: string;
  ttl_seconds?: number;
  actor_id?: string;
  note?: string;
}

export interface AgentRuntimeTaskHeartbeatRequest {
  lease_id: string;
  holder_id?: string;
  ttl_seconds?: number;
  actor_id?: string;
  message?: string;
}

export interface AgentRuntimeTaskClaimRequest {
  agent_role?: string | null;
  worker_kind?: string | null;
  worker_id?: string;
  holder_id?: string;
  ttl_seconds?: number;
  actor_id?: string;
  target_asset_ids?: string[];
  host_run_id?: string | null;
  include_planned?: boolean;
  include_waiting_user?: boolean;
  note?: string;
}

export interface AgentRuntimeTaskClaimResponse {
  engagement_id: string;
  claimed: boolean;
  task?: AgentRuntimeTask | null;
  event?: AgentEvent | null;
  skipped_task_ids: string[];
  reason: string;
  snapshot: AgentRuntimeSnapshot;
}

export interface AgentRuntimeSchedulerTickRequest {
  actor_id?: string;
  ensure_plan_materialized?: boolean;
  include_supervisor?: boolean;
  include_completed?: boolean;
  include_planned?: boolean;
  include_waiting_user?: boolean;
  agent_roles?: string[];
  worker_kinds?: string[];
  target_asset_ids?: string[];
  host_run_id?: string | null;
  max_claims?: number;
  max_active_leases?: number;
  per_role_limit?: Record<string, number>;
  ttl_seconds?: number;
  holder_prefix?: string;
  worker_id_prefix?: string;
  reason?: string;
}

export interface AgentRuntimeSchedulerAssignment {
  task_id: string;
  agent_role: string;
  worker_kind: string;
  holder_id: string;
  worker_id: string;
  lease_id: string;
  target_asset_ids: string[];
  host_run_id?: string | null;
}

export interface AgentRuntimeSchedulerTickResponse {
  engagement_id: string;
  tick_id: string;
  materialized_task_ids: string[];
  claimed_task_ids: string[];
  skipped_task_ids: string[];
  assignments: AgentRuntimeSchedulerAssignment[];
  events: AgentEvent[];
  reason: string;
  snapshot: AgentRuntimeSnapshot;
}

export interface AgentRuntimeDispatchRequest {
  actor_id?: string;
  ensure_plan_materialized?: boolean;
  include_planned?: boolean;
  include_waiting_user?: boolean;
  include_completed?: boolean;
  agent_roles?: string[];
  worker_kinds?: string[];
  target_asset_ids?: string[];
  host_run_id?: string | null;
  max_tasks?: number;
  max_active_leases?: number;
  per_role_limit?: Record<string, number>;
  ttl_seconds?: number;
  holder_prefix?: string;
  worker_id_prefix?: string;
  dry_run?: boolean;
  ingest_passive_candidates?: boolean;
  passive_profile?: Record<string, unknown> | null;
  web_surface_profile?: Record<string, unknown> | null;
  reason?: string;
}

export interface AgentRuntimeDispatchTaskResult {
  task_id: string;
  agent_role: string;
  worker_kind: string;
  status: string;
  summary: string;
  report_id?: string | null;
  blockers: string[];
  evidence_refs: string[];
  artifact_refs: string[];
  context_fingerprint: string;
  context_plan_summary: Record<string, unknown>;
  framework_context_assembly_summary: Record<string, unknown>;
  context_recommended_actions: string[];
  metrics: Record<string, number | string | boolean>;
  metadata: Record<string, unknown>;
  event_ids: string[];
  skipped_reason: string;
}

export interface AgentRuntimeDispatchDecision {
  schema_version: "netsec.agent_runtime_dispatch_decision/1";
  severity: "ok" | "idle" | "review" | "action_required" | "blocked";
  summary: string;
  next_action: string;
  stop_reason_hint: string;
  requires_user_attention: boolean;
  auto_retry_candidate_count: number;
  problem_count: number;
  blocker_categories: string[];
  failure_categories: string[];
  recommended_action_types: string[];
  missing_required_tool_ids: string[];
  gated_tool_ids: string[];
  deferred_lanes: string[];
  context_fingerprints: string[];
  task_cues: Array<Record<string, unknown>>;
}

export interface AgentRuntimeDispatchResponse {
  engagement_id: string;
  dispatch_id: string;
  tick_id: string;
  claimed_task_ids: string[];
  executed_task_ids: string[];
  skipped_task_ids: string[];
  task_results: AgentRuntimeDispatchTaskResult[];
  decision: AgentRuntimeDispatchDecision;
  events: AgentEvent[];
  metrics: Record<string, number | string | boolean>;
  snapshot: AgentRuntimeSnapshot;
}

export interface AgentRuntimeDispatchLoopRequest {
  actor_id?: string;
  dispatch?: AgentRuntimeDispatchRequest;
  max_rounds?: number;
  stop_on_no_claims?: boolean;
  stop_on_blocker?: boolean;
  stop_on_waiting_user?: boolean;
  stop_on_deferred?: boolean;
  reason?: string;
}

export interface AgentRuntimeDispatchLoopResponse {
  engagement_id: string;
  loop_id: string;
  stop_reason: string;
  dispatches: AgentRuntimeDispatchResponse[];
  decision: AgentRuntimeDispatchDecision;
  events: AgentEvent[];
  metrics: Record<string, number | string | boolean>;
  snapshot: AgentRuntimeSnapshot;
}

export interface AgentRuntimeDispatchJobRecord {
  job_id: string;
  job_type: "dispatch" | "dispatch_loop";
  status: "completed";
  actor: string;
  created_at: string;
  updated_at: string;
  stop_reason: string;
  dispatch_ids: string[];
  claimed_task_count: number;
  executed_task_count: number;
  skipped_task_count: number;
  round_count: number;
  task_result_count: number;
  filtered_worker_kind_count: number;
  dry_run: boolean;
  decision: AgentRuntimeDispatchDecision;
  event_ids: string[];
}

export interface AgentRuntimeDispatchJobListResponse {
  engagement_id: string;
  jobs: AgentRuntimeDispatchJobRecord[];
  metrics: Record<string, number>;
}

export interface AgentRuntimeWorkerPoolPolicy {
  schema_version: "netsec.agent_runtime_worker_pool/1";
  enabled: boolean;
  paused: boolean;
  dispatch: AgentRuntimeDispatchRequest;
  auto_reap_expired_leases: boolean;
  max_rounds: number;
  stop_on_no_claims: boolean;
  stop_on_blocker: boolean;
  stop_on_waiting_user: boolean;
  stop_on_deferred: boolean;
  tick_interval_seconds: number;
  notes: string;
}

export interface AgentRuntimeWorkerPoolStatusResponse {
  engagement_id: string;
  desired_state: "disabled" | "paused" | "running";
  policy: AgentRuntimeWorkerPoolPolicy;
  latest_config_event?: AgentEvent | null;
  latest_tick_event?: AgentEvent | null;
  latest_job?: AgentRuntimeDispatchJobRecord | null;
  latest_decision: AgentRuntimeDispatchDecision;
  active_lease_count: number;
  expired_lease_count: number;
  stale_runner_count: number;
  open_task_count: number;
  blocker_count: number;
  next_action: string;
  recovery_recommendations: string[];
  snapshot?: AgentRuntimeSnapshot | null;
}

export interface AgentRuntimeWorkerPoolUpdateRequest {
  actor_id?: string;
  enabled?: boolean;
  paused?: boolean;
  dispatch?: AgentRuntimeDispatchRequest;
  auto_reap_expired_leases?: boolean;
  max_rounds?: number;
  stop_on_no_claims?: boolean;
  stop_on_blocker?: boolean;
  stop_on_waiting_user?: boolean;
  stop_on_deferred?: boolean;
  tick_interval_seconds?: number;
  notes?: string;
  reason?: string;
}

export interface AgentRuntimeWorkerPoolUpdateResponse extends AgentRuntimeWorkerPoolStatusResponse {
  event: AgentEvent;
}

export interface AgentRuntimeWorkerPoolTickRequest {
  actor_id?: string;
  force?: boolean;
  sweep_expired_leases?: boolean;
  reason?: string;
}

export interface AgentRuntimeWorkerPoolTickResponse {
  engagement_id: string;
  tick_id: string;
  executed: boolean;
  skipped_reason: string;
  expired_task_ids: string[];
  loop?: AgentRuntimeDispatchLoopResponse | null;
  event: AgentEvent;
  status: AgentRuntimeWorkerPoolStatusResponse;
}

export interface AgentRuntimeWorkerPoolRunnerRecord {
  runner_id: string;
  actor: string;
  status: "starting" | "running" | "idle" | "stopping" | "stopped" | "error";
  online: boolean;
  stale_after_seconds: number;
  last_seen_at: string;
  heartbeat_age_seconds: number;
  hostname: string;
  process_id?: number | null;
  started_at?: string | null;
  tick_count: number;
  executed_count: number;
  skipped_count: number;
  last_tick_id: string;
  last_loop_id: string;
  last_skipped_reason: string;
  interval_seconds: number;
  max_ticks: number;
  force: boolean;
  version: string;
  message: string;
  runner_kind: string;
  dry_run_llm: boolean;
  execute_tools: boolean;
  auto_reap_expired_leases: boolean;
  ttl_seconds: number;
  max_turns_per_task: number;
  agent_roles: string;
  worker_kinds: string;
  last_task_id: string;
  last_task_status: string;
  event_id: string;
}

export interface AgentRuntimeWorkerPoolRunnerListResponse {
  engagement_id: string;
  runners: AgentRuntimeWorkerPoolRunnerRecord[];
  metrics: Record<string, number>;
  stale_after_seconds: number;
}

export interface AgentRuntimeTaskReleaseRequest {
  lease_id?: string;
  status?: string;
  actor_id?: string;
  reason?: string;
  metadata?: Record<string, unknown>;
}

export interface AgentRuntimeTaskCancelRequest {
  actor_id?: string;
  reason?: string;
  metadata?: Record<string, unknown>;
}

export interface AgentRuntimeWorkerReportRequest {
  lease_id?: string;
  worker_id?: string;
  holder_id?: string;
  status?: string;
  summary: string;
  next_action?: string;
  blockers?: string[];
  evidence_refs?: string[];
  artifact_refs?: string[];
  metrics?: Record<string, number | string | boolean>;
  release_lease?: boolean;
  actor_id?: string;
  metadata?: Record<string, unknown>;
}

export interface AgentRuntimeWorkerReportResponse {
  engagement_id: string;
  report_id: string;
  task: AgentRuntimeTask;
  events: AgentEvent[];
  snapshot: AgentRuntimeSnapshot;
}

export interface AgentRuntimeTaskRetryRequest {
  branch_mode?: "retry" | "resume" | "fork";
  status?: string;
  title?: string;
  objective?: string;
  next_action?: string;
  reason?: string;
  actor_id?: string;
  metadata?: Record<string, unknown>;
}

export interface AgentRuntimeSessionControlRequest {
  actor_id?: string;
  reason?: string;
  operator_message?: string;
  include_child_tasks?: boolean;
  source_task_id?: string;
  worker_pool_control?: "unchanged" | "pause" | "resume";
  metadata?: Record<string, unknown>;
}

export interface AgentRuntimeSessionMutationResponse {
  engagement_id: string;
  session: AgentRuntimeSession;
  affected_task_ids: string[];
  events: AgentEvent[];
  worker_pool_status?: AgentRuntimeWorkerPoolStatusResponse | null;
  snapshot: AgentRuntimeSnapshot;
}

export interface AgentRuntimeSessionCockpitWorkerPoolSummary {
  desired_state: "disabled" | "paused" | "running";
  active_lease_count: number;
  expired_lease_count: number;
  stale_runner_count: number;
  open_task_count: number;
  blocker_count: number;
  latest_job_id: string;
  latest_job_type: string;
  latest_job_stop_reason: string;
  latest_decision_severity: string;
  latest_decision_summary: string;
  next_action: string;
  recovery_recommendations: string[];
}

export interface AgentRuntimeSessionCockpitOperation {
  operation_id: string;
  label: string;
  method: "GET" | "POST" | "PUT" | "PATCH";
  endpoint: string;
  enabled: boolean;
  tone: "primary" | "neutral" | "warn" | "danger";
  task_id: string;
  action_id: string;
  reason: string;
  request_template: Record<string, unknown>;
}

export interface AgentRuntimeSessionCockpitFocusTask {
  task: AgentRuntimeTask;
  is_root: boolean;
  has_active_lease: boolean;
  latest_tool_loop_status: string;
  latest_tool_loop_turn_index: number;
  evidence_ref_count: number;
  blocker_count: number;
  recommended_view: "execute" | "review" | "recover" | "complete";
}

export interface AgentRuntimeSessionCockpitContextConnectors {
  operator_intake_plan_id: string;
  operator_intake_route: string;
  operator_goal: string;
  model_route: string;
  knowledge_default: string;
  network_context_default: string;
  skill_loading_default: string;
  context_cache_enabled: boolean;
  context_fingerprint: string;
  context_overflow_state: string;
  context_sections: string[];
  active_knowledge_source_count: number;
  approved_skill_count: number;
  retrieved_knowledge_ref_count: number;
  loaded_skill_ref_count: number;
}

export interface AgentRuntimeSessionCockpitNavigationTarget {
  target_id: string;
  label: string;
  panel: string;
  endpoint: string;
  enabled: boolean;
  reason: string;
}

export interface AgentRuntimeSessionCockpitObservationFeedback {
  schema_version: "netsec.agent_runtime_session_observation_feedback/1";
  feedback_id: string;
  execution_id: string;
  node_id: string;
  task_id: string;
  source_event_id: string;
  status: string;
  summary: string;
  next_action: string;
  reflection_required: boolean;
  judge_required: boolean;
  failure_category: string;
  blockers: string[];
  evidence_refs: string[];
  evidence_judgements: Record<string, unknown>[];
  tool_result_envelope_refs: string[];
  tool_result_resource_refs: string[];
  stale_or_superseded_refs: string[];
  repair_actions: string[];
  created_at: string;
}
