/** missions API contracts. Generated once by scripts/split-types.mjs; maintain this domain directly. */
import type { AgentContextCacheSnapshot, OperatorConversationTurn, OperatorIntakePlan, RoleModelProviderStatus, ScopeSnapshotSummary } from "./system";
import type { AgentToolCapability, AgentToolCapabilityCatalog, Asset, CandidateFinding, EvidenceReference, ToolResultEnvelope, WebAgentContextSummary, WebAssessmentResponse, WebSurface } from "./tools";
import type { AgentRuntimeContext, AgentRuntimeSession, AgentRuntimeSessionCockpitContextConnectors, AgentRuntimeSessionCockpitFocusTask, AgentRuntimeSessionCockpitNavigationTarget, AgentRuntimeSessionCockpitObservationFeedback, AgentRuntimeSessionCockpitOperation, AgentRuntimeSessionCockpitWorkerPoolSummary, AgentRuntimeSnapshot, AgentRuntimeTask, AgentRuntimeWorkerPoolRunnerRecord } from "./runtime";
import type { KnowledgeSearchHit } from "./knowledge-skills";
import type { AgentActionCandidate, AgentEvent, AgentToolLoopTurnRecord, HostRunRecord } from "./host-reports";
export interface AgentConversationSummary {
  conversation_id: string;
  engagement_id: string;
  mission_id: string;
  mission_type: "web_asset" | "host_pentest" | string;
  parent_mission_id: string;
  session_id: string;
  root_task_id: string;
  host_run_id: string;
  graph_run_id: string;
  conversation_type: "primary" | "branch" | string;
  title: string;
  summary: string;
  status: string;
  current_phase: string;
  is_branch: boolean;
  branch_id: string;
  source_session_id: string;
  source_task_id: string;
  report_ready: boolean;
  report_id?: string | null;
  report_status?: "draft" | "in_review" | "final" | null;
  report_revision?: number;
  pending_action_count: number;
  evidence_count: number;
  archived: boolean;
  created_at: string;
  updated_at: string;
}

export interface AgentConversationListResponse {
  conversations: AgentConversationSummary[];
  generated_at: string;
}

export type MissionType = "web_asset" | "host_pentest";
export type MissionStatus = "planned" | "running" | "waiting_user" | "paused" | "budget_exhausted" | "completed" | "failed" | "cancelled";
export type ConversationType = "primary" | "branch";
export type GraphRunStatus = "planned" | "running" | "interrupted" | "paused" | "completed" | "failed" | "cancelled";
export type ActionRequestStatus =
  | "proposed"
  | "waiting_user"
  | "approved"
  | "rejected"
  | "executing"
  | "failed"
  | "completed"
  | "expired"
  | "superseded";
export type ActionRequestDecision = "approve" | "reject" | "cancel";

export interface MissionTargetBinding {
  asset_id?: string | null;
  domain?: string | null;
  ip?: string | null;
  url?: string | null;
  service?: string | null;
  port?: number | null;
  run_id?: string | null;
}

export interface Mission {
  schema_version: "v2.contracts/1";
  mission_id: string;
  engagement_id: string;
  mission_type: MissionType;
  title: string;
  objective: string;
  status: MissionStatus;
  scope_snapshot_id: string;
  primary_conversation_id: string;
  active_graph_run_id?: string | null;
  parent_mission_id?: string | null;
  source_handoff_id?: string | null;
  target?: MissionTargetBinding | null;
  host_run_ids: string[];
  knowledge_refs: string[];
  skill_refs: string[];
  evidence_refs: string[];
  report_id?: string | null;
  report_status?: "draft" | "in_review" | "final" | null;
  report_revision?: number;
  created_at: string;
  updated_at: string;
}

export interface ConversationRecord {
  schema_version: "v2.contracts/1";
  conversation_id: string;
  engagement_id: string;
  mission_id: string;
  conversation_type: ConversationType;
  title: string;
  status: MissionStatus;
  runtime_session_id: string;
  graph_thread_id: string;
  root_task_id?: string | null;
  active_graph_run_id?: string | null;
  parent_conversation_id?: string | null;
  fork_checkpoint_id?: string | null;
  message_cursor?: string | null;
  evidence_refs: string[];
  archived: boolean;
  created_at: string;
  updated_at: string;
}

export interface AgentGraphRunRecord {
  schema_version: "v2.contracts/1";
  graph_run_id: string;
  engagement_id: string;
  mission_id: string;
  conversation_id: string;
  thread_id: string;
  backend: string;
  checkpoint_durable: boolean;
  status: GraphRunStatus;
  entrypoint: string;
  branch_id: string;
  checkpoint_namespace: string;
  checkpoint_id?: string | null;
  parent_graph_run_id?: string | null;
  parent_checkpoint_id?: string | null;
  host_run_id?: string | null;
  current_node?: string | null;
  interrupt_action_request_id?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface ActionRequest {
  schema_version: "v2.contracts/1";
  action_request_id: string;
  engagement_id: string;
  mission_id: string;
  conversation_id: string;
  graph_run_id: string;
  host_run_id?: string | null;
  gate_type: string;
  risk: string;
  title: string;
  proposed_action: string;
  target?: MissionTargetBinding | null;
  status: ActionRequestStatus;
  decision?: ActionRequestDecision | null;
  decision_reason?: string | null;
  decided_by?: string | null;
  decided_at?: string | null;
  resume_payload: Record<string, unknown>;
  last_requested_resume_payload: Record<string, unknown>;
  execution_attempts: number;
  execution_error?: string | null;
  execution_started_at?: string | null;
  execution_failed_at?: string | null;
  created_at: string;
  expires_at?: string | null;
  updated_at: string;
}

export interface MissionListResponse {
  missions: Mission[];
  generated_at: string;
}

export interface MissionDetailResponse {
  mission: Mission;
  conversations: ConversationRecord[];
  graph_runs: AgentGraphRunRecord[];
  action_requests: ActionRequest[];
}

export interface ConversationTimelineResponse {
  engagement_id: string;
  mission_id: string;
  conversation_id: string;
  events: AgentEvent[];
  action_requests: ActionRequest[];
  event_cursor: string;
}

export interface ConversationArchiveResponse {
  engagement_id: string;
  conversation_id: string;
  archived: boolean;
  conversation: ConversationRecord;
  event: AgentEvent;
}

export interface ActionRequestListResponse {
  action_requests: ActionRequest[];
  pending_count: number;
}

export interface ActionRequestProposalResponse {
  engagement_id: string;
  action_request: ActionRequest;
  event: AgentEvent;
  existing: boolean;
}

export interface ActionRequestDecisionResponse {
  action_request: ActionRequest;
  decision_event: AgentEvent;
  execution_started_event: AgentEvent;
  graph_resumed: boolean;
  execution_error: string;
  graph_run?: Record<string, unknown> | null;
  host_graph_run?: Record<string, unknown> | null;
}

export interface AgentRuntimeSessionArchiveResponse {
  engagement_id: string;
  session_id: string;
  archived: boolean;
  event: AgentEvent;
  snapshot?: AgentRuntimeSnapshot | null;
}

export interface AgentRuntimeSessionCockpitResponse {
  schema_version: "netsec.agent_runtime_session_cockpit/1";
  engagement_id: string;
  session: AgentRuntimeSession;
  root_task: AgentRuntimeTask;
  focus_task: AgentRuntimeSessionCockpitFocusTask;
  child_tasks: AgentRuntimeTask[];
  latest_tool_loop?: AgentToolLoopTurnRecord | null;
  latest_observation_feedback?: AgentRuntimeSessionCockpitObservationFeedback | null;
  target_session?: AgentRuntimeTargetSessionProjection | null;
  worker_pool: AgentRuntimeSessionCockpitWorkerPoolSummary;
  runners: AgentRuntimeWorkerPoolRunnerRecord[];
  actions: AgentActionCandidate[];
  available_operations: AgentRuntimeSessionCockpitOperation[];
  context_connectors: AgentRuntimeSessionCockpitContextConnectors;
  navigation_targets: AgentRuntimeSessionCockpitNavigationTarget[];
  next_action: string;
  host_phase: string;
  phase_source: string;
  product_status: string;
  status_source: string;
  warnings: string[];
  evidence_count: number;
  report_id: string;
  event_cursor: string;
  event_count: number;
  metrics: Record<string, number | string | boolean>;
  snapshot: AgentRuntimeSnapshot;
}

export interface AgentRuntimeTargetSessionProjection {
  schema_version: "netsec.host_target_session_projection/1";
  engagement_id: string;
  host_run_id: string;
  target: string;
  status: string;
  phase: string;
  risk_mode: string;
  scope_snapshot_id: string;
  registered_obligation_count: number;
  accepted_finding_count: number;
  open_obligation_count: number;
  input_point_count: number;
  unreviewed_input_unit_count: number;
  discovered_endpoint_count: number;
  visited_endpoint_count: number;
  unvisited_endpoint_count: number;
  unresolved_coverage_requirement_count?: number;
  evidence_triage_count?: number;
  unresolved_surface_review_count?: number;
  uncovered_candidate_input_count?: number;
  unresolved_durable_mutation_count: number;
  settlement_complete: boolean;
  settlement_debt_count: number;
  evidence_count?: number;
  loaded_skill_count?: number;
  hypotheses: AgentRuntimeTargetHypothesis[];
  obligations: AgentRuntimeTargetObligation[];
  evidence: AgentRuntimeTargetEvidence[];
  experiments: AgentRuntimeTargetExperiment[];
  subagents: AgentRuntimeTargetSubagent[];
  loaded_skills: AgentRuntimeTargetLoadedSkill[];
  budget: AgentRuntimeTargetBudget;
  gaps: string[];
}

export interface AgentRuntimeTargetHypothesis {
  hypothesis_id: string;
  claim_class: string;
  statement: string;
  status: string;
  evidence_refs: string[];
}

export interface AgentRuntimeTargetObligation {
  claim_id: string;
  claim_class: string;
  claim_kind: string;
  target: string;
  status: string;
  evidence_refs: string[];
  missing: string[];
  reason: string;
  report_fields: Record<string, unknown>;
}

export interface AgentRuntimeTargetEvidence {
  evidence_id: string;
  event_id: string;
  event_type: string;
  observed_at: string;
  tool_id: string;
  artifact_uri: string;
}

export interface AgentRuntimeTargetExperiment {
  event_id: string;
  task_id: string;
  status: string;
  summary: string;
  tool_call_count: number;
  evidence_refs: string[];
  created_at: string;
}

export interface AgentRuntimeTargetSubagent {
  agent_id: string;
  task_id: string;
  parent_task_id: string;
  name: string;
  status: string;
  objective: string;
  obligation_id: string;
}

export interface AgentRuntimeTargetLoadedSkill {
  name: string;
  path: string;
  summary: string;
  loaded_at_turn: number;
}

export interface AgentRuntimeTargetBudget {
  model_calls: number;
  tool_calls: number;
  prompt_tokens: number;
  cached_prompt_tokens: number;
  uncached_prompt_tokens: number;
  completion_tokens: number;
  cache_hit_rate: number;
  cost_usd: number;
}

export interface AgentRuntimePlanRequest {
  actor_id?: string;
  include_supervisor?: boolean;
  include_completed?: boolean;
  worker_kinds?: string[];
  max_tasks?: number;
  reason?: string;
}

export interface AgentRuntimePlanResponse {
  engagement_id: string;
  plan_id: string;
  created_task_ids: string[];
  skipped_task_ids: string[];
  events: AgentEvent[];
  snapshot: AgentRuntimeSnapshot;
}

export interface AgentRuntimeLeaseSweepRequest {
  actor_id?: string;
  reason?: string;
  task_ids?: string[];
}

export interface AgentRuntimeLeaseSweepResponse {
  engagement_id: string;
  expired_task_ids: string[];
  snapshot: AgentRuntimeSnapshot;
}

export interface AgentRuntimeMutationResponse {
  engagement_id: string;
  task: AgentRuntimeTask;
  event: AgentEvent;
  snapshot: AgentRuntimeSnapshot;
}

export interface ConversationMemoryQuery {
  agent_role?: "auto" | "supervisor" | "web_asset_intelligence" | "host_pentest";
  mission_id?: string;
  conversation_id?: string;
  graph_run_id?: string;
  query?: string;
  asset_ids?: string[];
  host_run_id?: string | null;
  tags?: string[];
  max_items?: number;
  max_memory_tokens?: number;
  include_deferred?: boolean;
  include_annotations?: boolean;
}

export interface ConversationMemoryAnnotation {
  annotation_id: string;
  source_memory_id: string;
  source_event_id?: string | null;
  mission_id?: string;
  conversation_id?: string;
  graph_run_id?: string;
  actor_id: string;
  label: string;
  note: string;
  priority_override?: string | null;
  tags: string[];
  created_at: string;
}

export interface ConversationMemoryItem {
  memory_id: string;
  engagement_id: string;
  source_event_id: string;
  role: "operator" | "agent" | "system" | "tool";
  actor: string;
  event_type: string;
  channel: string;
  summary: string;
  detail: string;
  priority: "pinned" | "hot" | "warm" | "deferred" | "archived";
  retained: boolean;
  retention_reason: string;
  token_estimate: number;
  tags: string[];
  refs: string[];
  target_asset_ids: string[];
  host_run_id?: string | null;
  plan_id?: string | null;
  annotations: ConversationMemoryAnnotation[];
  created_at: string;
  updated_at: string;
}

export interface ConversationMemorySegment {
  segment_id: string;
  title: string;
  priority: string;
  summary: string;
  item_ids: string[];
  token_estimate: number;
  refs: string[];
  reason: string;
}

export interface ConversationMemoryCacheSnapshot {
  cache_key: string;
  enabled: boolean;
  source_event_ids: string[];
  source_annotation_ids: string[];
  token_policy: Record<string, unknown>;
  reusable_summaries: string[];
  invalidation_signals: string[];
}

export interface ConversationMemorySnapshot {
  schema_version: string;
  engagement_id: string;
  generated_at: string;
  strategy: string;
  query: ConversationMemoryQuery;
  items: ConversationMemoryItem[];
  retained_items: ConversationMemoryItem[];
  deferred_items: ConversationMemoryItem[];
  segments: ConversationMemorySegment[];
  cache: ConversationMemoryCacheSnapshot;
  metrics: Record<string, string | number | boolean>;
  warnings: string[];
  recommended_actions: string[];
}

export interface ConversationMemoryAnnotateRequest {
  source_memory_id?: string | null;
  source_event_id?: string | null;
  actor_id?: string;
  label: string;
  note?: string;
  priority_override?: "pinned" | "hot" | "warm" | "deferred" | "archived" | null;
  pin?: boolean;
  tags?: string[];
}

export interface ConversationMemoryMutationResponse {
  engagement_id: string;
  annotation: ConversationMemoryAnnotation;
  event: AgentEvent;
  snapshot: ConversationMemorySnapshot;
}

export interface AgentGuidancePolicy {
  autonomy_mode: string;
  hard_boundaries: string[];
  soft_constraints: string[];
  exploration_budget: Record<string, unknown>;
  allowed_state_transitions: string[];
  transition_evidence: string[];
  drift_signals: string[];
  stall_recovery_actions: string[];
  stop_conditions: string[];
  operator_escalation_points: string[];
  operator_override?: string | null;
  rationale: string;
}

export interface AgentContextRetrievalLane {
  lane: string;
  mode: string;
  status: string;
  query_focus: string[];
  selected_refs: string[];
  trust_notes: string[];
  token_budget_hint: number;
  load_policy: string;
  next_action: string;
}

export interface AgentContextToolPreflightItem {
  tool_id: string;
  source: string;
  tool_interface: string;
  execution_owner: string;
  tool_group: string;
  risk_level: string;
  availability: string;
  callable: boolean;
  requires_human_gate: boolean;
  status: string;
  usage_hint: string;
  repair_hint: string;
}

export interface AgentContextToolPreflight {
  strategy: string;
  native_tool_runtime_policy: string;
  external_mcp_policy: string;
  bootstrap_tool_ids: string[];
  native_callable_tool_ids: string[];
  external_mcp_tool_ids: string[];
  missing_required_tool_ids: string[];
  gated_tool_ids: string[];
  checks: AgentContextToolPreflightItem[];
  warnings: string[];
}

export interface AgentContextLLMContract {
  model_route: string;
  context_budget_tokens: number;
  retrieval_budget_tokens: number;
  must_do: string[];
  may_do: string[];
  must_not_do: string[];
  citation_policy: string;
  tool_call_policy: string;
  state_control_policy: string;
}

export interface AgentContextPackPlan {
  schema_version: string;
  engagement_id: string;
  agent_role: string;
  current_phase: string;
  objective: string;
  planner_strategy: string;
  query_focus: string[];
  context_priority_order: string[];
  retrieval_lanes: AgentContextRetrievalLane[];
  tool_preflight: AgentContextToolPreflight;
  llm_contract: AgentContextLLMContract;
  worker_focus: string[];
  required_context_sections: string[];
  cache_keys: string[];
  warnings: string[];
  recommended_actions: string[];
}

export interface AgentContextAssemblyOutput {
  schema_version: "netsec.agent_context_assembly/1";
  agent_role: string;
  current_phase: string;
  objective: string;
  context_fingerprint: string;
  system_prompt: string;
  task_prompt: string;
  context_sections: Record<string, unknown>;
  retrieval_documents: Array<Record<string, unknown>>;
  citations: Array<Record<string, unknown>>;
  tool_contract: {
    bootstrap_tool_ids?: string[];
    native_callable_tool_ids?: string[];
    external_mcp_tool_ids?: string[];
    missing_required_tool_ids?: string[];
    gated_tool_ids?: string[];
    tool_call_policy?: string;
    [key: string]: unknown;
  };
  compression_policy: Record<string, unknown>;
  warnings: string[];
}

export interface AgentContextResponse {
  schema_version: string;
  engagement_id: string;
  mission_id: string;
  conversation_id: string;
  graph_run_id: string;
  agent_role: string;
  current_phase: string;
  requested_goal?: string | null;
  scope_snapshot: ScopeSnapshotSummary;
  target_asset_ids: string[];
  target_assets: Asset[];
  host_run?: HostRunRecord | null;
  flow_state: FlowStateResponse;
  web_assessment: WebAssessmentResponse;
  operator_intake?: OperatorIntakePlan | null;
  conversation_tail: OperatorConversationTurn[];
  context_cache: AgentContextCacheSnapshot;
  conversation_memory: ConversationMemorySnapshot;
  model_provider?: RoleModelProviderStatus | null;
  context_plan: AgentContextPackPlan;
  framework_context_assembly?: AgentContextAssemblyOutput | null;
  runtime_context: AgentRuntimeContext;
  tool_result_envelopes: ToolResultEnvelope[];
  knowledge_query: Record<string, unknown>;
  knowledge_hits: KnowledgeSearchHit[];
  safety_policy: {
    risk_mode: string;
    allowed_tool_groups: string[];
    blocked_tool_groups: string[];
    human_gate_points: string[];
    evidence_requirements: string[];
    usage_policy: string;
  };
  guidance_policy: AgentGuidancePolicy;
  tool_catalog: AgentToolCapabilityCatalog;
  prompt_brief: {
    system_prompt: string;
    task_prompt: string;
    response_language: string;
    response_language_instruction: string;
    phase_notes: string[];
    recommended_actions: string[];
    citations: KnowledgeSearchHit[];
  };
  context_fingerprint: string;
}

export interface AgentProposalEvaluationResponse {
  schema_version: string;
  engagement_id: string;
  agent_context_fingerprint: string;
  agent_role: string;
  autonomy_mode: string;
  resolved_tool?: AgentToolCapability | null;
  decision: string;
  action_cue: string;
  reasons: string[];
  matched_hard_boundaries: string[];
  matched_drift_signals: string[];
  required_evidence: string[];
  required_operator_escalations: string[];
  recommended_repair_actions: string[];
  risk_mode?: string;
  allowed_tool_groups: string[];
  blocked_tool_groups: string[];
  exploration_budget: Record<string, unknown>;
  prompt_hint: string;
}

export interface WebSurfaceProbeCommand {
  tool_name: string;
  asset_id: string;
  argv: string[];
  stdin?: string | null;
  env_keys: string[];
  safe_only: boolean;
  evidence_hint?: string | null;
}

export interface WebSurfaceCommandFailure {
  asset_id: string;
  target: string;
  tool_name: string;
  exit_code: number;
  timed_out: boolean;
  failure_category: string;
  failure_reason: string;
  repair_hint: string;
  stderr_preview: string;
}

export interface WebSurfaceRepairAction {
  action_id: string;
  failure_category: string;
  action_type: string;
  title: string;
  affected_asset_ids: string[];
  affected_targets: string[];
  tool_names: string[];
  operator_action: string;
  agent_instruction: string;
  safety_level: string;
  requires_user_confirmation: boolean;
  auto_retry_eligible: boolean;
  retry_after_action: boolean;
  suggested_profile_updates: Record<string, unknown>;
  suggested_readiness_checks: string[];
}

export interface WebSurfaceRepairPlan {
  plan_id: string;
  status: string;
  context_fingerprint?: string | null;
  failure_count: number;
  action_count: number;
  requires_user_confirmation: boolean;
  auto_retry_eligible: boolean;
  actions: WebSurfaceRepairAction[];
  resume_instruction: string;
  safety_notes: string[];
}

export interface WebAgentWorkerReport {
  worker_name: string;
  status: string;
  asset_id?: string | null;
  context_fingerprint?: string | null;
  planned_command_count: number;
  executed_command_count: number;
  failure_count: number;
  warning_count: number;
  finding_count: number;
  evidence_ref_count: number;
  recommended_next_steps: string[];
}

export interface WebSurfaceProbeRunResult {
  run_id: string;
  dry_run: boolean;
  agent_context?: WebAgentContextSummary | null;
  planned_commands: WebSurfaceProbeCommand[];
  command_results: Array<Record<string, unknown>>;
  tool_result_envelopes: ToolResultEnvelope[];
  command_failures: WebSurfaceCommandFailure[];
  repair_plan?: WebSurfaceRepairPlan | null;
  worker_reports: WebAgentWorkerReport[];
  web_surface: WebSurface;
  candidate_findings: CandidateFinding[];
  evidence_refs: EvidenceReference[];
  warnings: string[];
  truncated: boolean;
}

export interface WebSurfaceProbeResponse {
  engagement_id: string;
  run: WebSurfaceProbeRunResult;
  web_surface: WebSurface;
  relations: Record<string, unknown>[];
  event: AgentEvent;
}

export interface AssetGraphNode {
  node_id: string;
  node_type: string;
  label: string;
  status?: string | null;
  metadata: Record<string, unknown>;
}

export interface AssetGraphEdge {
  edge_id: string;
  source_id: string;
  target_id: string;
  relation_type: string;
  confidence: number;
  evidence_ids: string[];
}

export interface AssetGraphLayoutNode extends AssetGraphNode {
  x: number;
  y: number;
  anchor: "left" | "center" | "right";
  kind: "asset" | "service" | "external" | "other";
}

export interface FlowStateStep {
  step_id: string;
  title: string;
  status: string;
  detail: string;
  action_label?: string | null;
}

export interface FlowStateResponse {
  engagement_id: string;
  current_phase: string;
  ready_for_handoff: boolean;
  handoff_ready_asset_ids: string[];
  // The batch the last target-selection decision recorded: each target, the disposal lane it
  // goes to, and which reading chose it.
  selected_target_routes?: { asset_id: string; label?: string; lane: string; reason: string }[];
  web_coverage_missing_asset_ids: string[];
  blockers: string[];
  recommended_actions: string[];
  metrics: Record<string, string | number | boolean>;
  web_coverage: Record<string, number>;
  web_coverage_summary: string;
  discovery_warnings: string[];
  steps: FlowStateStep[];
}

export interface ReadinessCheck {
  check_id: string;
  title: string;
  status: string;
  summary: string;
  detail: string;
  remediation: string;
  metadata: Record<string, unknown>;
}

export interface ReadinessCategory {
  category_id: string;
  title: string;
  status: string;
  summary: string;
  checks: ReadinessCheck[];
}

export interface ReadinessInstallHint {
  tool: string;
  stage: string;
  present: boolean;
  install_hint: string;
  verify_command: string;
  resolved_path?: string | null;
}

export interface ReadinessResponse {
  schema_version: string;
  engagement_id: string;
  generated_at: string;
  overall_status: string;
  ready_for_kali_execution: boolean;
  ready_for_stage2: boolean;
  blockers: string[];
  warnings: string[];
  recommended_actions: string[];
  metrics: Record<string, string | number | boolean>;
  categories: ReadinessCategory[];
  install_hints: ReadinessInstallHint[];
}
