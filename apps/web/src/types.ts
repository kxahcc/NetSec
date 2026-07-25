export interface HealthStatus {
  status: string;
  host: string;
  port: number;
  auth_enabled: boolean;
  websocket_supported?: boolean;
  sse_supported?: boolean;
}

export interface SystemStatus {
  schema_version: string;
  generated_at: string;
  api: HealthStatus;
  runtime: {
    runtime_config_path: string;
    tools_path: string;
    database_mode: string;
    database_configured: boolean;
  };
  model: {
    configured: boolean;
    provider: string;
    model: string;
    backend: string;
    resolved_backend: string;
    role_count: number;
    role_configured_count: number;
  };
  knowledge: {
    source_count: number;
    active_source_count: number;
    embedding_provider: string;
    embedding_model?: string | null;
    embedding_configured: boolean;
    sql_schema?: Record<string, unknown> | null;
  };
  skills: {
    approved_count: number;
    draft_count: number;
    draft_error?: string | null;
  };
  mcp: {
    connector_count: number;
    enabled_count: number;
    approved_tool_count: number;
    source: string;
  };
  tools: {
    passive_total: number;
    passive_available: number;
    web_total: number;
    web_available: number;
    missing_count: number;
    missing: Array<{ name: string; install_hint: string; stage: string }>;
  };
  blockers: string[];
  warnings: string[];
  recommended_actions: string[];
}

export interface ModelProviderStatus {
  configured: boolean;
  provider: string;
  backend: string;
  resolved_backend: string;
  model: string;
  base_url: string | null;
  api_path: string | null;
  auth_env: string | null;
  config_path: string | null;
  secret_path: string | null;
  source: string;
  secret_configured_by?: string | null;
}

export type ModelAgentRole =
  | "supervisor"
  | "web_asset_intelligence"
  | "host_pentest"
  | "knowledge"
  | "skill_distiller"
  | "evidence_judge";

export interface ModelProviderRoute {
  provider: string;
  backend?: string | null;
  model: string;
  base_url: string | null;
  api_path: string | null;
  auth_env: string | null;
  label: string;
  reason: string;
}

export interface RoleModelProviderStatus extends ModelProviderStatus {
  role: ModelAgentRole;
  inherit_default: boolean;
  inherited_from_default: boolean;
  profile_provider: string | null;
  profile_backend: string | null;
  profile_model: string | null;
  profile_base_url: string | null;
  profile_api_path: string | null;
  profile_auth_env: string | null;
  selected_route: string;
  primary_configured: boolean;
  fallback_count: number;
  fallback_configured_count: number;
  fallback_routes: ModelProviderRoute[];
  fallback_chain: ModelProviderStatus[];
  temperature: number | null;
  max_context_tokens: number | null;
  max_output_tokens: number | null;
  per_run_token_budget: number | null;
  max_tool_calls: number | null;
  notes: string;
}

export interface ModelProviderStatusResponse {
  model_provider: ModelProviderStatus;
  role_profiles: RoleModelProviderStatus[];
}

export interface ModelProviderPreset {
  provider: string;
  backend: string;
  label: string;
  default_base_url: string | null;
  default_api_path: string | null;
  default_auth_env: string | null;
  requires_api_key: boolean;
  family: string;
  notes: string;
}

export interface ModelProviderCapability {
  schema_version: string;
  provider: string;
  backend: string;
  resolved_backend: string;
  model: string;
  configured: boolean;
  requires_api_key: boolean;
  auth_env: string | null;
  base_url: string | null;
  api_path: string | null;
  litellm_available: boolean;
  litellm_model: string;
  api_base_hint: string | null;
  custom_llm_provider: string | null;
  supports_tool_calling: boolean;
  supports_json_mode: boolean;
  supports_streaming: boolean;
  supports_prompt_cache: boolean;
  supports_multimodal: boolean;
  context_window_tokens: number | null;
  provider_family: string;
  warnings: string[];
  recommended_backend: string;
}

export interface ModelProviderCapabilityCatalog {
  schema_version: string;
  litellm_available: boolean;
  default_backend: string;
  supported_backends: string[];
  presets: ModelProviderPreset[];
  active_provider: ModelProviderCapability;
  role_capabilities: ModelProviderCapability[];
}

export interface ModelProviderCheckResponse {
  checked_at: string;
  model_provider: ModelProviderStatus;
  capability: ModelProviderCapability;
  live_probe: boolean;
  probe_status: string;
  probe_error_type: string | null;
  probe_error: string | null;
  usage: Record<string, number>;
  route_metadata: Record<string, unknown>;
}

export interface ModelRoleProfileUpdateRequest {
  inherit_default: boolean;
  provider?: string | null;
  backend?: string | null;
  model?: string | null;
  base_url?: string | null;
  api_path?: string | null;
  auth_env?: string | null;
  temperature?: number | null;
  max_context_tokens?: number | null;
  max_output_tokens?: number | null;
  per_run_token_budget?: number | null;
  max_tool_calls?: number | null;
  fallback_chain?: ModelProviderRoute[];
  notes?: string;
  api_key?: string | null;
  clear_api_key?: boolean;
  actor_id?: string;
}

export interface ModelRoleProfileStatusResponse {
  model_provider: ModelProviderStatus;
  role_profile: RoleModelProviderStatus;
  role_profiles: RoleModelProviderStatus[];
}

export interface ScopeSnapshotSummary {
  snapshot_id: string;
  engagement_id: string;
  allowed_roots: string[];
  denied_patterns: string[];
  risk_mode: string;
  quotas: LayeredQuotas;
  created_at: string;
}

export interface LayeredQuotas {
  passive_candidates: number;
  dns_verification: number;
  http_probe: number;
  port_scan: number;
  deep_test_targets: number;
}

export interface ApprovalDecision {
  schema_version: string;
  decision_id: string;
  engagement_id: string;
  decision_type: string;
  actor_id: string;
  payload: Record<string, unknown>;
  reason?: string | null;
  created_at: string;
}

export interface QuotaStateResponse {
  engagement_id: string;
  baseline_quotas: LayeredQuotas;
  active_quotas: LayeredQuotas;
  adjustment_count: number;
  latest_decision?: ApprovalDecision | null;
  latest_event?: AgentEvent | null;
}

export interface QuotaAdjustmentResponse extends QuotaStateResponse {
  decision: ApprovalDecision;
  event: AgentEvent;
}

export interface EngagementResponse {
  engagement_id: string;
  scope_snapshot: ScopeSnapshotSummary;
  created_at: string;
}

export interface EngagementSummary extends EngagementResponse {
  current_phase: string;
  ready_for_handoff: boolean;
  metrics: Record<string, string | number | boolean>;
}

export interface OperatorIntakeTarget {
  target_type: string;
  value: string;
  host?: string | null;
  port?: number | null;
  scheme?: string | null;
  path?: string | null;
  confidence: number;
  reason: string;
}

export interface AgentIntakeTargetHint {
  target_type: string;
  value: string;
  host: string;
  port?: number | null;
  scheme: string;
  path: string;
  service_name: string;
  confidence: number;
  evidence: string;
}

export interface AgentIntakeRoute {
  schema_version: string;
  message_hash: string;
  normalized_goal: string;
  router_backend: string;
  recommended_start_phase: string;
  recommended_agent_role: string;
  inferred_intent: string;
  target_hints: AgentIntakeTargetHint[];
  extracted_ports: number[];
  service_hints: string[];
  routing_confidence: number;
  requires_scope_confirmation: boolean;
  should_seed_candidate_assets: boolean;
  direct_host_requires_web_assessment: boolean;
  decision_envelope: AgentIntakeDecisionEnvelope;
  llm_prompt_fingerprint: string;
  reasoning_summary: string;
  route_factors: string[];
  warnings: string[];
  blockers: string[];
  next_actions: string[];
}

export interface AgentIntakeDecisionEnvelope {
  schema_version: string;
  decision_owner: string;
  decision_backend: string;
  llm_first: boolean;
  fallback_used: boolean;
  prompt_fingerprint: string;
  allowed_decision_space: string[];
  context_inputs: string[];
  target_lock_summary: string[];
  platform_invariants: string[];
  reasoning_trace: string[];
  repair_hint: string;
}

export interface OperatorRuntimeConfigPlan {
  model_roles: RoleModelProviderStatus[];
  selected_entry_role: ModelAgentRole;
  knowledge_default: string;
  network_context_default: string;
  skill_loading_default: string;
  use_context_cache: boolean;
  response_language: string;
  cache_policy: Record<string, unknown>;
  token_policy: Record<string, unknown>;
}

export interface OperatorInteractionCard {
  card_id: string;
  title: string;
  summary: string;
  action_type: string;
  required: boolean;
  options: string[];
}

export interface OperatorIntakePlan {
  schema_version: string;
  plan_id: string;
  message_hash: string;
  normalized_goal: string;
  start_phase: string;
  inferred_intent: string;
  targets: OperatorIntakeTarget[];
  extracted_ports: number[];
  engagement_request: Record<string, unknown>;
  initial_discoveries: Array<Record<string, unknown>>;
  passive_profile: Record<string, unknown>;
  web_probe_profile: Record<string, unknown>;
  agent_context_defaults: Record<string, unknown>;
  runtime_config: OperatorRuntimeConfigPlan;
  intake_route: AgentIntakeRoute;
  confirmation_cards: OperatorInteractionCard[];
  next_actions: string[];
  warnings: string[];
  blockers: string[];
}

export interface OperatorIntakeCommitResponse {
  schema_version: string;
  plan: OperatorIntakePlan;
  engagement: EngagementResponse;
  ingestion?: {
    engagement_id: string;
    assets: Asset[];
    boundary_assessments: Array<Record<string, unknown>>;
    event: AgentEvent;
  } | null;
  flow_state: FlowStateResponse;
  event: AgentEvent;
  run_initial_discovery_requested: boolean;
  runtime_plan?: AgentRuntimePlanResponse | null;
  graph_execution?: EngagementAgentGraphRunResponse | null;
  worker_pool?: AgentRuntimeWorkerPoolStatusResponse | null;
  confirmed_seed_asset_ids: string[];
  graph_start_error: string;
}

export interface OperatorConversationTurn {
  turn_id: string;
  role: "operator" | "agent" | "system" | "tool";
  event_type: string;
  actor: string;
  summary: string;
  plan_id?: string | null;
  run_id?: string | null;
  payload_ref?: string | null;
  created_at: string;
}

export interface AgentContextCacheSnapshot {
  cache_key: string;
  enabled: boolean;
  source_plan_id?: string | null;
  source_event_id?: string | null;
  source_message_hash?: string | null;
  start_phase_hint?: string | null;
  token_policy: Record<string, unknown>;
  cache_policy: Record<string, unknown>;
  reusable_summaries: string[];
  invalidation_signals: string[];
}

export interface OperatorIntakeHistoryResponse {
  engagement_id: string;
  latest_plan?: OperatorIntakePlan | null;
  conversation_tail: OperatorConversationTurn[];
  context_cache: AgentContextCacheSnapshot;
}

export interface FlowEvalAssertion {
  assertion_id: string;
  status: string;
  expected: string;
  observed: string;
  message: string;
  severity: string;
}

export interface FlowEvalStepResult {
  step_id: string;
  title: string;
  status: string;
  summary: string;
  assertions: FlowEvalAssertion[];
  artifacts: Record<string, unknown>;
}

export interface FlowEvalResponse {
  eval_id: string;
  scenario: string;
  mutation_mode: string;
  status: string;
  summary: string;
  steps: FlowEvalStepResult[];
  metrics: Record<string, string | number | boolean>;
  event_types: string[];
}

export interface AgentFrameworkComponent {
  name: string;
  import_name: string;
  required: boolean;
  installed: boolean;
  version: string;
  purpose: string;
  status: string;
  remediation: string;
}

export interface AgentGraphNode {
  node_id: string;
  title: string;
  kind: string;
  agent_role: string;
  owns_tools: boolean;
  owns_attack_tools: boolean;
  state_reads: string[];
  state_writes: string[];
  netsec_service: string;
  framework_target: string;
  notes: string[];
}

export interface AgentGraphSpec {
  schema_version: string;
  graph_id: string;
  title: string;
  entrypoint: string;
  terminal_nodes: string[];
  state_contract: Record<string, string>;
  nodes: AgentGraphNode[];
  edges: Array<Record<string, string>>;
  invariants: string[];
  long_task_capabilities: string[];
  state_lanes: Array<Record<string, unknown>>;
  human_interrupts: Array<Record<string, unknown>>;
  checkpoint_policy: Record<string, unknown>;
  framework_target: string;
  metadata: Record<string, unknown>;
}

export interface AgentFrameworkOverviewResponse {
  status: {
    schema_version: string;
    target_runtime: string;
    ready: boolean;
    components: AgentFrameworkComponent[];
    notes: string[];
  };
  graph: AgentGraphSpec;
  host_graph: AgentGraphSpec;
  migration_plan: {
    schema_version: string;
    current_phase: string;
    mandatory_direction: string;
    keep_first_party: string[];
    migrate_to_langgraph: string[];
    migrate_to_langchain: string[];
    host_stage_policy: string;
    immediate_work_items: string[];
    risks: string[];
  };
}

export interface NetSecAgentGlobalState {
  schema_version: string;
  engagement_id: string;
  graph_thread_id: string;
  branch_id: string;
  parent_branch_id: string;
  current_node: string;
  current_phase: string;
  autonomy_mode: string;
  operator_intent: string;
  scope_snapshot_id: string;
  candidate_asset_ids: string[];
  approved_asset_ids: string[];
  web_assessment_id: string;
  selected_target_ids: string[];
  host_run_ids: string[];
  active_worker_ids: string[];
  pending_interrupt_ids: string[];
  evidence_refs: string[];
  knowledge_refs: string[];
  skill_refs: string[];
  loaded_skill_names: string[];
  tool_manifest_hashes: string[];
  conversation_memory_refs: string[];
  context_cache_key: string;
  blockers: string[];
  repair_actions: string[];
  next_action: string;
  metrics: Record<string, string | number | boolean>;
  updated_at: string;
  metadata: Record<string, unknown>;
}

export interface AgentGraphRunResponse {
  schema_version: string;
  run_id: string;
  backend: string;
  status: string;
  dry_run: boolean;
  initial_state_sha256: string;
  final_state_sha256: string;
  final_state: NetSecAgentGlobalState;
  node_runs: Array<{
    node_id: string;
    title: string;
    status: string;
    phase: string;
    interrupt_ids: string[];
    checkpoint_id: string;
    notes: string[];
  }>;
  checkpoints: Array<{
    checkpoint_id: string;
    node_id: string;
    branch_id: string;
    graph_thread_id: string;
    state_sha256: string;
    resume_modes: string[];
    created_at: string;
    state_snapshot?: NetSecAgentGlobalState | null;
  }>;
  pending_interrupts: Array<Record<string, unknown>>;
  notes: string[];
}

export interface EngagementAgentFrameworkStateResponse {
  schema_version: string;
  engagement_id: string;
  global_state: NetSecAgentGlobalState;
  source_event_ids: string[];
  source_sha256: string;
  metrics: Record<string, string | number | boolean>;
  warnings: string[];
  derived_at: string;
}

export interface EngagementAgentGraphRunHistoryRecord {
  run_id: string;
  event_id: string;
  backend: string;
  status: string;
  dry_run: boolean;
  graph_runtime_mode?: string;
  graph_runtime_trace?: Record<string, unknown>;
  source_sha256: string;
  initial_state_sha256: string;
  final_state_sha256: string;
  current_node: string;
  current_phase: string;
  next_action: string;
  checkpoint_ids: string[];
  pending_interrupt_ids: string[];
  node_run_count: number;
  checkpoint_count: number;
  created_at: string;
  actor: string;
  reason: string;
  state_summary: Record<string, unknown>;
  final_state?: NetSecAgentGlobalState | null;
}

export interface EngagementAgentGraphRunHistoryResponse {
  schema_version: string;
  engagement_id: string;
  runs: EngagementAgentGraphRunHistoryRecord[];
  latest_run?: EngagementAgentGraphRunHistoryRecord | null;
  metrics: Record<string, string | number | boolean>;
}

export interface EngagementAgentGraphPostDispatch {
  schema_version: "netsec.engagement_agent_graph_post_dispatch/1";
  graph_run_id: string;
  enabled: boolean;
  skipped: boolean;
  skipped_reason?: string;
  loop?: AgentRuntimeDispatchLoopResponse | null;
  event?: AgentEvent | null;
  metrics?: Record<string, number | string | boolean>;
  state_after_dispatch?: EngagementAgentFrameworkStateResponse | null;
  host_stage_materializations?: Array<{
    schema_version: "netsec.host_stage_materialization/1";
    run_id: string;
    created_task_ids: string[];
    reused_task_ids: string[];
    agent_context_file: string;
    host_stage_context_file: string;
    agent_context_fingerprint: string;
    node_task_count: number;
  }>;
}

export interface EngagementAgentGraphRunResponse {
  schema_version: string;
  engagement_id: string;
  state: EngagementAgentFrameworkStateResponse;
  graph_run: AgentGraphRunResponse;
  event: AgentEvent;
  post_graph_dispatch?: EngagementAgentGraphPostDispatch | null;
}

export interface ConformanceCapability {
  capability_id: string;
  title: string;
  expected: string;
  implemented_as: string;
  status: string;
  evidence: string[];
  gaps: string[];
  next_actions: string[];
  source_refs: string[];
  critical: boolean;
}

export interface ConformanceReportResponse {
  schema_version: string;
  engagement_id: string;
  generated_at: string;
  overall_status: string;
  alignment_score: number;
  summary: string;
  capabilities: ConformanceCapability[];
  top_gaps: string[];
  maintenance_notes: string[];
  metrics: Record<string, string | number | boolean>;
}

export interface ToolAvailability {
  binary: string;
  available: boolean;
  resolved_path?: string | null;
}

export interface SourceReference {
  source_id: string;
  source_type: string;
  uri?: string | null;
}

export interface Asset {
  asset_id: string;
  asset_type: string;
  value: string;
  status: string;
  ownership_confidence: string;
  risk_flags: string[];
  sources?: SourceReference[];
  scope_snapshot_id?: string | null;
  approved_at?: string | null;
}

export interface EvidenceReference {
  evidence_id: string;
  mission_id?: string | null;
  conversation_id?: string | null;
  graph_run_id?: string | null;
  stage: string;
  evidence_type: string;
  target_binding: Record<string, string | number | null>;
  artifact_uri: string;
  artifact_hash?: string | null;
  observed_at?: string | null;
  confidence: number;
}

export interface ToolArtifactReference {
  artifact_uri: string;
  artifact_hash?: string | null;
  artifact_kind: string;
  mime_type: string;
  byte_count?: number | null;
  preview: string;
  read_modes: string[];
}

export interface ToolResourceReadHint {
  uri: string;
  label: string;
  reason: string;
  read_modes: string[];
  suggested_query: string;
  max_preview_chars: number;
}

export type ToolResourceReadMode = "head" | "tail" | "range" | "grep" | "jsonpath" | "full";

export interface ToolResourceReadRequest {
  actor_id?: string;
  uri: string;
  mode?: ToolResourceReadMode;
  query?: string;
  start_line?: number | null;
  line_count?: number;
  context_lines?: number;
  max_matches?: number;
  max_chars?: number;
  case_sensitive?: boolean;
  expected_hash?: string | null;
  reason?: string;
}

export interface ToolResourceReadMatch {
  line_number: number;
  text: string;
  before: string[];
  after: string[];
}

export interface ToolResourceReadResponse {
  uri: string;
  resolved_uri: string;
  mode: ToolResourceReadMode;
  status: "ok" | "not_found" | "blocked" | "unsupported" | "error";
  mime_type: string;
  artifact_hash: string;
  byte_count: number;
  line_count: number;
  returned_line_start?: number | null;
  returned_line_end?: number | null;
  text: string;
  matches: ToolResourceReadMatch[];
  json_value?: unknown;
  truncated: boolean;
  cacheable: boolean;
  source_envelope_id: string;
  evidence_refs: string[];
  warnings: string[];
}

export interface ToolResultContextPolicy {
  lane: "pinned" | "hot" | "retrieved" | "deferred";
  summary_in_prompt: boolean;
  facts_in_prompt: boolean;
  raw_body_in_prompt: boolean;
  cacheable: boolean;
  token_budget_hint: number;
  max_prompt_chars: number;
  refresh_policy: string;
}

export interface ToolResultEnvelope {
  envelope_id: string;
  engagement_id?: string | null;
  run_id?: string | null;
  agent_role: string;
  worker_kind: string;
  tool_id: string;
  tool_family: string;
  tool_version: string;
  command: string[];
  request_arguments: Record<string, unknown>;
  status: string;
  returncode?: number | null;
  summary: string;
  key_facts: Array<Record<string, unknown>>;
  parsed_findings_preview: Array<Record<string, unknown>>;
  analyst_findings: Array<Record<string, unknown>>;
  failure_category: string;
  failure_class: string;
  target_binding?: Record<string, string | number | null> | null;
  evidence_level: string;
  evidence_refs: EvidenceReference[];
  artifact_refs: ToolArtifactReference[];
  resource_hints: ToolResourceReadHint[];
  observed_at: string;
  valid_until?: string | null;
  freshness: "fresh" | "stale" | "superseded" | "expired" | "unknown";
  supersedes: string[];
  superseded_by?: string | null;
  staleness_reason: string;
  input_hash: string;
  output_hash: string;
  context_policy: ToolResultContextPolicy;
  warnings: string[];
}

export interface WebServiceObservation {
  service_id: string;
  host: string;
  port?: number | null;
  service: string;
  scheme?: string | null;
  url?: string | null;
  status_code?: number | null;
  title?: string | null;
  technologies: string[];
  source_tool?: string | null;
  evidence_refs: EvidenceReference[];
}

export interface WebSurface {
  urls: string[];
  observed_paths: string[];
  api_endpoints: string[];
  admin_interfaces: string[];
  login_interfaces: string[];
  exposure_signals: string[];
  technologies: string[];
  waf?: string | null;
  cdn?: string | null;
  services: string[];
  service_observations: WebServiceObservation[];
  screenshots: EvidenceReference[];
}

export interface CandidateFinding {
  finding_id: string;
  title: string;
  category: string;
  severity_signal: string;
  stage_cap: string;
  evidence_refs: EvidenceReference[];
}

export interface WebAssessmentResponse {
  engagement_id: string;
  assessment_present: boolean;
  asset_ids: string[];
  web_surface: WebSurface;
  relations: Record<string, unknown>[];
  candidate_findings: CandidateFinding[];
  evidence_refs: EvidenceReference[];
  updated_at?: string | null;
}

export interface WebAgentContextSummary {
  schema_version: string;
  context_fingerprint: string;
  engagement_id: string;
  agent_role: string;
  current_phase: string;
  target_asset_ids: string[];
  target_asset_values: string[];
  skill_names: string[];
  knowledge_source_ids: string[];
  risk_mode: string;
  allowed_tool_groups: string[];
  blocked_tool_groups: string[];
  human_gate_points: string[];
  evidence_requirements: string[];
  autonomy_mode: string;
  hard_boundaries: string[];
  soft_constraints: string[];
  drift_signals: string[];
  stall_recovery_actions: string[];
  operator_override: string;
  tool_discovery_strategy: string;
  callable_tool_ids: string[];
  missing_tool_ids: string[];
  tool_group_summaries: string[];
  tool_prompt_instructions: string[];
  tool_warnings: string[];
  recommended_actions: string[];
  task_prompt: string;
  warnings: string[];
}

export interface AgentToolCapability {
  tool_id: string;
  title: string;
  source: string;
  tool_interface: string;
  transport: string;
  execution_owner: string;
  binary: string;
  category: string;
  tool_group: string;
  phases: string[];
  risk_level: string;
  availability: string;
  callable: boolean;
  visible_to_llm: boolean;
  resolved_path?: string | null;
  missing_reason?: string | null;
  repair_hint?: string | null;
  requires_human_gate: boolean;
  requires_policy_decision: boolean;
  requires_adapter: boolean;
  requires_review: boolean;
  input_keys: string[];
  output_parser?: string | null;
  retry_strategies: string[];
  notes: string;
  usage_hint: string;
  mcp_name?: string | null;
  external_mcp_server_id?: string | null;
}

export interface AgentToolGroupSummary {
  tool_group: string;
  total: number;
  callable: number;
  available: number;
  missing: number;
  risk_levels: string[];
  examples: string[];
}

export interface AgentExternalMCPServerStatus {
  server_id: string;
  enabled: boolean;
  transport: string;
  command: string[];
  url?: string | null;
  allowed_agent_roles: string[];
  phases: string[];
  risk_level: string;
  availability: string;
  prompt_hint: string;
  notes: string;
}

export interface MCPConnectorValidationCheck {
  check_id: string;
  status: "ok" | "warn" | "blocked";
  summary: string;
  remediation: string;
}

export interface MCPConnectorStatus extends AgentExternalMCPServerStatus {
  expose_to_llm: boolean;
  require_schema_review: boolean;
  schema_review_status: "not_started" | "pending" | "approved" | "rejected";
  approved_tool_names: string[];
  updated_at: string;
  updated_by: string;
  source: "runtime_config" | "example_default" | "generated_default";
  checks: MCPConnectorValidationCheck[];
}

export interface MCPToolSchemaStatus {
  server_id: string;
  tool_name: string;
  title: string;
  description: string;
  input_schema: Record<string, unknown>;
  output_schema: Record<string, unknown>;
  allowed_agent_roles: string[];
  phases: string[];
  risk_level: "low" | "medium" | "high";
  review_status: "not_started" | "pending" | "approved" | "rejected";
  expose_to_llm: boolean;
  requires_human_gate: boolean;
  requires_policy_decision: boolean;
  notes: string;
  imported_at: string;
  imported_by: string;
  reviewed_at?: string | null;
  reviewed_by: string;
  schema_hash: string;
  source: "runtime_config" | "example_default" | "generated_default";
  availability: "pending_review" | "approved" | "rejected" | "blocked";
  checks: MCPConnectorValidationCheck[];
}

export interface MCPConnectorConfigResponse {
  schema_version: string;
  config_path: string;
  defaults_path: string;
  catalog_path: string;
  source: "runtime_config" | "example_default" | "generated_default";
  connectors: MCPConnectorStatus[];
  tool_schemas: MCPToolSchemaStatus[];
  metrics: Record<string, string | number | boolean>;
  warnings: string[];
}

export interface MCPConnectorUpdateRequest {
  enabled: boolean;
  transport: "stdio" | "http";
  command: string[];
  url?: string | null;
  allowed_agent_roles: string[];
  phases: string[];
  risk_level: "low" | "medium" | "high";
  prompt_hint: string;
  notes: string;
  expose_to_llm: boolean;
  require_schema_review: boolean;
  schema_review_status: "not_started" | "pending" | "approved" | "rejected";
  approved_tool_names: string[];
  actor_id?: string;
  reason?: string;
}

export interface MCPConnectorMutationResponse extends MCPConnectorConfigResponse {
  connector?: MCPConnectorStatus | null;
  reason: string;
}

export interface MCPToolSchemaImportRequest {
  title: string;
  description: string;
  input_schema: Record<string, unknown>;
  output_schema?: Record<string, unknown>;
  allowed_agent_roles: string[];
  phases: string[];
  risk_level: "low" | "medium" | "high";
  review_status?: "not_started" | "pending" | "approved" | "rejected";
  expose_to_llm: boolean;
  requires_human_gate: boolean;
  requires_policy_decision: boolean;
  notes: string;
  actor_id?: string;
  reason?: string;
}

export interface MCPToolSchemaReviewRequest {
  review_status: "not_started" | "pending" | "approved" | "rejected";
  expose_to_llm: boolean;
  risk_level?: "low" | "medium" | "high" | null;
  allowed_agent_roles?: string[] | null;
  phases?: string[] | null;
  requires_human_gate?: boolean | null;
  requires_policy_decision?: boolean | null;
  notes?: string | null;
  actor_id?: string;
  reason?: string;
}

export interface MCPToolSchemaMutationResponse extends MCPConnectorConfigResponse {
  tool_schema?: MCPToolSchemaStatus | null;
  reason: string;
}

export interface MCPConnectorProbeRequest {
  actor_id?: string;
  timeout_seconds?: number;
  discover_tools?: boolean;
  import_discovered_schemas?: boolean;
  protocol_version?: string;
  reason?: string;
}

export interface MCPDiscoveredToolSchema {
  server_id: string;
  tool_name: string;
  title: string;
  description: string;
  input_schema: Record<string, unknown>;
  output_schema: Record<string, unknown>;
  schema_hash: string;
  import_status:
    | "new"
    | "existing_same_hash"
    | "existing_changed"
    | "invalid"
    | "imported_pending_review"
    | "skipped_existing";
  checks: MCPConnectorValidationCheck[];
}

export interface MCPConnectorProbeResponse {
  schema_version: "netsec.mcp_connector_probe/1";
  server_id: string;
  transport: "stdio" | "http";
  status: "ok" | "blocked" | "failed";
  initialized: boolean;
  discover_tools: boolean;
  tool_count: number;
  imported_tool_count: number;
  protocol_version_sent: string;
  protocol_version_accepted: string;
  server_info: Record<string, unknown>;
  discovered_tools: MCPDiscoveredToolSchema[];
  checks: MCPConnectorValidationCheck[];
  duration_ms: number;
  error: string;
  metrics: Record<string, string | number | boolean>;
  connector_config?: MCPConnectorConfigResponse | null;
}

export interface MCPExternalToolCallRequest {
  agent_role?: "supervisor" | "web_asset_intelligence" | "host_pentest";
  current_phase?: string | null;
  target_asset_ids?: string[];
  host_run_id?: string | null;
  arguments?: Record<string, unknown>;
  dry_run?: boolean;
  confirmed?: boolean;
  actor_id?: string;
  reason?: string;
  timeout_seconds?: number;
  protocol_version?: string;
  evidence_refs?: string[];
  redact_response?: boolean;
  max_response_chars?: number;
}

export interface MCPExternalToolCallResponse {
  schema_version: "netsec.external_mcp_tool_call/1";
  engagement_id: string;
  server_id: string;
  tool_name: string;
  tool_id: string;
  status: "dry_run" | "called" | "blocked" | "failed";
  decision: "allow" | "needs_user_gate" | "block" | "dry_run";
  callable: boolean;
  dry_run: boolean;
  confirmed: boolean;
  agent_role: "supervisor" | "web_asset_intelligence" | "host_pentest";
  current_phase: string;
  arguments: Record<string, unknown>;
  checks: MCPConnectorValidationCheck[];
  resolved_tool?: AgentToolCapability | null;
  result: Record<string, unknown>;
  response_preview: string;
  event?: AgentEvent | null;
  error: string;
  metrics: Record<string, string | number | boolean>;
}

export interface AgentToolCapabilityCatalog {
  schema_version: string;
  agent_role: string;
  current_phase: string;
  tools_path: string;
  mcp_servers_path: string;
  phase_filters: string[];
  discovery_strategy: string;
  tool_runtime_model: string;
  bootstrap_tools: AgentToolCapability[];
  callable_tools: AgentToolCapability[];
  unavailable_tools: AgentToolCapability[];
  available_unregistered: AgentToolCapability[];
  external_mcp_servers: AgentExternalMCPServerStatus[];
  external_mcp_tools: AgentToolCapability[];
  group_summaries: AgentToolGroupSummary[];
  prompt_instructions: string[];
  warnings: string[];
  metrics: Record<string, string | number | boolean>;
}

export interface AgentToolCatalogRequest {
  agent_role?: "auto" | "supervisor" | "web_asset_intelligence" | "host_pentest";
  current_phase?: string | null;
  asset_ids?: string[];
  host_run_id?: string | null;
  autonomy_mode_override?: "bounded_exploration" | "balanced_verification" | "lab_expansive" | "operator_gated" | null;
  tools_path?: string | null;
  mcp_servers_path?: string | null;
  allowed_tool_groups?: string[];
  blocked_tool_groups?: string[];
  max_tools?: number;
  include_hidden?: boolean;
  include_unregistered?: boolean;
}

export interface WorkerPoolServicePreflightCheck {
  check_id: string;
  status: "ok" | "warn" | "blocked";
  summary: string;
  remediation: string;
  metadata: Record<string, unknown>;
}

export interface WorkerPoolServicePreflightSummary {
  schema_version: string;
  engagement_id: string;
  control_plane_url: string;
  overall_status: "ok" | "warn" | "blocked";
  ready_for_service_start: boolean;
  ready_for_background_execution: boolean;
  checks: WorkerPoolServicePreflightCheck[];
  metrics: Record<string, string | number | boolean>;
}

export interface WorkerPoolServicePreflightRequest {
  repo_root?: string | null;
  home_dir?: string | null;
  python_bin?: string | null;
  control_plane_url?: string;
  require_online_runner?: boolean;
  check_systemd?: boolean;
  stale_after_seconds?: number;
}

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
  phase: string;
  worker_kind: string;
  parent_task_id?: string | null;
  child_task_ids: string[];
  depends_on_task_ids: string[];
  target_asset_ids: string[];
  host_run_id?: string | null;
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

export interface AgentRuntimeTaskCreateRequest {
  agent_role: "supervisor" | "web_asset_intelligence" | "host_pentest" | "knowledge" | "skill_distiller" | "evidence_judge";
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
  snapshot: AgentRuntimeSnapshot;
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
  status: "starting" | "running" | "stopping" | "stopped" | "error";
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
export type MissionStatus = "planned" | "running" | "waiting_user" | "paused" | "completed" | "failed" | "cancelled";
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
  snapshot: AgentRuntimeSnapshot;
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
  worker_pool: AgentRuntimeSessionCockpitWorkerPoolSummary;
  runners: AgentRuntimeWorkerPoolRunnerRecord[];
  actions: AgentActionCandidate[];
  available_operations: AgentRuntimeSessionCockpitOperation[];
  context_connectors: AgentRuntimeSessionCockpitContextConnectors;
  navigation_targets: AgentRuntimeSessionCockpitNavigationTarget[];
  next_action: string;
  warnings: string[];
  evidence_count: number;
  report_id: string;
  event_cursor: string;
  event_count: number;
  metrics: Record<string, number | string | boolean>;
  snapshot: AgentRuntimeSnapshot;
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
  skill_context: Record<string, unknown>;
  skill_recommendations: SkillRecommendation[];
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
  blockers: string[];
  recommended_actions: string[];
  metrics: Record<string, string | number | boolean>;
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

export interface KnowledgeSource {
  schema_version: string;
  source_id: string;
  title: string;
  source_type: string;
  status: string;
  trust_level: string;
  uri?: string | null;
  version: string;
  summary: string;
  tags: string[];
  path?: string | null;
}

export interface KnowledgeSearchHit {
  source: KnowledgeSource;
  chunk: {
    chunk_id: string;
    title: string;
    text: string;
  };
  score: number;
  reasons: string[];
  citation: {
    source_id: string;
    chunk_id: string;
    title: string;
    uri?: string | null;
    version: string;
    trust_level: string;
    ttl_state: string;
    usage_policy: string;
  };
}

export interface KnowledgeSearchResponse {
  query: {
    query: string;
  };
  hits: KnowledgeSearchHit[];
}

export interface KnowledgeCatalogEntry {
  source: KnowledgeSource;
  chunk_count: number;
  markdown_path: string;
  managed: boolean;
  index_snapshot_path?: string | null;
  reindexed_at?: string | null;
}

export interface KnowledgeCatalogResponse {
  entries: KnowledgeCatalogEntry[];
}

export interface KnowledgeCatalogMutationResponse {
  entry: KnowledgeCatalogEntry;
}

export interface KnowledgeSourceVersionRecord {
  version_id: string;
  source_id: string;
  source_version: string;
  status: string;
  title: string;
  content_sha256: string;
  markdown_sha256: string;
  markdown_path: string;
  is_current: boolean;
  managed: boolean;
  archived_at?: string | null;
  updated_at?: string | null;
}

export interface KnowledgeSourceVersionListResponse {
  source_id: string;
  versions: KnowledgeSourceVersionRecord[];
}

export interface KnowledgeSourceDiffResponse {
  source_id: string;
  left: KnowledgeSourceVersionRecord;
  right: KnowledgeSourceVersionRecord;
  unified_diff: string;
  changed: boolean;
}

export interface KnowledgeOnlineSearchResult {
  result_id: string;
  provider: string;
  query: string;
  rank: number;
  title: string;
  url: string;
  snippet: string;
  retrieved_at: string;
  ttl_seconds: number;
  content_sha256: string;
  source_id: string;
  body_markdown: string;
  metadata: Record<string, string | number | boolean>;
}

export interface EngagementKnowledgeOnlineSearchResponse {
  engagement_id: string;
  search: {
    schema_version: string;
    provider: string;
    query: string;
    fetched_at: string;
    results: KnowledgeOnlineSearchResult[];
    warnings: string[];
    metrics: Record<string, string | number | boolean>;
  };
  imported_entries: KnowledgeCatalogEntry[];
  event?: AgentEvent | null;
  metrics: Record<string, string | number | boolean>;
}

export interface KnowledgeIndexRunRecord {
  index_id: string;
  backend: string;
  embedding_provider?: string | null;
  embedding_model?: string | null;
  source_count: number;
  chunk_count: number;
  embedding_count: number;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface KnowledgeIndexRunListResponse {
  index_runs: KnowledgeIndexRunRecord[];
}

export interface SkillSummary {
  name: string;
  version: string;
  status: string;
  title?: string | null;
  summary: string;
  risk: string;
  applies_to: Record<string, unknown>;
  tags: string[];
  path?: string | null;
}

export interface SkillRecommendation {
  skill: SkillSummary;
  score: number;
  reasons: string[];
}

export interface SkillDraftSummary extends SkillSummary {
  ready_for_review: boolean;
  checks: Array<{
    check_id: string;
    passed: boolean;
    severity: string;
    detail: string;
  }>;
  duplicate_candidates: string[];
  redacted_targets: string[];
  manifest_path?: string | null;
}

export interface SkillLifecycleMutationResponse {
  skill: SkillSummary;
  path: string;
}

export interface SkillExportResponse {
  skill: SkillSummary;
  markdown: string;
  markdown_sha256: string;
}

export interface SkillVersionRecord {
  version_id: string;
  skill_name: string;
  skill_version: string;
  status: string;
  title?: string | null;
  markdown_sha256: string;
  markdown_path: string;
  is_current: boolean;
  managed: boolean;
  archived_at?: string | null;
  updated_at?: string | null;
}

export interface SkillVersionListResponse {
  skill_name: string;
  versions: SkillVersionRecord[];
}

export interface SkillDiffResponse {
  skill_name: string;
  left: SkillVersionRecord;
  right: SkillVersionRecord;
  unified_diff: string;
  changed: boolean;
}

export interface SkillEvaluationCheck {
  check_id: string;
  passed: boolean;
  severity: string;
  detail: string;
}

export interface SkillEvaluationRecord {
  eval_id: string;
  skill_name: string;
  skill_version: string;
  status: string;
  score: number;
  checks: SkillEvaluationCheck[];
  scenario_count: number;
  actor_id: string;
  notes?: string | null;
  record_path?: string | null;
  created_at: string;
}

export interface SkillEvaluationResponse {
  skill: SkillSummary;
  evaluation: SkillEvaluationRecord;
}

export interface SkillEvaluationListResponse {
  evaluations: SkillEvaluationRecord[];
}

export interface HostRunRecord {
  run_id: string;
  engagement_id: string;
  status: string;
  execution_requested: boolean;
  process_id?: number | null;
  log_artifact_uri?: string | null;
  last_message?: string | null;
  exit_code?: number | null;
  invocation_command: string[];
  handoff: {
    target: {
      asset_id: string;
      host?: string | null;
      ip?: string | null;
      url?: string | null;
      port?: number | null;
      service?: string | null;
    };
    skill_refs: string[];
  };
  created_at?: string | null;
  updated_at?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
}

export interface HostRunCancelRequest {
  actor_id?: string;
  reason?: string;
  terminate_process?: boolean;
}

export interface HostRunCancelResponse {
  engagement_id: string;
  host_run: HostRunRecord;
}

export interface HostRunRecoverySessionIndex {
  run_id: string;
  created_at: string;
  updated_at: string;
  turn_count: number;
  checkpoint_count: number;
  latest_checkpoint: string;
  latest_checkpoint_at: string;
  latest_phase: string;
  latest_step_index: number;
  mode: string;
  planner: string;
  target_input_type: string;
  selected_target: string;
  pending_actions: string[];
  last_control_action: string;
  last_control_reason: string;
  recommended_skills: Array<Record<string, unknown>>;
  loaded_skills: Array<Record<string, unknown>>;
  recommended_knowledge: Array<Record<string, unknown>>;
  loaded_knowledge: Array<Record<string, unknown>>;
  llm_provider: string;
  llm_model: string;
  llm_base_url: string;
  llm_api_path: string;
  llm_auth_env: string;
  recap_path: string;
  latest_recap_at: string;
  latest_recap_phase: string;
  latest_recap_step_index: number;
  metasploit_path: string;
  latest_metasploit_at: string;
  latest_metasploit_kind: string;
  source_run_id: string;
  source_checkpoint_id: string;
  source_checkpoint_path: string;
  source_checkpoint_at: string;
  resume_fork_reason: string;
  resume_ready: boolean;
  llm_usage_path?: string;
  llm_usage_totals?: Record<string, number>;
  llm_budget?: Record<string, unknown>;
  llm_last_route?: Record<string, unknown>;
}

export interface HostRunRecoveryLLMUsage {
  totals: Record<string, number>;
  recent: Array<Record<string, unknown>>;
  count: number;
  budget: Record<string, unknown>;
  budget_events: Array<Record<string, unknown>>;
  last_route: Record<string, unknown>;
  routes: Array<Record<string, unknown>>;
  path: string;
}

export interface HostRunToolRuntimeManifestSummary {
  available: boolean;
  path: string;
  snapshot_path: string;
  manifest_hash: string;
  runtime_model: string;
  phase: string;
  mode: string;
  bootstrap_tool_count: number;
  registered_native_tool_count: number;
  missing_native_tool_count: number;
  gated_native_tool_count: number;
  external_mcp_tool_count: number;
  top_native_tools: string[];
  missing_native_tools: string[];
  warnings: string[];
}

export interface HostRunRecoveryFlowSummary {
  turn_count: number;
  checkpoint_count: number;
  human_gate_count: number;
  tool_feedback_count: number;
  resume_count: number;
  phase_sequence: string[];
  selected_target: string;
  latest_phase: string;
  latest_step_index: number;
  last_control_action: string;
  last_control_reason: string;
  latest_checkpoint: string;
  resume_ready: boolean;
  pending_actions: string[];
}

export interface HostRunRecoveryCheckpointSummary {
  checkpoint_id: string;
  checkpoint_path: string;
  event: string;
  phase: string;
  step_index: number;
  llm_turn_count: number;
  created_at: string;
  pending_actions: string[];
  is_latest: boolean;
}

export interface HostRunRecoveryTranscriptEntry {
  timestamp: string;
  event_type: string;
  step_index?: number | null;
  phase?: string | null;
  summary: string;
}

export interface HostRunSnapshotCheck {
  ok: boolean;
  reason?: string | null;
  manifest_path?: string | null;
  files: Array<Record<string, unknown>>;
}

export interface HostRunRecoveryResponse {
  engagement_id: string;
  run_id: string;
  host_run: HostRunRecord;
  run_dir?: string | null;
  session_dir?: string | null;
  session_available: boolean;
  snapshot_check?: HostRunSnapshotCheck | null;
  session_index: HostRunRecoverySessionIndex;
  flow: HostRunRecoveryFlowSummary;
  checkpoint_summaries: HostRunRecoveryCheckpointSummary[];
  transcript_tail: HostRunRecoveryTranscriptEntry[];
  latest_checkpoint?: HostRunRecoveryCheckpointSummary | null;
  latest_recap?: Record<string, unknown> | null;
  llm_usage: HostRunRecoveryLLMUsage;
  tool_runtime_manifest: HostRunToolRuntimeManifestSummary;
}

export interface HostPentestStageState {
  schema_version: "netsec.host_pentest_stage_state/1";
  engagement_id: string;
  host_run_id: string;
  handoff_id: string;
  target_asset_id: string;
  target: string;
  phase: string;
  status: "running" | "waiting_user" | "repairing" | "completed" | "blocked";
  risk_mode: string;
  autonomy_mode: string;
  service_finding_refs: string[];
  hypothesis_refs: string[];
  work_order_refs: string[];
  attack_path_refs: string[];
  poc_strategy_refs: string[];
  command_primitive_refs: string[];
  l4_control_refs: string[];
  l5_impact_refs: string[];
  evidence_refs: string[];
  checkpoint_refs: string[];
  resume_plan_refs: string[];
  failure_attribution_refs: string[];
  knowledge_refs: string[];
  skill_refs: string[];
  loaded_skill_names: string[];
  tool_manifest_hashes: string[];
  pending_gate_ids: string[];
  repair_actions: string[];
  blockers: string[];
  next_action: string;
  metrics: Record<string, number | string | boolean>;
  metadata: Record<string, unknown>;
}

export interface HostStageNodeRuntimeTaskSummary {
  schema_version: "netsec.host_stage_node_task/1";
  node_id: string;
  node_title: string;
  task_id: string;
  status: string;
  phase: string;
  priority: number;
  depends_on_task_ids: string[];
  blockers: string[];
  evidence_refs: string[];
  next_action: string;
  requires_explicit_host_runtime_start: boolean;
  requires_human_gate: boolean;
  context_fingerprint: string;
  agent_execution_envelope_id: string;
  reasoning_patterns: string[];
  tool_intent_count: number;
  resource_read_intent_count: number;
}

export interface HostStageFrameworkStateResponse {
  schema_version: "netsec.host_stage_framework_state/1";
  engagement_id: string;
  run_id: string;
  state: HostPentestStageState;
  graph: AgentGraphSpec;
  node_tasks: HostStageNodeRuntimeTaskSummary[];
  recovery: HostRunRecoveryResponse;
  source_event_ids: string[];
  source_sha256: string;
  metrics: Record<string, number | string | boolean>;
  warnings: string[];
}

export interface HostStageMaterializeResponse {
  schema_version: "netsec.host_stage_materialization/1";
  engagement_id: string;
  run_id: string;
  state: HostStageFrameworkStateResponse;
  created_task_ids: string[];
  reused_task_ids: string[];
  events: AgentEvent[];
  agent_context_file: string;
  host_stage_context_file: string;
  agent_context_fingerprint: string;
  snapshot: AgentRuntimeSnapshot;
  metrics: Record<string, number | string | boolean>;
}

export interface HostStageNodeExecutionRecord {
  schema_version: "netsec.host_stage_node_execution/1";
  node_id: string;
  node_title: string;
  task_id: string;
  status: string;
  summary: string;
  next_action: string;
  blockers: string[];
  evidence_refs: string[];
  artifact_refs: string[];
  metrics: Record<string, number | string | boolean>;
  event_ids: string[];
  agent_execution_envelope_id: string;
  observation_feedback_id: string;
  reasoning_patterns: string[];
  tool_intent_count: number;
  resource_read_intent_count: number;
  reflection_required: boolean;
  judge_required: boolean;
}

export interface HostStageRunResponse {
  schema_version: "netsec.host_stage_run/1";
  engagement_id: string;
  run_id: string;
  backend: "langgraph" | "dependency_missing" | "failed";
  status: "completed" | "interrupted" | "blocked" | "failed";
  materialization: HostStageMaterializeResponse;
  node_executions: HostStageNodeExecutionRecord[];
  state: HostStageFrameworkStateResponse;
  snapshot: AgentRuntimeSnapshot;
  events: AgentEvent[];
  metrics: Record<string, number | string | boolean>;
  notes: string[];
}

export interface AgentRuntimeTaskExecutionEnvelopeResponse {
  schema_version: "netsec.agent_runtime_task_execution_envelope/1";
  engagement_id: string;
  task_id: string;
  host_run_id: string;
  worker_kind: string;
  agent_role: string;
  execution_envelope: Record<string, unknown>;
  context_fingerprint: string;
  event: AgentEvent | null;
  warnings: string[];
}

export interface AgentToolLoopTurnRecord {
  turn_id: string;
  task_id: string;
  event_id: string;
  host_run_id: string;
  execution_id: string;
  turn_index: number;
  status: string;
  summary: string;
  thought_summary: string;
  chosen_action: string;
  tool_calls: Record<string, unknown>[];
  tool_result_envelope_refs: string[];
  evidence_ref_ids: string[];
  evidence_judgements: Record<string, unknown>[];
  failure_attribution: Record<string, unknown>;
  repair_actions: string[];
  reflection_required: boolean;
  judge_required: boolean;
  next_action: string;
  actor: string;
  created_at: string;
  metadata: Record<string, unknown>;
}

export interface AgentToolLoopHistoryResponse {
  schema_version: "netsec.agent_tool_loop_history/1";
  engagement_id: string;
  task_id: string;
  host_run_id: string;
  turns: AgentToolLoopTurnRecord[];
  latest_turn?: AgentToolLoopTurnRecord | null;
  metrics: Record<string, number | string | boolean>;
}

export interface HostRunResumeResponse {
  engagement_id: string;
  host_run: HostRunRecord;
  recovery: HostRunRecoveryResponse;
}

export interface HostRunEvidenceSyncRecord {
  sync_id: string;
  engagement_id: string;
  run_id: string;
  synced_at: string;
  run_dir: string;
  session_dir?: string | null;
  session_available: boolean;
  snapshot_ok: boolean;
  snapshot_reason: string;
  checkpoint_count: number;
  latest_checkpoint: string;
  latest_recap_at: string;
  latest_recap_headline: string;
  raw_artifact_count: number;
  support_artifact_count: number;
  artifact_count: number;
  evidence_ref_count: number;
  source_sha256: string;
  warnings: string[];
  artifacts: HostEvidenceArtifactSummary[];
  evidence_refs: EvidenceReference[];
}

export interface HostRunEvidenceSyncResponse {
  engagement_id: string;
  host_run: HostRunRecord;
  recovery: HostRunRecoveryResponse;
  sync: HostRunEvidenceSyncRecord;
  event: AgentEvent;
}

export interface HostRunEvidenceSyncListResponse {
  engagement_id: string;
  run_id?: string | null;
  syncs: HostRunEvidenceSyncRecord[];
  latest_sync?: HostRunEvidenceSyncRecord | null;
  metrics: Record<string, string | number | boolean>;
}

export interface HostEvidenceArtifactSummary {
  kind: string;
  artifact_uri: string;
  artifact_hash?: string | null;
  evidence_type: string;
  observed_at: string;
  tool_id: string;
  stream: string;
  sequence: number;
}

export interface AgentEvent {
  event_id: string;
  engagement_id: string;
  mission_id?: string | null;
  conversation_id?: string | null;
  graph_run_id?: string | null;
  event_type: string;
  actor: string;
  run_id?: string | null;
  payload: Record<string, unknown>;
  created_at: string;
}

export interface EventListResponse {
  engagement_id: string;
  events: AgentEvent[];
  event_count: number;
  total_event_count: number;
  after_event_id?: string | null;
  next_cursor?: string | null;
  cursor_found: boolean;
  has_more: boolean;
  truncated: boolean;
}

export interface AgentActionCandidate {
  action_id: string;
  engagement_id: string;
  agent_role: string;
  source_run_id?: string | null;
  source_plan_id?: string | null;
  source_action_id?: string | null;
  action_type: string;
  title: string;
  status: string;
  risk: string;
  requires_user_confirmation: boolean;
  auto_retry_eligible: boolean;
  retry_after_action: boolean;
  affected_asset_ids: string[];
  affected_targets: string[];
  tool_names: string[];
  operator_action: string;
  agent_instruction: string;
  suggested_profile_updates: Record<string, unknown>;
  suggested_readiness_checks: string[];
  safety_notes: string[];
  approved_by?: string | null;
  approved_at?: string | null;
  rejected_by?: string | null;
  rejected_at?: string | null;
  completed_by?: string | null;
  completed_at?: string | null;
  decision_reason?: string | null;
  created_at: string;
}

export interface AgentActionCandidateListResponse {
  engagement_id: string;
  candidates: AgentActionCandidate[];
  metrics: Record<string, number>;
}

export interface AgentActionRetryPreviewResponse {
  engagement_id: string;
  action_id: string;
  ready: boolean;
  candidate: AgentActionCandidate;
  asset_ids: string[];
  profile: Record<string, unknown>;
  planned_commands: WebSurfaceProbeCommand[];
  blockers: string[];
  warnings: string[];
}

export interface AgentActionRetryResponse {
  engagement_id: string;
  action_id: string;
  candidate: AgentActionCandidate;
  preview: AgentActionRetryPreviewResponse;
  run: WebSurfaceProbeRunResult;
  web_surface: WebSurface;
  relations: Record<string, unknown>[];
  assessment_event: AgentEvent;
  retry_event: AgentEvent;
  completion_event: AgentEvent;
}

export interface ReportResponse {
  engagement_id?: string;
  report_id: string;
  markdown: string;
  source_sha256: string;
  markdown_sha256: string;
  title: string;
  response_language: string;
  executive_summary?: string;
  safety_boundary?: string[];
  metrics?: Record<string, string | number | boolean>;
  sections?: Array<{
    section_id: string;
    title: string;
    summary: string;
    items: Array<Record<string, unknown>>;
  }>;
}

export interface EngagementSkillSelectionResponse {
  engagement_id: string;
  mission_id?: string;
  conversation_id?: string;
  skill_refs: string[];
  event?: AgentEvent | null;
}

export interface MissionKnowledgeSelectionResponse {
  engagement_id: string;
  mission_id: string;
  conversation_id: string;
  knowledge_refs: string[];
  event?: AgentEvent | null;
}

export interface AssetGraphResponse {
  nodes: Array<{
    node_id: string;
    node_type: string;
    label: string;
    status?: string | null;
    metadata: Record<string, unknown>;
  }>;
  edges: Array<{
    edge_id: string;
    source_id: string;
    target_id: string;
    relation_type: string;
    confidence: number;
    evidence_ids: string[];
  }>;
}

export interface HandoffPreviewResponse {
  engagement_id?: string;
  handoffs: Array<{
    target: {
      asset_id: string;
      host?: string | null;
      ip?: string | null;
      url?: string | null;
    };
    skill_refs: string[];
  }>;
  invocations: Array<{
    command: string[];
  }>;
  model_provider?: RoleModelProviderStatus;
}
