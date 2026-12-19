/** system API contracts. Generated once by scripts/split-types.mjs; maintain this domain directly. */
import type { EngagementAgentGraphRunResponse } from "./framework";
import type { Asset } from "./tools";
import type { AgentRuntimeWorkerPoolStatusResponse } from "./runtime";
import type { AgentRuntimePlanResponse, FlowStateResponse } from "./missions";
import type { KnowledgeIndexRunRecord } from "./knowledge-skills";
import type { AgentEvent } from "./host-reports";
export interface HealthStatus {
  schema_version: string;
  service_id: "netsec-control-plane";
  api_version: string;
  contract_version: string;
  build_revision: string;
  /** Running build identity: the control plane reports the commit it was
   * started from so the UI can tell "new code deployed" from "reload needed". */
  build?: {
    schema_version?: string;
    commit?: string;
    checkout_head?: string;
    build_revision?: string;
    started_at?: string;
    dirty?: boolean;
    dirty_file_count?: number;
    worktree_status_sha256?: string;
    package_sha256?: string;
    package_name?: string;
    source?: string;
  };
  capabilities: string[];
  status: string;
  host: string;
  port: number;
  auth_enabled: boolean;
  websocket_supported?: boolean;
  sse_supported?: boolean;
  agent_worker_mode?: "embedded" | "external" | "disabled" | string;
}

export interface SubagentBudget {
  max_turns: number;
  max_total_turns: number;
  max_tokens: number;
  max_wall_clock_seconds: number;
  max_tool_wall_clock_seconds: number;
  ttl_seconds: number;
}

export interface EffectiveSubagentProfile {
  profile_id: string;
  name: string;
  description: string;
  skills: string[];
  agent_role: string;
  worker_kind: string;
  required_tools: string[];
  max_tool_calls: number;
  objective_template: string;
  phases: string[];
  result_schema: Record<string, unknown>;
  budget: SubagentBudget;
  enabled: boolean;
  overridden: string[];
}

export interface SubagentProfileListResponse {
  schema_version: string;
  profiles: EffectiveSubagentProfile[];
  enabled_count: number;
  disabled_count: number;
  config_path: string;
}

export interface SubagentProfileUpdateResponse {
  schema_version: string;
  profile_id: string;
  saved: {
    enabled?: boolean | null;
    max_tool_calls?: number | null;
    required_tools?: string[] | null;
    skills?: string[] | null;
    objective_template?: string | null;
  };
  effective: EffectiveSubagentProfile;
}

export interface AgentRuntimeConfigDocument {
  schema_version: string;
  max_tasks_per_engagement: number;
  max_parallel_tasks_per_engagement: number;
  max_turns_per_task: number;
  max_total_turns_per_task: number;
  enable_knowledge_default: boolean;
  enable_agent_reranker_default: boolean;
  enable_agent_query_rewrite_default: boolean;
  updated_at: string;
  updated_by: string;
}

export interface AgentRuntimeConfigResponse {
  schema_version: string;
  config: AgentRuntimeConfigDocument;
  config_path: string;
  source: "persisted" | "defaults";
}

export interface AgentRuntimeConfigMutationResponse {
  schema_version: string;
  saved: AgentRuntimeConfigDocument;
  restart_required: boolean;
  changed_fields: string[];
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
    database_persistent: boolean;
    database_connected: boolean;
    database_dialect: string;
    database_driver: string;
    database_location: string;
    database_error?: string | null;
    pgvector_available: boolean;
    pgvector_version?: string | null;
    vector_retrieval_backend: string;
    langgraph_checkpoint_uri?: string;
    agent_worker?: AgentWorkerDaemonStatus;
    agent_execution?: {
      primary_runtime: string;
      graph_runtime: string;
      normal_task_owner: string;
      maintenance_dispatcher: string;
      worker_pool_role: string;
      production_fallbacks: string[];
    };
    configuration?: RuntimeConfigurationStatus;
  };
  model: {
    configured: boolean;
    provider: string;
    model: string;
    backend: string;
    resolved_backend: string;
    litellm_available: boolean;
    backend_available?: boolean;
    backend_status?: "ready" | "fallback" | "unavailable" | string;
    fallback_active: boolean;
    fallback_reason?: string | null;
    capability_warnings: string[];
    role_count: number;
    role_configured_count: number;
  };
  knowledge: {
    source_count: number;
    active_source_count: number;
    embedding_provider: string;
    embedding_model?: string | null;
    embedding_configured: boolean;
    vector_retrieval_backend: string;
    pgvector_available: boolean;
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
    approved_server_count: number;
    available_tool_count: number;
    source: string;
  };
  tools: {
    registry_path?: string;
    inventory_schema_version?: string;
    builtin_total?: number;
    builtin_callable?: number;
    adapter_total?: number;
    adapter_callable?: number;
    kali_known?: number;
    kali_detected?: number;
    kali_registered?: number;
    kali_callable?: number;
    system_integration_total?: number;
    system_integration_callable?: number;
    external_mcp_total?: number;
    external_mcp_callable?: number;
    passive_total: number;
    passive_available: number;
    web_total: number;
    web_available: number;
    missing_count: number;
    missing: Array<{ name: string; binary?: string; install_hint: string; stage: string }>;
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
  inherit_default?: boolean;
  owner_user_id?: string | null;
  global_uncached_token_budget?: number;
  global_cost_budget_usd?: number;
}

export type ModelAgentRole =
  | "supervisor"
  | "web_asset_intelligence"
  | "host_pentest"
  | "knowledge"
  | "skill_distiller"
  | "skill_reviewer"
  | "evidence_judge"
  | "report_writer";


export interface ModelPricingEntry {
  model: string;
  input: number;
  output: number;
  cache_hit: number;
  status?: string;
  family?: string;
  note?: string;
}

export interface ModelPricingResponse {
  schema_version: string;
  currency: string;
  unit: string;
  default: { input: number; output: number; cache_hit: number };
  provider_family: Record<string, { input: number; output: number; cache_hit: number }>;
  models: ModelPricingEntry[];
}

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
  role: string;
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
  context_window_tokens: number | null;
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
  title?: string;
  allowed_roots: string[];
  denied_patterns: string[];
  risk_mode: string;
  quotas: ScopeQuotas;
  proof_channels?: string[];
  benchmark_mode?: boolean;
  /** Free-text instructions carried with the project; the console loads them as a template. */
  roe_notes?: string;
  objectives?: string;
  created_at: string;
}

export interface LayeredQuotas {
  passive_candidates: number;
  dns_verification: number;
  http_probe: number;
  port_scan: number;
  deep_test_targets: number;
}

export type ScopeQuotas = LayeredQuotas & {
  auto_approve_candidates?: boolean;
};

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
  demo_mode?: boolean;
}

export interface EngagementSummary extends EngagementResponse {
  current_phase: string;
  ready_for_handoff: boolean;
  metrics: Record<string, string | number | boolean>;
  /** The project's own lifecycle decision (cancelled projects cannot be resumed). */
  cancelled?: boolean;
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

export interface OperatorIntakeExecutionStep {
  step_id: string;
  title: string;
  phase: string;
  worker_kinds: string[];
  gate: string;
  depends_on: string[];
  success_criteria: string;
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
  execution_steps?: OperatorIntakeExecutionStep[];
  confirmation_cards: OperatorInteractionCard[];
  next_actions: string[];
  warnings: string[];
  blockers: string[];
}

export interface OperatorIntakeCommitResponse {
  schema_version: string;
  plan: OperatorIntakePlan;
  engagement: EngagementResponse;
  mission_id: string;
  conversation_id: string;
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
  agent_worker?: AgentWorkerDaemonStatus | null;
  confirmed_seed_asset_ids: string[];
  graph_start_error: string;
  runtime_v3_run_id?: string;
  runtime_v3_task_id?: string;
  runtime_v3_started?: boolean;
}

export interface AgentWorkerDaemonStatus {
  mode: "embedded" | "external" | "disabled" | string;
  status: string;
  online: boolean;
  started_at?: string;
  last_poll_at?: string;
  last_success_at?: string;
  last_error_at?: string;
  last_error?: string;
  poll_count?: number;
  engagement_count?: number;
  claimed_count?: number;
  completed_count?: number;
  failed_count?: number;
  active_engagement_id?: string;
  stop_reason?: string;
  control_plane_url?: string;
  poll_interval_seconds?: number;
  max_tasks_per_engagement?: number;
  max_turns_per_task?: number;
  config_path?: string;
  tools_path?: string;
  model_secret_path?: string;
  model_secret_source?: string;
  model_secret_configured?: boolean;
  model_secret_configured_by?: string | null;
  execute_tools?: boolean;
  runner_id?: string;
}

export type RuntimeDatabaseBackend = "memory" | "sqlite" | "postgresql";
export type RuntimeEmbeddingProvider = "disabled" | "hash" | "ollama" | "openai_compatible";

export interface RuntimeDatabaseConfig {
  backend: RuntimeDatabaseBackend;
  sqlite_path: string;
  host: string;
  port: number;
  database: string;
  username: string;
  password_env: string;
  password_configured?: boolean;
  sslmode: string;
}

export interface RuntimeEmbeddingConfig {
  provider: RuntimeEmbeddingProvider;
  model: string;
  base_url: string;
  api_path?: string | null;
  auth_env?: string | null;
  api_key_configured?: boolean;
  dimension: number;
  batch_size: number;
  timeout_seconds: number;
  max_retries: number;
  normalize: boolean;
}

export interface RuntimeEmbeddingStatus extends RuntimeEmbeddingConfig {
  enabled: boolean;
  provider_available: boolean;
  index_run_count: number;
  latest_index?: KnowledgeIndexRunRecord | null;
  index_error?: string | null;
  index_stale: boolean;
}

export interface RuntimeVectorIndexConfig {
  algorithm: "hnsw" | "ivfflat" | "exact";
  distance: "cosine";
  hnsw_m: number;
  hnsw_ef_construction: number;
  hnsw_ef_search: number;
  ivfflat_lists: number;
  ivfflat_probes: number;
  schema?: Record<string, unknown>;
}

export interface RuntimeRerankerConfig {
  provider: "disabled" | "tei" | "http_cross_encoder";
  model: string;
  base_url: string;
  api_path: string;
  auth_env?: string | null;
  api_key_configured?: boolean;
  top_n: number;
  timeout_seconds: number;
  enabled?: boolean;
  provider_available?: boolean;
}

export interface RuntimeSearchIndexConfig {
  provider: "disabled" | "opensearch";
  base_url: string;
  index_name: string;
  username?: string | null;
  password_env: string;
  password_configured?: boolean;
  verify_tls: boolean;
  timeout_seconds: number;
  enabled?: boolean;
}

export interface RuntimeKnowledgeGraphConfig {
  provider: "sql" | "neo4j";
  uri: string;
  database: string;
  username: string;
  password_env: string;
  password_configured?: boolean;
  encrypted: boolean;
  timeout_seconds: number;
  enabled?: boolean;
  sql_graph?: {
    entity_count: number;
    mention_count: number;
    relation_count: number;
  };
}

export interface RuntimeObjectStorageConfig {
  provider: "local" | "s3";
  local_path: string;
  endpoint_url?: string | null;
  bucket: string;
  prefix: string;
  region_name?: string | null;
  access_key_env: string;
  secret_key_env: string;
  access_key_configured?: boolean;
  secret_key_configured?: boolean;
  secure: boolean;
  enabled?: boolean;
  initialized?: boolean;
}

export interface RuntimeDatabaseStatus {
  mode: "in_memory" | "sqlite" | "postgresql" | "postgresql_pgvector" | "connection_failed" | "unsupported" | string;
  configured: boolean;
  persistent: boolean;
  connected: boolean;
  dialect: string;
  driver: string;
  location: string;
  pgvector_available: boolean;
  pgvector_version?: string | null;
  vector_retrieval_backend: "disabled" | "python_json_cosine" | "pgvector_ann" | string;
  error?: string | null;
}

export interface RuntimeConfigurationStatus {
  schema_version: "netsec.runtime_config_status/1";
  saved: {
    schema_version: "netsec.system_config/1";
    database: RuntimeDatabaseConfig;
    embedding: RuntimeEmbeddingConfig;
    vector_index: RuntimeVectorIndexConfig;
    reranker: RuntimeRerankerConfig;
    search_index: RuntimeSearchIndexConfig;
    knowledge_graph: RuntimeKnowledgeGraphConfig;
    object_storage: RuntimeObjectStorageConfig;
    config_path: string;
    secret_path: string;
    updated_at: string;
    updated_by: string;
  };
  active: {
    database: RuntimeDatabaseStatus;
    embedding: RuntimeEmbeddingStatus;
    vector_index: RuntimeVectorIndexConfig;
    reranker: RuntimeRerankerConfig;
    search_index: RuntimeSearchIndexConfig;
    knowledge_graph: RuntimeKnowledgeGraphConfig;
    object_storage: RuntimeObjectStorageConfig;
    system_config_path: string;
    system_secret_path: string;
  };
  pending_restart: boolean;
  pending_sections: string[];
  reindex_required: boolean;
  migration_required: boolean;
}

export interface RuntimeConfigurationUpdateRequest {
  database: RuntimeDatabaseConfig;
  embedding: RuntimeEmbeddingConfig;
  vector_index?: RuntimeVectorIndexConfig;
  reranker?: RuntimeRerankerConfig;
  search_index?: RuntimeSearchIndexConfig;
  knowledge_graph?: RuntimeKnowledgeGraphConfig;
  object_storage?: RuntimeObjectStorageConfig;
  database_password?: string | null;
  clear_database_password?: boolean;
  embedding_api_key?: string | null;
  clear_embedding_api_key?: boolean;
  reranker_api_key?: string | null;
  clear_reranker_api_key?: boolean;
  search_index_password?: string | null;
  clear_search_index_password?: boolean;
  knowledge_graph_password?: string | null;
  clear_knowledge_graph_password?: boolean;
  object_storage_access_key?: string | null;
  clear_object_storage_access_key?: boolean;
  object_storage_secret_key?: string | null;
  clear_object_storage_secret_key?: boolean;
  actor_id?: string;
}

export interface RuntimeConfigurationMutationResponse {
  schema_version: "netsec.runtime_config_mutation/1";
  saved: RuntimeConfigurationStatus["saved"];
  restart_required: boolean;
  reindex_required: boolean;
  migration_required: boolean;
  changed_sections: string[];
}

export interface RuntimeConfigurationCheckResponse {
  schema_version: "netsec.runtime_config_check/1";
  component: "database" | "embedding" | "vector_index" | "reranker" | "search_index" | "knowledge_graph" | "object_storage";
  status: "ok" | "warning" | "failed";
  message: string;
  details: Record<string, unknown>;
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
