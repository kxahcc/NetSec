import type { KnowledgeIndexRunRecord } from "./knowledge-skills";

export interface HealthStatus {
  schema_version: string;
  service_id: "netsec-control-plane";
  api_version: string;
  contract_version: string;
  build_revision: string;
  process_memory?: {
    platform: string;
    rss_bytes: number;
    peak_rss_bytes: number;
    sample_available: boolean;
  };
  capabilities: string[];
  status: string;
  host: string;
  port: number;
  auth_enabled: boolean;
}

export interface SystemStatus {
  schema_version: string;
  status: string;
  generated_at: string;
  runtime: {
    database_configured: boolean;
    database_connected: boolean;
    database_mode: string;
    runtime_v3: {
      status: string;
      database_path: string;
    };
    agent_execution: {
      primary_runtime: string;
      normal_task_owner: string;
    };
    build: {
      commit: string;
      checkout_head: string;
      build_revision: string;
      dirty: boolean;
      dirty_file_count: number;
      source: string;
    };
  };
  model: {
    configured: boolean;
    provider: string;
    model: string;
    fallback_active: boolean;
    litellm_available: boolean;
  };
  knowledge: {
    source_count: number;
    embedding_configured: boolean;
    embedding_provider?: string;
    embedding_model?: string;
    vector_retrieval_backend?: string;
    retrieval_strategy?: "bm25" | "hybrid" | string;
  };
  tools: {
    builtin_total: number;
    builtin_callable: number;
    adapter_total: number;
    adapter_callable: number;
    external_mcp_total: number;
    external_mcp_callable: number;
    external_mcp_server_count: number;
    external_cli_total: number;
    external_cli_configured: number;
    missing_count: number;
  };
  skills: { installed: number };
  mcp_connectors: { installed: number };
  projects: { count: number };
  recommended_actions: string[];
  warnings: string[];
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
  global_tool_call_budget?: number;
}

export interface RuntimeOnboardingView {
  schema_version: string;
  required: boolean;
  completed: boolean;
  skipped: boolean;
  completed_at: string | null;
  marker_valid: boolean;
  auth_enabled: boolean;
  model_configured: boolean;
  model_provider: string;
  model: string;
  environment_profile_count: number;
  recommended_environment_profile: string;
  environment_error: string;
  project_count: number;
}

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

export interface ModelProviderChoice {
  choice_id: string;
  label: string;
  route: ModelProviderRoute;
  configured: boolean;
  is_default: boolean;
  roles: string[];
  sources: string[];
  supports_reasoning: boolean;
  reasoning_effort_options: string[];
  default_reasoning_effort: string;
  context_window_tokens: number | null;
  max_output_tokens: number | null;
}

export interface ModelProviderChoicesResponse {
  schema_version: string;
  default_choice_id: string;
  choices: ModelProviderChoice[];
  reasoning_effort_options: string[];
}

export interface RoleModelProviderStatus extends ModelProviderStatus {
  role: string;
  inherit_default: boolean;
  inherit_budget_default?: boolean;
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
  reasoning_effort?: string | null;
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
  supports_reasoning: boolean;
  context_window_tokens: number | null;
  max_output_tokens?: number | null;
  input_cost_per_million?: number | null;
  output_cost_per_million?: number | null;
  cache_read_cost_per_million?: number | null;
  cache_write_cost_per_million?: number | null;
  pricing_source?: string;
  metadata_source?: string;
  reasoning_effort_options?: string[];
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
  reasoning_effort_options?: string[];
}

export interface ModelCatalogEntry {
  provider: string;
  model: string;
  litellm_model: string;
  context_window_tokens: number | null;
  max_output_tokens: number | null;
  supports_tool_calling: boolean | null;
  supports_json_mode: boolean | null;
  supports_streaming: boolean | null;
  supports_prompt_cache: boolean | null;
  supports_reasoning: boolean | null;
  supports_vision: boolean | null;
  input_cost_per_million: number | null;
  output_cost_per_million: number | null;
  cache_read_cost_per_million: number | null;
  cache_write_cost_per_million: number | null;
  pricing_source: string;
  metadata_source: string;
  reasoning_effort_options: string[];
  status: string;
  notes: string;
}

export interface ModelCatalogResponse {
  schema_version: string;
  litellm_available: boolean;
  provider: string;
  query: string;
  total: number;
  models: ModelCatalogEntry[];
  reasoning_effort_options: string[];
}

export interface ModelProviderCheckResponse {
  checked_at: string;
  model_provider: ModelProviderStatus | RoleModelProviderStatus;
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
  reasoning_effort?: string | null;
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

export interface ScopeQuotas {
  passive_candidates: number;
  dns_verification: number;
  http_probe: number;
  port_scan: number;
  deep_test_targets: number;
  auto_approve_candidates: boolean;
}

export interface ScopeSnapshotSummary {
  schema_version: string;
  snapshot_id: string;
  project_id: string;
  title: string;
  allowed_roots: string[];
  denied_patterns: string[];
  risk_mode: "safe_mode" | "manual_review" | "open_mode" | string;
  default_target_context: "lab" | "live" | "competition";
  default_continuity_mode: "single_run" | "sustained";
  quotas: ScopeQuotas;
  roe_notes: string;
  objectives: string;
  created_at: string;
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

export interface RuntimeKnowledgeRetrievalConfig {
  strategy: "bm25" | "hybrid";
  graph_expansion_enabled: boolean;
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
    retrieval: RuntimeKnowledgeRetrievalConfig;
    search_index: RuntimeSearchIndexConfig;
    knowledge_graph: RuntimeKnowledgeGraphConfig;
    object_storage: RuntimeObjectStorageConfig;
    config_path: string;
    secret_path: string;
    source?: "runtime_config" | "runtime_defaults" | "generated_defaults";
    updated_at: string;
    updated_by: string;
  };
  active: {
    database: RuntimeDatabaseStatus;
    embedding: RuntimeEmbeddingStatus;
    vector_index: RuntimeVectorIndexConfig;
    reranker: RuntimeRerankerConfig;
    retrieval: RuntimeKnowledgeRetrievalConfig & {
      semantic_enabled: boolean;
      reranker_enabled: boolean;
      external_search_enabled: boolean;
    };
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
  retrieval?: RuntimeKnowledgeRetrievalConfig;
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

export interface RuntimePolicyDocument {
  schema_version: "netsec.runtime_v3_policy/1";
  admission: {
    max_active_runs_global: number;
    max_active_runs_per_project: number;
    max_active_runs_per_session: 1;
  };
  triggers: {
    max_dispatches_per_day_global: number;
    max_active_dispatches_global: number;
    max_tokens_per_day_global: number;
  };
  notifications: {
    enabled: boolean;
    retention_limit: number;
  };
}

export interface RuntimePolicyAuditRecord {
  audit_id: string;
  revision: number;
  actor_id: string;
  reason: string;
  before: RuntimePolicyDocument;
  after: RuntimePolicyDocument;
  created_at: string;
}

export interface RuntimePolicyAdmissionLive {
  active_global: number;
  active_project: number;
  active_session: number;
  limits: {
    max_active_runs_global: number;
    max_active_runs_per_project: number;
    max_active_runs_per_session: number;
  };
  resource_mode: "resource_aware" | "count_bounded" | "unavailable";
  can_start: boolean;
  blocked_scope: string;
  remaining_run_slots: number;
  resources?: {
    cpu_cores?: number;
    memory_total_mb?: number;
    memory_available_mb?: number;
    disk_free_mb?: number;
    available?: boolean;
  };
  reserved?: {
    cpu_cores?: number;
    memory_mb?: number;
    workspace_mb?: number;
  };
  remaining_resources?: {
    cpu_cores?: number;
    memory_mb?: number;
    workspace_mb?: number;
  };
}

export interface RuntimePolicyTriggerLive {
  day: string;
  dispatches_today: number;
  active_dispatches: number;
  tokens_today: number;
  limits: RuntimePolicyDocument["triggers"];
}

export interface RuntimePolicyView {
  schema_version: "netsec.runtime_v3_runtime_policy_view/1";
  policy: RuntimePolicyDocument;
  revision: number;
  source: "runtime_config" | "runtime_defaults";
  updated_at: string;
  updated_by: string;
  sources: Record<string, string>;
  consumers: Record<string, string>;
  apply_modes: Record<string, string>;
  live: {
    admission?: RuntimePolicyAdmissionLive;
    triggers?: RuntimePolicyTriggerLive;
    notifications?: {
      enabled: boolean;
      retention_limit: number;
      unread_count: number;
      total_count: number;
    };
  };
  audit: RuntimePolicyAuditRecord[];
}

export interface RuntimePolicyUpdateRequest {
  admission: RuntimePolicyDocument["admission"];
  triggers: RuntimePolicyDocument["triggers"];
  notifications: RuntimePolicyDocument["notifications"];
  expected_revision?: number;
  actor_id?: string;
  reason?: string;
}

export interface RuntimeNotificationRecord {
  notification_id: string;
  project_id: string;
  run_id: string;
  event_kind: string;
  severity: "info" | "warning" | "error";
  title: string;
  message: string;
  metadata: Record<string, unknown>;
  created_at: string;
  read_at: string | null;
  dedupe_key: string;
}

export interface RuntimeNotificationInbox {
  schema_version: "netsec.runtime_v3_notifications/1";
  enabled: boolean;
  retention_limit: number;
  unread_count: number;
  total_count: number;
  items: RuntimeNotificationRecord[];
}

export interface RuntimeNotificationMutation {
  schema_version: "netsec.runtime_v3_notification_mutation/1";
  updated: number;
  unread_count: number;
  updated_at: string;
}
