/** tools API contracts. Generated once by scripts/split-types.mjs; maintain this domain directly. */
import type { AgentEvent } from "./host-reports";
export interface ToolAvailability {
  binary: string;
  available: boolean;
  resolved_path?: string | null;
}

export interface SourceReference {
  source_id: string;
  source_type: string;
  uri?: string | null;
  /** Why this source says the asset exists, when whoever produced it had words for it. */
  note?: string | null;
}

export interface Asset {
  asset_id: string;
  asset_type: string;
  value: string;
  status: string;
  ownership_confidence: string;
  risk_flags: string[];
  web_coverage?: string | null;
  sources?: SourceReference[];
  scope_snapshot_id?: string | null;
  approved_at?: string | null;
  // Which reading approved this asset: "operator" (a person), "platform_auto" (the platform
  // inside the confirmed scope, open mode only), or "gate" (an approved gate). Empty while
  // the asset is not approved.
  approval_basis?: string | null;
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
  result_preview?: string;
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
  attempted_asset_ids?: string[];
  web_surface: WebSurface;
  relations: Record<string, unknown>[];
  candidate_findings: CandidateFinding[];
  evidence_refs: EvidenceReference[];
  coverage?: Array<Record<string, unknown>>;
  updated_at?: string | null;
}

/** Stage 1 depth read model (GET /engagements/{id}/asm-depth). */
export interface AsmDepthGateView {
  gate: string;
  status: "evidence" | "skipped" | "pending";
  evidence_refs: string[];
  reason: string;
  reason_code?: string;
  detail?: Record<string, unknown>;
}

export interface AsmDepthLaneView {
  lane: string;
  asset_ids: string[];
}

export interface AsmDepthOwnershipView {
  asset_id: string;
  value: string;
  asset_type: string;
  status: "evidenced" | "unproven" | "not_applicable";
  criteria: string;
  criteria_code?: string;
  evidence_refs: string[];
}

export interface AsmDepthExposureView {
  component: string;
  version: string;
  cve_id: string;
  severity: string;
  confidence: string;
  summary: string;
  evidence_refs: string[];
}

export interface AsmDepthSkippedChannelView {
  channel: string;
  reason: string;
  reason_code?: string;
}

export interface AsmDepthHypothesisView {
  hypothesis_id: string;
  target_binding: string;
  claim: string;
  claim_code?: string;
  claim_detail?: string;
  why?: string[];
  evidence_criteria?: string[];
  criteria_code?: string;
  falsification_criteria?: string[];
  suggested_probes?: string[];
  tools?: string[];
  evidence_level?: string;
  evidence_level_cap?: string;
  evidence_refs?: string[];
}

export interface AsmEndpointCoverageView {
  schema_version?: string;
  discovered_count: number;
  probed_count: number;
  unprobed_count: number;
  probed_off_target_count?: number;
  unprobed: string[];
  unprobed_limited?: string[];
  unprobed_truncated?: number;
  probe_tools?: string[];
}

export interface AsmDepthViewResponse {
  schema_version: string;
  engagement_id: string;
  node: string;
  complete: boolean;
  // "complete" only when every gate carried evidence; "partial" means the
  // machine finished but at least one gate had no evidence.
  depth_status?: string;
  gates_without_evidence?: string[];
  // Discovered vs actually-requested endpoints.  A crawler can find endpoints
  // no tool ever touches; the panel states that instead of letting the surface
  // count imply coverage.
  endpoint_coverage?: AsmEndpointCoverageView;
  intensity: string;
  floor_intensity: string;
  rationale: string;
  max_run_agents: number;
  lanes_required: string[];
  lanes_completed: string[];
  channels_required: string[];
  channels_skipped: AsmDepthSkippedChannelView[];
  gates: AsmDepthGateView[];
  lanes: AsmDepthLaneView[];
  no_response_asset_ids: string[];
  ownership: AsmDepthOwnershipView[];
  exposure_versions: string[];
  unversioned_technologies?: string[];
  exposure: AsmDepthExposureView[];
  hypotheses: AsmDepthHypothesisView[];
  warnings: string[];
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
  detail?: string;
}

export interface MCPConnectorStatus extends AgentExternalMCPServerStatus {
  approval_status: "pending" | "approved" | "rejected";
  updated_at: string;
  updated_by: string;
  source: "runtime_config" | "runtime_defaults" | "generated_default";
  checks: MCPConnectorValidationCheck[];
  /** One row per credential this connector consumes. Names only, never values. */
  credentials?: MCPConnectorCredentialRow[];
  /** The services this connector's tools depend on, with their live state. */
  services?: MCPConnectorServiceRow[];
}

export interface MCPConnectorServiceRow {
  provider_id: string;
  label: string;
  purpose?: string;
  state: "ready" | "degraded" | "blocked" | "disabled" | "unverified" | "public";
  tool_count: number;
  missing_keys: string[];
  source_url: string;
  public?: boolean;
}

export interface MCPConnectorCredentialRow {
  name: string;
  label: string;
  required: boolean;
  configured: boolean;
  purpose: string;
  source_url: string;
}

export interface MCPToolSchemaStatus {
  server_id: string;
  tool_name: string;
  title: string;
  description: string;
  input_schema: Record<string, unknown>;
  output_schema: Record<string, unknown>;
  notes: string;
  imported_at: string;
  imported_by: string;
  schema_hash: string;
  source: "runtime_config" | "runtime_defaults" | "generated_default";
  availability: "cataloged" | "available_with_server" | "blocked_by_server";
  checks: MCPConnectorValidationCheck[];
}

export interface MCPConnectorConfigResponse {
  schema_version: string;
  config_path: string;
  defaults_path: string;
  catalog_path: string;
  source: "runtime_config" | "runtime_defaults" | "generated_default";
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
  risk_level: "low" | "medium" | "high";
  prompt_hint: string;
  notes: string;
  approval_status: "pending" | "approved" | "rejected";
  actor_id?: string;
  reason?: string;
}

export interface MCPConnectorMutationResponse extends MCPConnectorConfigResponse {
  connector?: MCPConnectorStatus | null;
  reason: string;
}

export interface MCPConnectorProbeRequest {
  actor_id?: string;
  timeout_seconds?: number;
  discover_tools?: boolean;
  persist_discovered_tools?: boolean;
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
    | "catalog_updated"
    | "catalog_unchanged";
  checks: MCPConnectorValidationCheck[];
}

export interface MCPConnectorProbeResponse {
  schema_version: "netsec.mcp_connector_probe/2";
  server_id: string;
  transport: "stdio" | "http";
  status: "ok" | "blocked" | "failed";
  initialized: boolean;
  discover_tools: boolean;
  tool_count: number;
  persisted_tool_count: number;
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
  risk_mode?: "safe_mode" | "manual_review" | "open_mode";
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
  risk_mode: "safe_mode" | "manual_review" | "open_mode";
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
  gated_tools?: AgentToolCapability[];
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

export type PlatformToolLayer =
  | "agent_builtin"
  | "platform_service"
  | "native_adapter"
  | "kali_binary"
  | "local_integration"
  | "external_mcp";

export interface PlatformToolInventoryItem {
  item_id: string;
  title: string;
  layer: PlatformToolLayer;
  source: string;
  category: string;
  binary: string;
  availability: "available" | "missing" | "internal" | "disabled" | "invalid" | "unregistered" | "unknown" | "pending_approval";
  enabled: boolean;
  registered: boolean;
  callable: boolean;
  visible_to_llm: boolean;
  resolved_path?: string | null;
  tool_ids: string[];
  phases: string[];
  risk_level: string;
  notes: string;
  repair_hint?: string | null;
  external_mcp_server_id?: string | null;
  credential_mode?: string;
  missing_credentials?: string[];
}

export interface PlatformToolInventoryResponse {
  schema_version: "netsec.platform_tool_inventory/1";
  registry_path: string;
  mcp_catalog_path: string;
  mcp_runtime_store_path: string;
  discovery_strategy: string;
  items: PlatformToolInventoryItem[];
  warnings: string[];
  metrics: Record<string, string | number | boolean>;
}
