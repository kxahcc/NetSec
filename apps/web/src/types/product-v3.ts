import type { ModelProviderRoute, ScopeQuotas, ScopeSnapshotSummary } from "./system";
import type {
  RuntimeV3Artifact,
  RuntimeV3Claim,
  RuntimeV3EvaluatorFeedback,
  RuntimeV3Evidence,
  RuntimeV3Finding,
  RuntimeV3Observation,
  RuntimeV3RunSummary,
  RuntimeV3Verdict,
} from "./runtime-v3";

export type ProductResourceSelectionMode = "allowlist" | "all_installed" | "none";

export interface ProductResourceSelection {
  mode: ProductResourceSelectionMode;
  ids: string[];
}

export interface ProductResourcePolicy {
  schema_version: string;
  capability_packs: ProductResourceSelection;
  environment_profiles: ProductResourceSelection;
  skills: ProductResourceSelection;
  mcp_connectors: ProductResourceSelection;
  knowledge_collections: ProductResourceSelection;
}

export interface ProductModelPolicy {
  allowed_model_routes: ModelProviderRoute[];
  default_model_route: ModelProviderRoute | null;
  default_reasoning_effort: string;
  max_cost_usd: number | null;
  max_uncached_tokens: number | null;
  max_tool_calls: number | null;
}

export type ProductMemoryMode = "disabled" | "read" | "read_write";

export interface ProductMemoryPolicy {
  mode: ProductMemoryMode;
  max_records: number;
  working_ttl_seconds: number;
  work_session_ttl_seconds: number;
  project_ttl_seconds: number;
}

export interface MemoryExecutionPolicy {
  mode?: ProductMemoryMode | null;
  max_records?: number | null;
  working_ttl_seconds?: number | null;
  work_session_ttl_seconds?: number | null;
  project_ttl_seconds?: number | null;
}

export interface WorkSessionExecutionDefaults {
  model_route: ModelProviderRoute | null;
  reasoning_effort: string;
  environment_profile: string;
  capability_packs: string[];
  max_steps: number | null;
  max_cost_usd: number | null;
  max_uncached_tokens: number | null;
  max_tool_calls: number | null;
  allowed_model_routes: ModelProviderRoute[];
  allowed_environment_profiles: string[];
  allowed_capability_packs: string[];
  memory_policy: MemoryExecutionPolicy;
}

export interface ProjectMemoryRecord {
  schema_version: string;
  memory_id: string;
  layer: "agent_instance" | "work_session" | "project" | "global_knowledge" | string;
  scope_key: string;
  project_id: string;
  work_session_id: string;
  run_id: string;
  agent_instance_id: string;
  task_id: string;
  kind: string;
  target: string;
  summary: string;
  trust_status: "candidate" | "confirmed" | string;
  confidence: number;
  source_kind: string;
  source_ref: string;
  source_run_id: string;
  source_observation_id: string;
  source_agent_instance_id: string;
  source_evidence_ids: string[];
  artifact_refs: string[];
  created_at: string;
  updated_at: string;
  expires_at: string | null;
  promoted_at: string | null;
  promoted_by: string;
  promotion_reason: string;
  deleted_at: string | null;
  deletion_reason: string;
  active: boolean;
}

export interface ProjectMemoryAudit {
  audit_id: string;
  memory_id: string;
  layer: string;
  action: "written" | "promoted" | "expired" | "deleted" | string;
  actor: string;
  reason: string;
  occurred_at: string;
}

export interface ProjectMemoryView {
  schema_version: string;
  project_id: string;
  work_session_id: string;
  layers: string[];
  backend_enabled: boolean;
  backend: "sqlite" | "disabled";
  policy: ProductMemoryPolicy;
  include_deleted: boolean;
  records: ProjectMemoryRecord[];
  audit: ProjectMemoryAudit[];
  total_count: number;
  active_count: number;
  tombstone_count: number;
  generated_at: string;
}

export type ProjectMaterialKind = "file" | "archive" | "git_repository";
export type ProjectMaterialStatus = "ready" | "failed" | "archived";

export interface ProjectMaterialRecord {
  schema_version: string;
  material_id: string;
  project_id: string;
  name: string;
  kind: ProjectMaterialKind;
  source_kind: "upload" | "git";
  media_type: string;
  filename: string;
  content_sha256: string;
  size_bytes: number;
  file_count: number;
  status: ProjectMaterialStatus;
  source_ref: string;
  resolved_commit: string;
  repository_url: string;
  error: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  archived_at?: string | null;
  metadata: Record<string, unknown>;
}

export interface ProjectMaterialListResponse {
  schema_version: string;
  project_id: string;
  materials: ProjectMaterialRecord[];
}

export interface ProjectMaterialTreeEntry {
  path: string;
  kind: "file" | "directory";
  size_bytes: number;
  depth: number;
}

export interface ProjectMaterialPreviewResponse {
  schema_version: string;
  project_id: string;
  material_id: string;
  entries: ProjectMaterialTreeEntry[];
  truncated: boolean;
  max_entries: number;
  max_depth: number;
}

export interface ProjectMaterialFilePreview {
  project_id: string;
  material_id: string;
  path: string;
  size_bytes: number;
  previewable: boolean;
  text: string;
  truncated: boolean;
  reason: string;
}

export interface ProductResourceOptionSet {
  capability_packs: string[];
  environment_profiles: string[];
  skills: string[];
  mcp_connectors: string[];
  knowledge_collections: string[];
}

export interface ProductResourceOptions {
  schema_version: string;
  project_id: string;
  policy: ProductResourcePolicy;
  options: ProductResourceOptionSet;
  default_capability_packs: string[];
  default_environment_profile: string;
}

export interface ProductConfigSnapshot {
  schema_version: string;
  project_id: string;
  config_snapshot_id: string;
  version: number;
  scope_snapshot: ScopeSnapshotSummary;
  resource_policy: ProductResourcePolicy;
  assessment_focus: AssessmentPerspectiveId[];
  default_environment_profile: string;
  model_policy: ProductModelPolicy;
  memory_policy: ProductMemoryPolicy;
  policy_sha256: string;
  config_sha256: string;
  previous_config_snapshot_id: string;
  created_at: string;
  actor_id: string;
  reason: string;
}

export interface ProductView {
  schema_version: string;
  project_id: string;
  title: string;
  owner_user_id: string | null;
  created_at: string;
  config_snapshot: ProductConfigSnapshot;
  work_session_count: number;
  run_count: number;
  last_run_status: string;
  last_run_at: string | null;
}

export interface ProductCreateRequest {
  project_id?: string;
  title: string;
  targets: string[];
  risk_mode?: string;
  default_target_context?: "lab" | "live" | "competition";
  default_continuity_mode?: "single_run" | "sustained";
  quotas?: ScopeQuotas | null;
  roe_notes?: string;
  objectives?: string;
  assessment_focus?: AssessmentPerspectiveId[];
  default_environment_profile?: string;
  model_policy?: ProductModelPolicy;
  memory_policy?: ProductMemoryPolicy;
}

export type WorkSessionKind = "agent_chat" | "professional_task";
export type WorkSessionStatus = "open" | "archived";

export interface WorkSessionDeliveryContract {
  task_type: string;
  verification_mode: "report" | "flag" | "evaluator" | "trace" | "repair";
  evaluator_required: boolean;
  adapter_id: string;
  preset_id: string;
  target_context: "lab" | "live" | "competition";
  continuity_mode: "single_run" | "sustained";
  environment_profile: string;
  capability_packs: string[];
  task_package: string;
  metadata: Record<string, unknown>;
}

export interface WorkSessionRecord {
  schema_version: string;
  work_session_id: string;
  project_id: string;
  kind: WorkSessionKind;
  title: string;
  status: WorkSessionStatus;
  current_version: number;
  objective: string;
  delivery_contract: WorkSessionDeliveryContract | null;
  execution_defaults: WorkSessionExecutionDefaults;
  metadata: Record<string, unknown>;
  created_by: string;
  created_at: string;
  updated_at: string;
  last_run_id: string;
  last_run_status: RuntimeV3RunSummary["status"] | "";
  last_run_at: string | null;
}

export interface WorkSessionVersion {
  version: number;
  title: string;
  objective: string;
  delivery_contract: WorkSessionDeliveryContract | null;
  execution_defaults: WorkSessionExecutionDefaults;
  metadata: Record<string, unknown>;
  created_by: string;
  created_at: string;
  config_snapshot_id: string;
}

export interface ProductRunBrief {
  run_id: string;
  project_id: string;
  operation_id: string;
  work_session_id: string;
  work_session_kind: WorkSessionKind | "";
  work_session_version: number;
  plan_id: string;
  work_item_id: string;
  source_kind: string;
  title: string;
  task_id: string;
  task_type: string;
  objective: string;
  status: RuntimeV3RunSummary["status"];
  terminal_reason: string;
  agent_role: string;
  preset_id: string;
  target_context: string;
  continuity_mode: string;
  environment_profile: string;
  delivery_mode: string;
  adapter_id: string;
  config_snapshot_id: string;
  scope_snapshot_id: string;
  finding_count: number;
  evidence_count: number;
  report_status: "not_started" | "pending" | "final" | "failed";
  created_at: string | null;
  updated_at: string | null;
}

export interface WorkSessionView {
  schema_version: string;
  session: WorkSessionRecord;
  versions: WorkSessionVersion[];
  runs: ProductRunBrief[];
}

export interface WorkSessionListResponse {
  schema_version: string;
  work_sessions: WorkSessionRecord[];
}

export interface WorkSessionCreateRequest {
  project_id?: string;
  kind: WorkSessionKind;
  title: string;
  objective?: string;
  delivery_contract?: WorkSessionDeliveryContract | null;
  execution_defaults?: WorkSessionExecutionDefaults;
  metadata?: Record<string, unknown>;
}

export interface WorkSessionRunCreateRequest {
  project_id?: string;
  objective?: string;
  response_language?: "auto" | "zh-CN" | "en-US";
  task_type?: string;
  target?: string;
  asset_ids?: string[];
  resource_scope_targets?: string[];
  capability_packs?: string[];
  environment_profile?: string;
  agent_role?: string;
  agent_profile_id?: string;
  preset_id?: string;
  target_context?: "lab" | "live" | "competition" | null;
  continuity_mode?: "single_run" | "sustained" | null;
  adapter_id?: string;
  title?: string;
  metadata?: Record<string, unknown>;
  max_steps?: number;
  max_cost_usd?: number | null;
  max_uncached_tokens?: number | null;
  max_tool_calls?: number | null;
  model_route?: ModelProviderRoute | null;
  reasoning_effort?: string;
  memory_policy?: MemoryExecutionPolicy | null;
}

export interface ProjectRunLaunchResponse {
  schema_version: string;
  project_id: string;
  work_session_id: string;
  work_session_version: number;
  config_snapshot_id: string;
  run_id: string;
  operation_id: string;
  task_id: string;
  capability_packs: string[];
  environment_profile: string;
}

export interface ProjectTaskListResponse {
  schema_version: string;
  project_id: string;
  tasks: ProductRunBrief[];
  total: number;
  offset: number;
  limit: number;
}

export interface ProductAsset {
  asset_key: string;
  asset_type: string;
  value: string;
  attributes: Record<string, unknown>;
  confidence: number | null;
  first_seen_at: string;
  last_seen_at: string;
  run_ids: string[];
  observation_ids: string[];
  evidence_ids: string[];
  artifact_ids: string[];
  capabilities: string[];
  result_kinds: string[];
}

export interface CapabilityResultAsset {
  asset_type: string;
  value: string;
  attributes: Record<string, unknown>;
  confidence: number | null;
}

export interface CapabilityResultCoverage {
  surface: string;
  subject: string;
  state: "observed" | "observed_negative" | "unknown" | "blocked" | "unavailable";
  summary: string;
  details: Record<string, unknown>;
}

export interface CapabilityResultSignal {
  signal_type: string;
  summary: string;
  details: Record<string, unknown>;
  confidence: number | null;
}

export interface CapabilityResultRelation {
  relation_type: string;
  source_type: string;
  source_value: string;
  target_type: string;
  target_value: string;
  attributes: Record<string, unknown>;
  confidence: number | null;
}

export interface CapabilityResultDelivery {
  kind: "flag_candidate" | "answer" | "submission" | "evaluator" | "repair";
  status: "accepted" | "rejected" | "pending" | "unknown" | "unverified";
  answer_present: boolean;
  answer: string;
  answer_sha256: string;
  completion: string;
  completed_count: number | null;
  total_count: number | null;
  submission_id: string;
  score: number | null;
}

export interface NormalizedCapabilityResult {
  schema_version: string;
  result_id: string;
  project_id: string;
  work_session_id: string;
  run_id: string;
  observation_id: string;
  capability_id: string;
  result_kind: string;
  target: string;
  status: string;
  trust_level: string;
  provider: string;
  capability_version: string;
  action_id: string;
  duration_ms: number | null;
  environment_id: string;
  environment_kind: string;
  redaction_state: "structured_bounded" | "unknown";
  observed_at: string;
  assets: CapabilityResultAsset[];
  coverage: CapabilityResultCoverage[];
  signals: CapabilityResultSignal[];
  relations: CapabilityResultRelation[];
  delivery: CapabilityResultDelivery | null;
  evidence_ids: string[];
  artifact_ids: string[];
  truncated: boolean;
  unclassified: boolean;
}

export interface ProjectCapabilityResultsResponse {
  schema_version: string;
  project_id: string;
  results: NormalizedCapabilityResult[];
  total: number;
  offset: number;
  limit: number;
}

export interface ProductCoverageRecord {
  coverage_key: string;
  surface: string;
  subject: string;
  state: "observed" | "observed_negative" | "unknown" | "blocked" | "unavailable";
  summary: string;
  details: Record<string, unknown>;
  observation_count: number;
  run_ids: string[];
  observation_ids: string[];
  evidence_ids: string[];
  artifact_ids: string[];
  last_observed_at: string;
}

export interface ProductFinding {
  record_id: string;
  finding_id: string;
  run_id: string;
  title: string;
  summary: string;
  verified_result: string;
  verified_result_source: string;
  evidence_ids: string[];
  artifact_ids: string[];
  verdict_ids: string[];
  provenance_ids: string[];
  aliases: string[];
  created_at: string;
}

export interface ProductReportSummary {
  run_id: string;
  report_id: string;
  status: "not_started" | "pending" | "final" | "failed";
  generated_at: string | null;
  source_revision: number;
  source_sha256: string;
  content_sha256: string;
}

export interface ProductDeliveryOutcome {
  run_id: string;
  work_session_id: string;
  delivery_mode: string;
  adapter_id: string;
  status: "accepted" | "rejected" | "pending" | "unknown" | "unverified";
  answer_present: boolean;
  answer: string;
  answer_sha256: string;
  confirmed_results: string[];
  evaluator_completion: string;
  completed_count: number | null;
  total_count: number | null;
  submission_id: string;
  score: number | null;
  evaluator_message: string;
  terminal_status: string;
  terminal_reason: string;
  sequence: number;
}

export interface ProductDossier {
  schema_version: string;
  dossier_id: string;
  project_id: string;
  generated_at: string;
  status: "empty" | "partial" | "complete";
  confirmed_finding_record_ids: string[];
  run_report_ids: string[];
  source_run_ids: string[];
  missing_report_run_ids: string[];
  pending_delivery_run_ids: string[];
  observed_surface_count: number;
  projection_sha256: string;
}

export interface ProductReadModel {
  schema_version: string;
  project_id: string;
  generated_at: string;
  config_snapshot_id: string;
  scope_snapshot_id: string;
  policy_sha256: string;
  run_count: number;
  work_session_count: number;
  observation_count: number;
  unclassified_observation_count: number;
  assets: ProductAsset[];
  coverage: ProductCoverageRecord[];
  findings: ProductFinding[];
  reports: ProductReportSummary[];
  delivery_outcomes: ProductDeliveryOutcome[];
  runs: ProductRunBrief[];
  dossier: ProductDossier;
  projection_sha256: string;
}

export interface RunAgentNode {
  agent_instance_id: string;
  parent_agent_instance_id: string;
  role: string;
  preset_id: string;
  status: string;
  task_id: string;
  effective_profile_hash: string;
  objective: string;
  task_type: string;
  target_context: string;
  continuity_mode: string;
  max_steps: number;
  reasoning_effort: string;
  result_summary: string;
  evidence_count: number;
}

export interface RunAgentTree {
  schema_version: string;
  run_id: string;
  project_id: string;
  root_agent_instance_id: string;
  nodes: RunAgentNode[];
}

export type AssessmentPerspectiveId =
  | "attack_surface"
  | "cloud"
  | "supply_chain"
  | "host_ad"
  | "source_code";

export type PerspectiveStatus = "available" | "partial" | "blocked";

export interface AssessmentCoverageDimensionDefinition {
  dimension_id: string;
  label_key: string;
  coverage_surfaces: string[];
  result_kinds: string[];
  required: boolean;
  evidence_standard_key: string;
}

export interface AssessmentCoverageBlueprintDefinition {
  schema_version: string;
  blueprint_id: string;
  perspective_id: string;
  title_key: string;
  description_key: string;
  dimensions: AssessmentCoverageDimensionDefinition[];
}

export interface AssessmentCoverageDimensionSummary {
  dimension_id: string;
  label_key: string;
  required: boolean;
  state: "observed" | "observed_negative" | "unknown" | "blocked" | "unavailable" | "missing";
  observation_count: number;
  coverage_surfaces: string[];
  result_kinds: string[];
  reason_key: string;
}

export interface AssessmentCoverageSummary {
  total_records: number;
  expected_dimensions: number;
  covered_dimensions: number;
  observed: number;
  observed_negative: number;
  unknown: number;
  blocked: number;
  unavailable: number;
  missing: number;
  unclassified_observations: number;
}

export interface AssessmentPerspectiveSummary {
  schema_version: string;
  perspective_id: AssessmentPerspectiveId;
  display_name_key: string;
  description_key: string;
  status: PerspectiveStatus;
  coverage: AssessmentCoverageSummary;
  dimensions: AssessmentCoverageDimensionSummary[];
  missing_capabilities: string[];
  missing_providers: string[];
  default_selected: boolean;
  reason_key: string;
}

export interface AssessmentSuggestedAction {
  schema_version: string;
  action_id: string;
  project_id: string;
  perspective_id: string;
  kind: "run_template" | "save_work_item" | "configure_provider" | "import_material" | "configure_assessment_focus";
  title_key: string;
  reason_key: string;
  coverage_gap_ids: string[];
  template_id: string;
  work_item_id: string;
  requirements: string[];
  availability: "ready" | "blocked";
  blocked_reason_key: string;
  created_at: string;
}

export interface AssessmentTemplateView {
  schema_version: string;
  template_id: string;
  title_key: string;
  description_key: string;
  perspective_ids: AssessmentPerspectiveId[];
  default_assessment_focus: AssessmentPerspectiveId[];
  coverage_blueprint_refs: string[];
  suggested_preset_ids: string[];
  suggested_agent_profile_ids: string[];
  suggested_capability_packs: string[];
  default_delivery_contract: WorkSessionDeliveryContract | null;
  default_environment_profile: string;
  required_capability_ids: string[];
  required_provider_kinds: string[];
  required_mcp_connector_ids: string[];
  required_skill_ids: string[];
  required_knowledge_collection_ids: string[];
  availability: "ready" | "blocked";
  requirements: string[];
  blocked_reason_key: string;
}

export interface AssessmentPlanRecord {
  schema_version: string;
  plan_id: string;
  project_id: string;
  title: string;
  objective: string;
  assessment_focus: AssessmentPerspectiveId[];
  coverage_blueprint_refs: string[];
  default_delivery_contract: WorkSessionDeliveryContract | null;
  source_proposal_id: string;
  metadata: Record<string, unknown>;
  created_by: string;
  created_at: string;
  updated_at: string;
  archived_at: string | null;
}

export type WorkItemOrigin = "manual" | "template" | "platform_suggestion" | "agent_proposal" | "trigger";
export type WorkItemStatus = "planned" | "running" | "paused" | "terminal" | "capacity_blocked";

export interface AssessmentWorkItemRecord {
  schema_version: string;
  work_item_id: string;
  project_id: string;
  plan_id: string;
  title: string;
  objective: string;
  assessment_focus: AssessmentPerspectiveId[];
  coverage_blueprint_refs: string[];
  origin: WorkItemOrigin;
  agent_profile_id: string;
  delivery_contract: WorkSessionDeliveryContract | null;
  resource_scope_targets: string[];
  max_steps: number;
  source_proposal_id: string;
  metadata: Record<string, unknown>;
  created_by: string;
  created_at: string;
  updated_at: string;
  archived_at: string | null;
}

export interface AssessmentWorkItemView {
  schema_version: string;
  item: AssessmentWorkItemRecord;
  status: WorkItemStatus;
  last_run: ProductRunBrief | null;
  runs: ProductRunBrief[];
  projection_sha256: string;
  generated_at: string;
}

export interface AssessmentPlanView {
  schema_version: string;
  plan: AssessmentPlanRecord;
  status: "empty" | "planned" | "running" | "paused" | "terminal";
  work_items: AssessmentWorkItemView[];
  active_run_count: number;
  projection_sha256: string;
  generated_at: string;
}

export interface AssessmentWorkItemCreateRequest {
  work_item_id?: string;
  plan_id?: string;
  title: string;
  objective?: string;
  assessment_focus?: AssessmentPerspectiveId[];
  coverage_blueprint_refs?: string[];
  origin?: WorkItemOrigin;
  agent_profile_id?: string;
  delivery_contract?: WorkSessionDeliveryContract | null;
  resource_scope_targets?: string[];
  max_steps?: number;
  metadata?: Record<string, unknown>;
}

export interface AssessmentPlanCreateRequest {
  plan_id?: string;
  title: string;
  objective?: string;
  assessment_focus?: AssessmentPerspectiveId[];
  coverage_blueprint_refs?: string[];
  default_delivery_contract?: WorkSessionDeliveryContract | null;
  metadata?: Record<string, unknown>;
}

export interface AssessmentWorkItemLaunchResponse {
  schema_version: string;
  work_item_id: string;
  work_session_id: string;
  run_id: string;
  operation_id: string;
  config_snapshot_id: string;
  capability_packs: string[];
  environment_profile: string;
  idempotent: boolean;
}

export type TriggerConditionKind = "manual" | "time" | "event";
export type TriggerDispatchStatus =
  | "queued"
  | "blocked"
  | "leased"
  | "running"
  | "succeeded"
  | "failed"
  | "cancelled"
  | "expired";

export interface ProductTriggerRuleDefinition {
  schema_version: string;
  rule_id: string;
  project_id: string;
  work_item_id: string;
  template_id: string;
  condition_kind: TriggerConditionKind;
  interval_seconds: number | null;
  event_type: string;
  cooldown_seconds: number;
  max_runs_per_day: number;
  max_total_runs: number;
  budget_tokens: number;
  requires_confirmation: boolean;
  stop_condition: string;
  enabled: boolean;
  metadata: Record<string, unknown>;
}

export interface ProductTriggerRuleView {
  schema_version: string;
  rule: ProductTriggerRuleDefinition;
  next_run_at: string | null;
  last_enqueued_at: string | null;
  run_count_total: number;
  run_count_today: number;
  archived_at: string | null;
  active_dispatch_count: number;
  queued_dispatch_count: number;
  revision: number;
  created_at: string;
  updated_at: string;
}

export interface ProductTriggerRuleCreateRequest {
  project_id: string;
  work_item_id?: string;
  template_id?: string;
  condition_kind?: TriggerConditionKind;
  interval_seconds?: number | null;
  event_type?: string;
  cooldown_seconds?: number;
  max_runs_per_day?: number;
  max_total_runs?: number;
  budget_tokens?: number;
  requires_confirmation?: boolean;
  stop_condition?: string;
  enabled?: boolean;
  metadata?: Record<string, unknown>;
}

export interface ProductTriggerRuleUpdateRequest {
  enabled?: boolean;
  condition_kind?: TriggerConditionKind;
  interval_seconds?: number | null;
  event_type?: string;
  cooldown_seconds?: number;
  max_runs_per_day?: number;
  max_total_runs?: number;
  budget_tokens?: number;
  requires_confirmation?: boolean;
  stop_condition?: string;
  metadata?: Record<string, unknown>;
  reason?: string;
}

export interface ProductTriggerDispatchRecord {
  schema_version: string;
  dispatch_id: string;
  rule_id: string;
  project_id: string;
  work_item_id: string;
  template_id: string;
  intent: TriggerConditionKind;
  reason: string;
  idempotency_key: string;
  status: TriggerDispatchStatus;
  blocked_scope: string;
  error_code: string;
  error_message: string;
  scheduled_for: string;
  queued_at: string;
  not_before: string;
  lease_owner: string;
  lease_expires_at: string | null;
  attempt_count: number;
  run_id: string;
  work_session_id: string;
  config_snapshot_id: string;
  operation_id: string;
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  revision: number;
}

export interface ProductTriggerAuditEvent {
  schema_version: string;
  event_id: string;
  rule_id: string;
  dispatch_id: string;
  project_id: string;
  event_type: string;
  actor_id: string;
  summary: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface ProductTriggerDispatchView {
  schema_version: string;
  dispatch: ProductTriggerDispatchRecord;
  audit: ProductTriggerAuditEvent[];
}

export interface ProductTriggerDispatchBatchView {
  schema_version: string;
  generated_at: string;
  reconciled: number;
  processed: number;
  launched: number;
  blocked: number;
  dispatches: ProductTriggerDispatchView[];
}

export type PlanProposalIntent = "save_work_item" | "create_plan";
export type PlanProposalStatus = "pending_confirmation" | "accepted" | "rejected" | "expired";

export interface AssessmentPlanProposalRecord {
  schema_version: string;
  proposal_id: string;
  project_id: string;
  work_session_id: string;
  run_id: string;
  action_id: string;
  observation_id: string;
  proposal_sha256: string;
  intent: PlanProposalIntent;
  target_plan_id: string;
  title: string;
  objective: string;
  assessment_focus: AssessmentPerspectiveId[];
  template_id: string;
  coverage_blueprint_refs: string[];
  agent_profile_id: string;
  delivery_contract: WorkSessionDeliveryContract | null;
  resource_scope_targets: string[];
  metadata: Record<string, unknown>;
  status: PlanProposalStatus;
  created_at: string;
  expires_at: string;
  decided_at: string | null;
  decided_by: string;
  created_object_kind: string;
  created_object_id: string;
  rejection_reason: string;
}

export interface AssessmentPlanProposalView {
  schema_version: string;
  proposal: AssessmentPlanProposalRecord;
  current_availability: "ready" | "blocked";
  requirements: string[];
  blocked_reason_key: string;
  target_exists: boolean;
  generated_at: string;
}

export interface AssessmentPlanProposalAcceptance {
  schema_version: string;
  proposal: AssessmentPlanProposalView;
  created_object_kind: "assessment_plan" | "work_item";
  created_object_id: string;
  plan: AssessmentPlanView | null;
  work_item: AssessmentWorkItemView | null;
}

export interface ProjectOverviewView {
  schema_version: string;
  project_id: string;
  title: string;
  config_snapshot_id: string;
  config_version: number;
  assessment_focus: AssessmentPerspectiveId[];
  perspectives: AssessmentPerspectiveSummary[];
  coverage_summary: AssessmentCoverageSummary;
  suggested_actions: AssessmentSuggestedAction[];
  active_plan_count: number;
  active_plans: AssessmentPlanView[];
  work_items: AssessmentWorkItemView[];
  active_run_count: number;
  projection_sha256: string;
  generated_at: string;
}

export interface AssessmentAdmissionPolicy {
  schema_version: string;
  project_id: string;
  limits: {
    max_active_runs_global: number;
    max_active_runs_per_project: number;
    max_active_runs_per_session: number;
  };
  active_global: number;
  active_project: number;
  active_session: number;
  can_start: boolean;
  blocked_scope: string;
  active_runs: Array<{
    run_id: string;
    project_id: string;
    work_session_id: string;
    environment_profile: string;
    status: string;
    cpu_cores: number;
    memory_mb: number;
    workspace_mb: number;
  }>;
  resource_mode: "resource_aware" | "count_bounded" | "unavailable";
  environment_profile: string;
  resources: {
    source: string;
    available: boolean;
    cpu_cores: number;
    load_average_1m: number;
    memory_total_mb: number;
    memory_available_mb: number;
    disk_total_mb: number;
    disk_free_mb: number;
  };
  reserved: {
    cpu_cores: number;
    memory_mb: number;
    workspace_mb: number;
  };
  next_run_budget: {
    cpu_cores: number;
    memory_mb: number;
    workspace_mb: number;
  };
  remaining_resources: {
    cpu_cores: number;
    memory_mb: number;
    workspace_mb: number;
  };
  remaining_run_slots: number;
}

export interface SustainedOperationWaitView {
  kind: "" | "timer" | "signal";
  reason: string;
  signal: string;
  next_wakeup_at: string | null;
}

export interface SustainedOperationRunView {
  sequence: number;
  run_id: string;
  status: string;
  terminal_reason: string;
  step_count: number;
  resume_attempts: number;
  updated_at: string;
  cleanup_pending: boolean;
  cleanup_unverified: boolean;
}

export interface SustainedOperationPolicyView {
  max_runs: number;
  max_total_steps: number;
  max_duration_seconds: number;
  max_resume_attempts: number;
  retry_backoff_seconds: number;
  auto_resume_reasons: string[];
  continue_after_statuses: string[];
  continue_after_reasons: string[];
}

export interface SustainedOperationBudgetView {
  runs_started: number;
  max_runs: number;
  remaining_runs: number;
  total_steps: number;
  max_total_steps: number;
  remaining_steps: number;
  elapsed_seconds: number;
  max_duration_seconds: number;
  remaining_seconds: number;
}

export interface SustainedOperationCleanupView {
  pending_run_ids: string[];
  unverified_run_ids: string[];
  clear: boolean;
}

export interface SustainedOperationView {
  schema_version: string;
  operation_id: string;
  project_id: string;
  work_session_id: string;
  objective: string;
  status: "active" | "waiting" | "paused" | "succeeded" | "partial" | "failed" | "cancelled";
  task_type: string;
  target_context: string;
  continuity_mode: string;
  preset_id: string;
  agent_role: string;
  environment_profile: string;
  current_run_id: string;
  current_run_status: string;
  current_run_terminal_reason: string;
  runs_started: number;
  active_run_count: number;
  wait: SustainedOperationWaitView;
  policy: SustainedOperationPolicyView;
  budget: SustainedOperationBudgetView;
  cleanup: SustainedOperationCleanupView;
  runs: SustainedOperationRunView[];
  runs_truncated: boolean;
  can_pause: boolean;
  can_resume: boolean;
  can_cancel: boolean;
  can_signal: boolean;
  version: number;
  created_at: string;
  updated_at: string;
  last_activity_at: string;
  generated_at: string;
}

export interface SustainedOperationListView {
  schema_version: string;
  project_id: string;
  include_terminal: boolean;
  operations: SustainedOperationView[];
  total: number;
  generated_at: string;
}

export interface ProjectRelationRecord {
  schema_version: string;
  relation_key: string;
  relation_type: string;
  source_asset_key: string;
  source_type: string;
  source_value: string;
  target_asset_key: string;
  target_type: string;
  target_value: string;
  attributes: Record<string, unknown>;
  confidence: number | null;
  run_ids: string[];
  observation_ids: string[];
  evidence_ids: string[];
  capabilities: string[];
  result_kinds: string[];
  first_seen_at: string;
  last_seen_at: string;
  availability: string;
}

export interface ProjectRelationProjection {
  schema_version: string;
  project_id: string;
  relations: ProjectRelationRecord[];
  total: number;
  offset: number;
  limit: number;
  truncated: boolean;
  projection_sha256: string;
  generated_at: string;
}

export interface ReportBlockBase {
  block_id: string;
  order: number;
  availability: "available" | "missing" | "not_applicable";
  reason: string;
  title_key: string;
  title: string;
  summary: string;
  source_run_ids: string[];
  finding_ids: string[];
  claim_ids: string[];
  evidence_ids: string[];
  verdict_ids: string[];
  artifact_ids: string[];
  truncated: boolean;
}

export interface ProofClaimNode {
  claim_id: string;
  step: number;
  summary: string;
  evidence_ids: string[];
}

export interface ProofEvidenceNode {
  evidence_id: string;
  observation_id: string;
  kind: string;
  summary: string;
  action_summary?: string;
  target: string;
  artifact_id: string;
  observed_at: string | null;
}

export interface ProofObservationNode {
  observation_id: string;
  sequence: number;
  kind: string;
  status: string;
  summary: string;
  target: string;
  trust_level: string;
  occurred_at: string | null;
}

export interface ProofArtifactNode {
  artifact_id: string;
  media_type: string;
  size: number;
  sha256: string;
  summary: string;
  download_uri: string;
}

export interface ProofVerdictNode {
  verdict_id: string;
  claim_id: string;
  canonical_finding_id: string;
  status: "accepted" | "rejected" | "inconclusive" | "pending";
  reason: string;
  evidence_ids: string[];
  verifier_id: string;
  created_at: string | null;
}

export interface ProofChainView {
  schema_version: string;
  finding_id: string;
  finding_title: string;
  finding_summary: string;
  verified_result: string;
  verified_result_source: string;
  run_id: string;
  complete: boolean;
  accepted_verdict_count: number;
  missing_nodes: string[];
  missing_reasons: string[];
  claims: ProofClaimNode[];
  evidence: ProofEvidenceNode[];
  observations: ProofObservationNode[];
  artifacts: ProofArtifactNode[];
  verdicts: ProofVerdictNode[];
}

export interface ProjectScopeReportBlock extends ReportBlockBase {
  block_kind: "project_scope";
  project_title: string;
  allowed_roots: string[];
  roe_notes: string;
  risk_mode: string;
  config_snapshot_id: string;
}

export interface CoverageReportBlock extends ReportBlockBase {
  block_kind: "coverage";
  surfaces: string[];
  record_count: number;
  observed: number;
  observed_negative: number;
  unknown: number;
  blocked: number;
  unavailable: number;
  unclassified_observations: number;
}

export interface ConfirmedFindingsReportBlock extends ReportBlockBase {
  block_kind: "confirmed_findings";
  findings: ProductFinding[];
  proof_chains: ProofChainView[];
  delivery_outcomes: ProductDeliveryOutcome[];
}

export interface RunSummaryReportBlock extends ReportBlockBase {
  block_kind: "run_summary";
  objective: string;
  status: string;
  terminal_reason: string;
  task_type: string;
  agent_role: string;
  preset_id: string;
  target_context: string;
  continuity_mode: string;
  environment_profile: string;
  delivery_mode: string;
  adapter_id: string;
  model_identity: string;
  provider_identity: string;
  created_at: string | null;
  updated_at: string | null;
}

export interface ProofReportBlock extends ReportBlockBase {
  block_kind: "proof";
  proof_chains: ProofChainView[];
  claim_count: number;
  evidence_count: number;
  verdict_count: number;
  artifact_count: number;
}

export interface DeliveryReportBlock extends ReportBlockBase {
  block_kind: "delivery";
  contract: Record<string, unknown>;
  outcome: ProductDeliveryOutcome | null;
  evaluator_feedback: RuntimeV3EvaluatorFeedback[];
  authority: "official_evaluator" | "none";
}

export interface ReportLimitationItem {
  code: string;
  severity: "info" | "warning" | "error";
  run_id: string;
  detail: string;
}

export interface LimitationsReportBlock extends ReportBlockBase {
  block_kind: "limitations";
  items: ReportLimitationItem[];
}

export type ReportBlock =
  | ProjectScopeReportBlock
  | CoverageReportBlock
  | ConfirmedFindingsReportBlock
  | RunSummaryReportBlock
  | ProofReportBlock
  | DeliveryReportBlock
  | LimitationsReportBlock;

export interface ReportDocumentView {
  schema_version: string;
  language: "zh-CN" | "en-US";
  title: string;
  filename: string;
  archive_path: string;
  markdown: string;
  content_sha256: string;
}

export interface ProjectDossierView {
  schema_version: string;
  dossier_id: string;
  project_id: string;
  title: string;
  config_snapshot_id: string;
  config_version: number;
  scope_snapshot: ProductConfigSnapshot["scope_snapshot"];
  generated_at: string;
  status: "empty" | "partial" | "complete";
  confirmed_finding_record_ids: string[];
  run_report_ids: string[];
  source_run_ids: string[];
  missing_report_run_ids: string[];
  pending_delivery_run_ids: string[];
  observed_surface_count: number;
  confirmed_findings: ProductFinding[];
  proof_chains: ProofChainView[];
  reports: ProductReportSummary[];
  runs: ProductRunBrief[];
  delivery_outcomes: ProductDeliveryOutcome[];
  documents: ReportDocumentView[];
  blocks: ReportBlock[];
  projection_sha256: string;
}

export interface RunReportDetailView {
  schema_version: string;
  project_id: string;
  run_id: string;
  report_id: string;
  status: "not_started" | "pending" | "final" | "failed";
  generated_at: string;
  source_revision: number;
  source_sha256: string;
  content_sha256: string;
  projection_sha256: string;
  blocks: ReportBlock[];
  proof_chains: ProofChainView[];
  evidence: RuntimeV3Evidence[];
  claims: RuntimeV3Claim[];
  verdicts: RuntimeV3Verdict[];
  findings: RuntimeV3Finding[];
  artifacts: RuntimeV3Artifact[];
  observations: RuntimeV3Observation[];
  evaluator_feedback: RuntimeV3EvaluatorFeedback[];
  delivery_outcome: ProductDeliveryOutcome | null;
  canonical_markdown: string;
  documents: ReportDocumentView[];
}

export interface ReportExportView {
  schema_version: string;
  artifact_kind: "project_dossier" | "run_report";
  format: "markdown" | "json";
  filename: string;
  media_type: string;
  content: string;
  content_sha256: string;
  generated_at: string;
  source_projection_sha256: string;
}

export type ResourceCatalogKind = "mcp_connector" | "skill" | "knowledge_collection";
export type ResourceCatalogHealth = "available" | "degraded" | "pending_approval" | "disabled" | "blocked";
export type ProjectResourceMatrixCategoryId =
  | "capability_packs"
  | "environment_profiles"
  | "skills"
  | "mcp_connectors"
  | "knowledge_collections";

export interface ResourceCatalogItem {
  resource_kind: ResourceCatalogKind;
  resource_id: string;
  title: string;
  description: string;
  version: string;
  source: string;
  status: string;
  health: ResourceCatalogHealth;
  enabled: boolean;
  capability_summary: string;
  tags: string[];
  tools: string[];
  issue_codes: string[];
  project_ids: string[];
  project_usage_count: number;
  last_updated_at: string | null;
  metadata: Record<string, unknown>;
}

export interface ResourceCatalogMetrics {
  mcp_connectors: number;
  skills: number;
  knowledge_collections: number;
  healthy_items: number;
  attention_items: number;
  project_count: number;
}

export interface KnowledgeRetrievalSummary {
  strategy: "bm25" | "hybrid" | "unavailable";
  graph_expansion_enabled: boolean;
  default_requires_embeddings: boolean;
  semantic_provider_available: boolean;
  reranker_available: boolean;
  issue_codes: string[];
}

export interface UnifiedResourceCatalogView {
  schema_version: string;
  generated_at: string;
  metrics: ResourceCatalogMetrics;
  knowledge_retrieval: KnowledgeRetrievalSummary;
  mcp_connectors: ResourceCatalogItem[];
  skills: ResourceCatalogItem[];
  knowledge_collections: ResourceCatalogItem[];
  projection_sha256: string;
}

export interface ProjectResourceMatrixCategory {
  category: ProjectResourceMatrixCategoryId;
  mode: "all_installed" | "allowlist" | "none";
  selected_ids: string[];
  installed_ids: string[];
  effective_ids: string[];
  disabled_ids: string[];
  missing_ids: string[];
}

export interface ProjectResourceMatrixView {
  schema_version: string;
  project_id: string;
  project_title: string;
  config_snapshot_id: string;
  config_version: number;
  policy_sha256: string;
  generated_at: string;
  categories: ProjectResourceMatrixCategory[];
  read_only: boolean;
  edit_workspace: "projects";
  projection_sha256: string;
}
