import type { ScopeQuotas, ScopeSnapshotSummary } from "./system";
import type { RuntimeV3RunSummary } from "./runtime-v3";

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
  quotas?: ScopeQuotas | null;
  roe_notes?: string;
  objectives?: string;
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
  metadata?: Record<string, unknown>;
}

export interface WorkSessionRunCreateRequest {
  project_id?: string;
  objective?: string;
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
  capabilities: string[];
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
  last_observed_at: string;
}

export interface ProductFinding {
  record_id: string;
  finding_id: string;
  run_id: string;
  title: string;
  summary: string;
  evidence_ids: string[];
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
