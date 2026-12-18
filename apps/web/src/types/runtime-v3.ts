import type { RoleModelProviderStatus } from "./system";

export interface RuntimeV3RunSummary {
  run_id: string;
  task_id: string;
  engagement_id?: string;
  objective: string;
  task_type: string;
  agent_role?: string;
  agent_profile_id?: string;
  agent_profile_version?: string;
  scope_targets?: string[];
  resource_scope_targets?: string[];
  capability_packs?: string[];
  environment_id?: string;
  environment_kind?: string;
  adapter_id?: string;
  task_package?: string;
  status: "planned" | "running" | "paused" | "succeeded" | "partial" | "failed" | "cancelled";
  terminal_reason: string | null;
  turn_count: number;
  observation_count: number;
  evidence_count: number;
  provider_identity?: string;
  model_identity?: string;
  model_calls?: number;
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
  target: string;
  trust_level: string;
  occurred_at: string;
}

export interface RuntimeV3Evidence {
  evidence_id: string;
  observation_id: string;
  kind: string;
  summary: string;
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
  evidence_ids: string[];
  verdict_ids: string[];
  aliases: string[];
  provenance_ids: string[];
  created_at: string;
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
  sequence: number;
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

export interface RuntimeV3RunViewModel {
  summary: RuntimeV3RunSummary;
  timeline: RuntimeV3TimelineEvent[];
  actions: RuntimeV3Action[];
  observations: RuntimeV3Observation[];
  evidence: RuntimeV3Evidence[];
  claims: RuntimeV3Claim[];
  verdicts: RuntimeV3Verdict[];
  findings: RuntimeV3Finding[];
  artifacts: RuntimeV3Artifact[];
  approvals: RuntimeV3Approval[];
  evaluator_feedback: RuntimeV3EvaluatorFeedback[];
  report: RuntimeV3Report;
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

export interface RuntimeV3CatalogAdapter {
  adapter_id: string;
  version: string;
  task_type: string;
  objective: string;
  capability_packs: string[];
  has_evaluator: boolean;
}

export interface RuntimeV3CatalogResponse {
  schema_version: "netsec.runtime_v3_catalog/1";
  task_types: string[];
  roles: RuntimeV3CatalogRole[];
  capability_packs: RuntimeV3CatalogPack[];
  environments: RuntimeV3CatalogEnvironment[];
  adapters: RuntimeV3CatalogAdapter[];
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
