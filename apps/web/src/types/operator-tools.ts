export type OperatorEnvironmentKind =
  | "local_vm"
  | "container"
  | "platform_sandbox"
  | "remote_mcp"
  | "hybrid";

export type OperatorRemoteAccess =
  | "local"
  | "ssh_remote_vm"
  | "container"
  | "platform_sandbox"
  | "remote_mcp"
  | string;

export interface OperatorEnvironmentProfile {
  profile_id: string;
  source: "committed" | "operator" | string;
  title: string;
  description: string;
  kind: OperatorEnvironmentKind;
  environment_id: string;
  workspace: string;
  network_policy: string;
  filesystem_policy: string;
  supports_shell: boolean;
  supports_browser: boolean;
  supports_binary_execution: boolean;
  supports_long_running_process: boolean;
  supports_persistent_workspace: boolean;
  allowed_packs: string[];
  available_providers: string[];
  limits: Record<string, unknown>;
  remote_access: OperatorRemoteAccess;
}

export interface OperatorEnvironmentProfilesResponse {
  schema_version: "netsec.operator_environment_profiles/1";
  profiles_path: string;
  profiles: OperatorEnvironmentProfile[];
  capability_pack_ids: string[];
}

export type OperatorEnvironmentReadinessStatus =
  | "ready"
  | "unverified"
  | "degraded"
  | "blocked";

export interface OperatorEnvironmentReadinessCheck {
  check_id: string;
  category: "process" | "browser" | "remote_python";
  provider: string;
  status: "available" | "unverified" | "unavailable" | "disabled";
  required: boolean;
  detail: string;
  repair_hint: string;
}

export interface OperatorEnvironmentCapabilityIssue {
  capability_id: string;
  status: "unavailable" | "unverified";
  provider: string;
  reason: string;
}

export interface OperatorEnvironmentReadinessResponse {
  schema_version: "netsec.operator_environment_readiness/1";
  profile_id: string;
  environment_id: string;
  kind: OperatorEnvironmentKind;
  remote_access: OperatorRemoteAccess;
  status: OperatorEnvironmentReadinessStatus;
  checked_at: string;
  probe: boolean;
  checks: OperatorEnvironmentReadinessCheck[];
  capability_counts: Record<string, number>;
  capability_issues: OperatorEnvironmentCapabilityIssue[];
  warnings: string[];
}

export interface OperatorEnvironmentProfilePayload {
  title: string;
  description: string;
  kind: OperatorEnvironmentKind;
  environment_id: string;
  workspace: string;
  network_policy: string;
  filesystem_policy: string;
  supports_shell: boolean;
  supports_browser: boolean;
  supports_binary_execution: boolean;
  supports_long_running_process: boolean;
  supports_persistent_workspace: boolean;
  allowed_packs: string[];
  available_providers: string[];
  limits: Record<string, unknown>;
}

export type ExternalCliArgumentType =
  | "string"
  | "integer"
  | "number"
  | "boolean"
  | "array"
  | "object";

export type ExternalCliArgumentMode = "value" | "repeat" | "switch" | "json" | "positional";
export type ExternalCliInvocationMode = "typed" | "argv";

export interface ExternalCliArgument {
  name: string;
  flag: string;
  type: ExternalCliArgumentType;
  mode: ExternalCliArgumentMode;
  required: boolean;
  description: string;
  enum: Array<string | number | boolean>;
  items_type: ExternalCliArgumentType;
  minimum: number | null;
  maximum: number | null;
}

export interface ExternalCliAssetProjection {
  items_path: string;
  asset_type: string;
  asset_type_path: string;
  value_path: string;
  attributes_path: string;
  confidence_path: string;
}

export interface ExternalCliCoverageProjection {
  items_path: string;
  surface: string;
  surface_path: string;
  subject_path: string;
  state: string;
  state_path: string;
  summary_path: string;
  details_path: string;
}

export interface ExternalCliSignalProjection {
  items_path: string;
  signal_type: string;
  signal_type_path: string;
  summary_path: string;
  details_path: string;
  confidence_path: string;
}

export interface ExternalCliRelationProjection {
  items_path: string;
  relation_type: string;
  relation_type_path: string;
  source_type: string;
  source_type_path: string;
  source_value_path: string;
  target_type: string;
  target_type_path: string;
  target_value_path: string;
  attributes_path: string;
  confidence_path: string;
}

export interface ExternalCliResultProjection {
  root_path: string;
  assets: ExternalCliAssetProjection;
  coverage: ExternalCliCoverageProjection;
  signals: ExternalCliSignalProjection;
  relations: ExternalCliRelationProjection;
}

export interface ExternalCliTool {
  capability_id: string;
  pack_id: string;
  title: string;
  description: string;
  invocation_mode: ExternalCliInvocationMode;
  read_only_reviewed: boolean;
  command: string[];
  arguments: ExternalCliArgument[];
  domains: string[];
  effect_class: "read_only" | "mutating" | "external_side_effect";
  scope_type: "network" | "workspace" | "resource" | "none";
  requires_scope: boolean;
  target_argument: string;
  risk: "low" | "medium" | "high" | "critical";
  timeout_seconds: number;
  output_mode: "text" | "json";
  result_projection: ExternalCliResultProjection | null;
  working_directory: string;
  enabled: boolean;
}

export interface OperatorExternalCliToolView {
  tool: ExternalCliTool;
  source: "committed" | "operator" | string;
}

export interface OperatorExternalCliToolsResponse {
  schema_version: "netsec.operator_external_cli_tools/1";
  config_path: string;
  committed_path: string;
  tools: OperatorExternalCliToolView[];
  imported_count?: number;
  created_count?: number;
  replaced_count?: number;
  removed_count?: number;
}

export interface OperatorExternalCliToolProbeResponse {
  capability_id: string;
  environment_profile: string;
  executable: string;
  available: boolean;
  detail: string;
  exit_code: number | null;
}

export interface OperatorEnvironmentExecutableCandidate {
  executable: string;
  registered_capability_ids: string[];
}

export interface OperatorEnvironmentExecutablesResponse {
  schema_version: "netsec.operator_environment_executables/1";
  environment_profile: string;
  executable_count: number;
  candidates: OperatorEnvironmentExecutableCandidate[];
  truncated: boolean;
  warnings: string[];
}
