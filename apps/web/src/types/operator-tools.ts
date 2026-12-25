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

export type ExternalCliArgumentMode = "value" | "repeat" | "switch" | "json";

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

export interface ExternalCliTool {
  capability_id: string;
  pack_id: string;
  title: string;
  description: string;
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
}

export interface OperatorExternalCliToolProbeResponse {
  capability_id: string;
  environment_profile: string;
  executable: string;
  available: boolean;
  detail: string;
  exit_code: number | null;
}
