export interface MCPConnectorValidationCheck {
  check_id: string;
  status: "ok" | "warn" | "blocked";
  summary: string;
  remediation: string;
  detail?: string;
}

export interface MCPConnectorCredentialRow {
  name: string;
  label: string;
  required: boolean;
  configured: boolean;
  purpose: string;
  source_url: string;
}

export interface MCPConnectorServiceRow {
  provider_id: string;
  label: string;
  purpose?: string;
  state: "ready" | "degraded" | "blocked" | "unverified" | "public";
  tool_count: number;
  missing_keys: string[];
  source_url: string;
  public?: boolean;
}

export interface MCPConnectorStatus {
  server_id: string;
  enabled: boolean;
  transport: "stdio" | "http" | string;
  command: string[];
  url?: string | null;
  risk_level: string;
  credential_env: string[];
  availability: "configured" | "invalid" | string;
  prompt_hint: string;
  notes: string;
  approval_status: "pending" | "approved" | "rejected";
  updated_at: string;
  updated_by: string;
  source: "runtime_config" | "runtime_defaults" | "generated_default";
  checks: MCPConnectorValidationCheck[];
  credentials?: MCPConnectorCredentialRow[];
  services?: MCPConnectorServiceRow[];
}

export interface MCPToolSchemaStatus {
  server_id: string;
  tool_name: string;
  title: string;
  description: string;
  input_schema: Record<string, unknown>;
  output_schema: Record<string, unknown>;
  annotations: Record<string, unknown>;
  notes: string;
  imported_at: string;
  imported_by: string;
  schema_hash: string;
  source: "runtime_config" | "runtime_defaults" | "generated_default";
  availability:
    | "cataloged"
    | "available_with_server"
    | "blocked_by_server"
    | "blocked_by_credentials";
  callable: boolean;
  credential_mode: "ready" | "degraded" | "blocked" | "public" | "unverified";
  credential_source: "declared" | "auto_detected" | "public" | "unclassified";
  credential_providers: string[];
  required_credentials: string[];
  optional_credentials: string[];
  missing_credentials: string[];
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

export interface MCPConnectorProbeResponse {
  schema_version: "netsec.mcp_connector_probe/2";
  server_id: string;
  transport: "stdio" | "http";
  status: "ok" | "blocked" | "failed";
  initialized: boolean;
  discover_tools: boolean;
  tool_count: number;
  persisted_tool_count: number;
  protocol_version_requested: string;
  protocol_version_accepted: string;
  server_info: Record<string, unknown>;
  discovered_tools: Array<{
    server_id: string;
    tool_name: string;
    title: string;
    description: string;
    input_schema: Record<string, unknown>;
    output_schema: Record<string, unknown>;
    schema_hash: string;
    import_status: string;
    checks: MCPConnectorValidationCheck[];
  }>;
  checks: MCPConnectorValidationCheck[];
  duration_ms: number;
  error: string;
  metrics: Record<string, string | number | boolean>;
  connector_config?: MCPConnectorConfigResponse | null;
}

export type PlatformToolLayer =
  | "agent_builtin"
  | "native_adapter"
  | "external_mcp"
  | "external_cli";

export interface PlatformToolInventoryItem {
  item_id: string;
  title: string;
  layer: PlatformToolLayer;
  source: string;
  category: string;
  binary: string;
  runtime_provider?: string | null;
  availability: string;
  enabled: boolean;
  registered: boolean;
  callable: boolean;
  visible_to_llm: boolean;
  resolved_path?: string | null;
  installation_origin?: string;
  installation_version?: string;
  installation_path?: string;
  installation_upstream?: string;
  managed_install?: boolean;
  tool_ids: string[];
  phases: string[];
  risk_level: string;
  notes: string;
  repair_hint?: string | null;
  external_mcp_server_id?: string | null;
  credential_mode?: string;
  credential_source?: string;
  credential_providers?: string[];
  required_credentials?: string[];
  optional_credentials?: string[];
  missing_credentials?: string[];
  dependencies?: Array<{
    provider: string;
    kind: "binary" | "python_module" | "remote_provider" | "handler";
    name: string;
    status: "available" | "unavailable" | "unverified";
    optional: boolean;
    detail: string;
    installation_origin?: string;
    installation_version?: string;
    installation_path?: string;
    installation_upstream?: string;
    managed_install?: boolean;
  }>;
}

export interface PlatformToolInstallation {
  tool: string;
  version: string;
  installation_origin: string;
  upstream: string;
  entrypoint: string;
  resolved_path: string;
  managed_root: string;
  managed: boolean;
  kind: string;
  environment_profiles: string[];
}

export interface PlatformToolInventoryResponse {
  schema_version: "netsec.platform_tool_inventory/2";
  registry_path: string;
  mcp_catalog_path: string;
  mcp_runtime_store_path: string;
  discovery_strategy: string;
  environment_profile?: string;
  items: PlatformToolInventoryItem[];
  installation_manifest?: {
    path: string;
    loaded: boolean;
    schema_version: string;
    count: number;
  };
  installations?: PlatformToolInstallation[];
  warnings: string[];
  metrics: Record<string, string | number | boolean>;
}
