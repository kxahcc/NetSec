import type { Dispatch, SetStateAction } from "react";

import type { WorkspaceId } from "../../product/workspaces";
export type { WorkspaceId } from "../../product/workspaces";
import type {
  HealthStatus,
  KnowledgeCatalogEntry,
  KnowledgeIndexRunRecord,
  KnowledgeSearchHit,
  MCPConnectorConfigResponse,
  MCPConnectorProbeResponse,
  MCPConnectorStatus,
  MCPToolSchemaStatus,
  ModelAgentRole,
  ModelProviderCapabilityCatalog,
  ModelProviderCheckResponse,
  ModelProviderStatus,
  RoleModelProviderStatus,
  SystemStatus,
  ToolAvailability,
} from "../../types";

export type L10n = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
export type Translator = (key: string) => string;
export type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

export type ModelForm = {
  inheritDefault?: boolean;
  provider: string;
  backend: string;
  model: string;
  baseUrl: string;
  apiPath: string;
  authEnv: string;
  apiKey: string;
  globalUncachedTokenBudget: string;
  globalCostBudgetUsd: string;
};

export type RoleModelForm = {
  inheritDefault: boolean;
  provider: string;
  backend: string;
  model: string;
  baseUrl: string;
  apiPath: string;
  authEnv: string;
  apiKey: string;
  clearApiKey: boolean;
  temperature: string;
  maxContextTokens: string;
  maxOutputTokens: string;
  perRunTokenBudget: string;
  maxToolCalls: string;
  fallbackChainJson: string;
  notes: string;
};

export type McpConnectorForm = {
  serverId: string;
  enabled: boolean;
  transport: string;
  commandJson: string;
  url: string;
  riskLevel: string;
  promptHint: string;
  notes: string;
  approvalStatus: string;
};

export type RuntimeFormWithRisk = {
  riskMode: string;
  [key: string]: unknown;
};

export type SettingsPageProps = {
  L: L10n;
  t: Translator;
  locale: import("../../i18n").Locale;
  health: HealthStatus | null;
  systemStatus: SystemStatus | null;
  apiBase: string;
  apiBaseDraft: string;
  setApiBaseDraft: Dispatch<SetStateAction<string>>;
  saveApiBase: () => Promise<unknown> | unknown;
  modelProvider: ModelProviderStatus | null;
  modelProviderCapabilities: ModelProviderCapabilityCatalog | null;
  modelProviderCheck: ModelProviderCheckResponse | null;
  modelForm: ModelForm;
  setModelForm: Dispatch<SetStateAction<ModelForm>>;
  roleProfiles: RoleModelProviderStatus[];
  selectedModelRole: ModelAgentRole;
  setSelectedModelRole: Dispatch<SetStateAction<ModelAgentRole>>;
  selectedRoleProfile: RoleModelProviderStatus | null;
  roleModelForm: RoleModelForm;
  setRoleModelForm: Dispatch<SetStateAction<RoleModelForm>>;
  riskModes: string[];
  riskModeLabel: (mode?: string | null) => string;
  engagementForm: RuntimeFormWithRisk;
  setEngagementForm: Dispatch<SetStateAction<any>>;
  /** The engagement whose deployment readiness the settings page shows. */
  currentEngagementId: string;
  /** The last Kali service preflight result, and the action that runs it. */
  workerPoolServicePreflight: {
    overall_status?: string;
    ready_for_service_start?: boolean;
    ready_for_background_execution?: boolean;
    checks?: { check_id: string; status: string; summary: string; remediation: string }[];
  } | null;
  runWorkerPoolServicePreflight: () => Promise<void> | void;
  intakeForm: RuntimeFormWithRisk;
  setIntakeForm: Dispatch<SetStateAction<any>>;
  mcpConnectorConfig: MCPConnectorConfigResponse | null;
  mcpConnectors: MCPConnectorStatus[];
  selectedMcpConnectorId: string;
  setSelectedMcpConnectorId: Dispatch<SetStateAction<string>>;
  mcpConnectorForm: McpConnectorForm;
  setMcpConnectorForm: Dispatch<SetStateAction<McpConnectorForm>>;
  mcpProbeResult: MCPConnectorProbeResponse | null;
  mcpToolSchemas: MCPToolSchemaStatus[];
  selectedMcpToolName: string;
  setSelectedMcpToolName: Dispatch<SetStateAction<string>>;
  knowledgeCatalog: KnowledgeCatalogEntry[];
  knowledgeHits: KnowledgeSearchHit[];
  knowledgeIndexRuns: KnowledgeIndexRunRecord[];
  passiveTools: ToolAvailability[];
  webTools: ToolAvailability[];
  runAction: RunAction;
  refreshGlobal: () => Promise<unknown> | unknown;
  saveModelProvider: () => Promise<unknown> | unknown;
  checkModelProvider: (live: boolean) => Promise<unknown> | unknown;
  saveRoleModelProfile: () => Promise<unknown> | unknown;
  saveMcpConnector: (patch?: Partial<McpConnectorForm>) => Promise<unknown> | unknown;
  probeMcpConnector: () => Promise<unknown> | unknown;
  deleteMcpConnector: () => Promise<unknown> | unknown;
  reindexKnowledge: () => Promise<unknown> | unknown;
  onOpenWorkspace: (workspace: WorkspaceId) => void;
};
