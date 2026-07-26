import type { Dispatch, SetStateAction } from "react";

import type {
  HealthStatus,
  KnowledgeCatalogEntry,
  KnowledgeIndexRunRecord,
  KnowledgeSearchHit,
  MCPConnectorConfigResponse,
  MCPConnectorProbeResponse,
  MCPConnectorStatus,
  MCPExternalToolCallResponse,
  ModelAgentRole,
  ModelProviderCapabilityCatalog,
  ModelProviderCheckResponse,
  ModelProviderStatus,
  ReadinessResponse,
  RoleModelProviderStatus,
  SystemStatus,
  ToolAvailability,
} from "../../types";

export type L10n = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
export type Translator = (key: string) => string;
export type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

export type ModelForm = {
  provider: string;
  backend: string;
  model: string;
  baseUrl: string;
  apiPath: string;
  authEnv: string;
  apiKey: string;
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
  allowedAgentRoles: string;
  phases: string;
  riskLevel: string;
  promptHint: string;
  notes: string;
  exposeToLlm: boolean;
  requireSchemaReview: boolean;
  schemaReviewStatus: string;
  approvedToolNames: string;
};

export type McpToolSchemaForm = {
  toolName: string;
  title: string;
  description: string;
  inputSchemaJson: string;
  outputSchemaJson: string;
  allowedAgentRoles: string;
  phases: string;
  riskLevel: string;
  reviewStatus: string;
  exposeToLlm: boolean;
  requiresHumanGate: boolean;
  requiresPolicyDecision: boolean;
  notes: string;
};

export type McpToolCallForm = {
  agentRole: string;
  currentPhase: string;
  argumentsJson: string;
  dryRun: boolean;
  confirmed: boolean;
  riskMode: string;
  timeoutSeconds: string;
  reason: string;
};

export type RuntimeFormWithRisk = {
  riskMode: string;
  [key: string]: unknown;
};

export type WorkspaceId =
  | "cockpit"
  | "runtime"
  | "assets"
  | "host"
  | "reports"
  | "knowledge"
  | "skills"
  | "settings"
  | "scope"
  | "validation";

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
  intakeForm: RuntimeFormWithRisk;
  setIntakeForm: Dispatch<SetStateAction<any>>;
  mcpConnectorConfig: MCPConnectorConfigResponse | null;
  mcpConnectors: MCPConnectorStatus[];
  selectedMcpConnectorId: string;
  setSelectedMcpConnectorId: Dispatch<SetStateAction<string>>;
  mcpConnectorForm: McpConnectorForm;
  setMcpConnectorForm: Dispatch<SetStateAction<McpConnectorForm>>;
  mcpProbeResult: MCPConnectorProbeResponse | null;
  mcpToolSchemaForm: McpToolSchemaForm;
  setMcpToolSchemaForm: Dispatch<SetStateAction<McpToolSchemaForm>>;
  mcpToolCallForm: McpToolCallForm;
  setMcpToolCallForm: Dispatch<SetStateAction<McpToolCallForm>>;
  mcpToolCallResult: MCPExternalToolCallResponse | null;
  mcpSchemaReviewStatuses: string[];
  knowledgeCatalog: KnowledgeCatalogEntry[];
  knowledgeHits: KnowledgeSearchHit[];
  knowledgeIndexRuns: KnowledgeIndexRunRecord[];
  passiveTools: ToolAvailability[];
  webTools: ToolAvailability[];
  readiness: ReadinessResponse | null;
  runAction: RunAction;
  refreshGlobal: () => Promise<unknown> | unknown;
  saveModelProvider: () => Promise<unknown> | unknown;
  checkModelProvider: (live: boolean) => Promise<unknown> | unknown;
  saveRoleModelProfile: () => Promise<unknown> | unknown;
  saveMcpConnector: () => Promise<unknown> | unknown;
  probeMcpConnector: () => Promise<unknown> | unknown;
  deleteMcpConnector: () => Promise<unknown> | unknown;
  importMcpToolSchema: () => Promise<unknown> | unknown;
  reviewMcpToolSchema: () => Promise<unknown> | unknown;
  callExternalMcpTool: () => Promise<MCPExternalToolCallResponse | unknown> | unknown;
  reindexKnowledge: () => Promise<unknown> | unknown;
  onOpenWorkspace: (workspace: WorkspaceId) => void;
};
