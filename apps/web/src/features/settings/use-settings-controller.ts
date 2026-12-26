import { useEffect, useState, type SetStateAction } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";

import { api, getApiBase, setApiBase as persistApiBase } from "../../api";
import { useI18n } from "../../i18n";
import { netsecQueryKeys } from "../../product/query-keys";
import type { WorkspaceId } from "../../product/workspaces";
import type {
  HealthStatus,
  KnowledgeCatalogEntry,
  KnowledgeIndexRunListResponse,
  KnowledgeIndexRunRecord,
  MCPConnectorConfigResponse,
  MCPConnectorProbeResponse,
  ModelProviderCapabilityCatalog,
  ModelProviderCheckResponse,
  ModelProviderRoute,
  ModelProviderStatus,
  ModelProviderStatusResponse,
  RoleModelProviderStatus,
  RuntimeV3ModelRoleCatalogResponse,
  SystemStatus,
} from "../../types";
import type {
  McpConnectorForm,
  ModelForm,
  RoleModelForm,
  RunAction,
  SettingsPageProps,
} from "./settings-types";


function blankToNull(value: string): string | null {
  const trimmed = value.trim();
  return trimmed || null;
}


function optionalInt(value: string): number | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(parsed) || String(parsed) !== trimmed) {
    throw new Error(`Expected an integer value, got ${trimmed}.`);
  }
  return parsed;
}


function optionalFloat(value: string): number | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed)) {
    throw new Error(`Expected a numeric value, got ${trimmed}.`);
  }
  return parsed;
}


function parseFallbackRoutes(value: string): ModelProviderRoute[] {
  const raw = value.trim();
  if (!raw) return [];
  const parsed: unknown = JSON.parse(raw);
  if (!Array.isArray(parsed)) {
    throw new Error("Fallback chain must be a JSON array.");
  }
  return parsed as ModelProviderRoute[];
}


function buildMcpConnectorUpdateRequest(form: McpConnectorForm) {
  const command = form.commandJson.trim() ? JSON.parse(form.commandJson) : [];
  if (!Array.isArray(command)) {
    throw new Error("MCP command must be a JSON array.");
  }
  const transport = form.transport === "http" ? "http" : "stdio";
  const approval = ["pending", "approved", "rejected"].includes(form.approvalStatus)
    ? form.approvalStatus
    : "pending";
  return {
    enabled: form.enabled,
    transport,
    command: transport === "stdio" ? command.map(String) : [],
    url: transport === "http" ? blankToNull(form.url) : null,
    risk_level: form.riskLevel === "high" || form.riskLevel === "medium"
      ? form.riskLevel
      : "low",
    credential_env: form.credentialEnv || [],
    prompt_hint: form.promptHint,
    notes: form.notes,
    approval_status: approval,
    actor_id: "operator",
    reason: "operator updated external MCP connector from Web console",
  };
}


const emptyMcpForm: McpConnectorForm = {
  serverId: "",
  enabled: false,
  transport: "stdio",
  commandJson: "[]",
  url: "",
  riskLevel: "low",
  credentialEnv: [],
  promptHint: "",
  notes: "",
  approvalStatus: "pending",
};


export function useSettingsController({
  runAction,
  onOpenWorkspace,
}: {
  runAction: RunAction;
  onOpenWorkspace: (workspace: WorkspaceId) => void;
}): SettingsPageProps {
  const { L, t, locale } = useI18n();
  const queryClient = useQueryClient();
  const global = netsecQueryKeys.global;
  const [apiBase, setApiBaseState] = useState(() => getApiBase());
  const [apiBaseDraft, setApiBaseDraft] = useState(() => getApiBase());
  const [modelProvider, setModelProvider] = useState<ModelProviderStatus | null>(null);
  const [roleProfiles, setRoleProfiles] = useState<RoleModelProviderStatus[]>([]);
  const [runtimeV3ModelRoles, setRuntimeV3ModelRoles] = useState<RuntimeV3ModelRoleCatalogResponse["roles"]>([]);
  const [modelProviderCapabilities, setModelProviderCapabilities] = useState<ModelProviderCapabilityCatalog | null>(null);
  const [modelProviderCheck, setModelProviderCheck] = useState<ModelProviderCheckResponse | null>(null);
  const [selectedModelRole, setSelectedModelRole] = useState("main_agent");
  const [mcpConnectorConfig, setMcpConnectorConfig] = useState<MCPConnectorConfigResponse | null>(null);
  const [selectedMcpConnectorId, setSelectedMcpConnectorId] = useState("");
  const [selectedMcpToolName, setSelectedMcpToolName] = useState("");
  const [mcpProbeResult, setMcpProbeResult] = useState<MCPConnectorProbeResponse | null>(null);
  const [knowledgeCatalog, setKnowledgeCatalog] = useState<KnowledgeCatalogEntry[]>([]);
  const [knowledgeIndexRuns, setKnowledgeIndexRuns] = useState<KnowledgeIndexRunRecord[]>([]);
  const [modelForm, setModelForm] = useState<ModelForm>({
    provider: "deepseek_official",
    backend: "auto",
    model: "deepseek-flash",
    baseUrl: "",
    apiPath: "",
    authEnv: "DEEPSEEK_API_KEY",
    apiKey: "",
    globalUncachedTokenBudget: "1000000",
    globalCostBudgetUsd: "",
    globalToolCallBudget: "2000",
  });
  const [roleModelForm, setRoleModelForm] = useState<RoleModelForm>({
    inheritDefault: true,
    provider: "",
    backend: "",
    model: "",
    baseUrl: "",
    apiPath: "",
    authEnv: "",
    apiKey: "",
    clearApiKey: false,
    temperature: "",
    maxContextTokens: "",
    maxOutputTokens: "",
    reasoningEffort: "",
    perRunTokenBudget: "",
    maxToolCalls: "",
    fallbackChainJson: "[]",
    notes: "",
  });
  const [mcpConnectorForm, setMcpConnectorForm] = useState<McpConnectorForm>(emptyMcpForm);

  const healthQuery = useQuery({
    queryKey: global.health,
    queryFn: () => api.health() as Promise<HealthStatus>,
  });
  const systemStatusQuery = useQuery({
    queryKey: global.systemStatus,
    queryFn: () => api.systemStatus() as Promise<SystemStatus>,
    refetchInterval: 60_000,
  });
  const modelProviderQuery = useQuery({
    queryKey: global.modelProvider,
    queryFn: () => api.modelProvider() as Promise<ModelProviderStatusResponse>,
    refetchInterval: 60_000,
  });
  const capabilitiesQuery = useQuery({
    queryKey: global.modelCapabilities,
    queryFn: () => api.modelProviderCapabilities() as Promise<ModelProviderCapabilityCatalog>,
  });
  const v3RolesQuery = useQuery({
    queryKey: global.runtimeV3ModelRoles,
    queryFn: () => api.runtimeV3ModelRoles() as Promise<RuntimeV3ModelRoleCatalogResponse>,
  });
  const mcpConnectorsQuery = useQuery({
    queryKey: global.mcpConnectors,
    queryFn: () => api.mcpConnectors() as Promise<MCPConnectorConfigResponse>,
    refetchInterval: 60_000,
  });
  const knowledgeCatalogQuery = useQuery({
    queryKey: global.knowledgeCatalog,
    queryFn: () => api.knowledgeCatalog() as Promise<{ entries: KnowledgeCatalogEntry[] }>,
    refetchInterval: 30_000,
  });
  const knowledgeIndexRunsQuery = useQuery({
    queryKey: global.knowledgeIndexRuns,
    queryFn: () => api.knowledgeIndexRuns({ limit: 50 }) as Promise<KnowledgeIndexRunListResponse>,
    refetchInterval: 15_000,
  });

  useEffect(() => {
    if (modelProviderQuery.data?.model_provider) {
      setModelProvider(modelProviderQuery.data.model_provider);
    }
  }, [modelProviderQuery.data]);
  useEffect(() => {
    if (v3RolesQuery.data) {
      setRuntimeV3ModelRoles(v3RolesQuery.data.roles || []);
      setRoleProfiles(v3RolesQuery.data.role_profiles || []);
    }
  }, [v3RolesQuery.data]);
  useEffect(() => {
    if (capabilitiesQuery.data) setModelProviderCapabilities(capabilitiesQuery.data);
  }, [capabilitiesQuery.data]);
  useEffect(() => {
    if (mcpConnectorsQuery.data) setMcpConnectorConfig(mcpConnectorsQuery.data);
  }, [mcpConnectorsQuery.data]);
  useEffect(() => {
    if (knowledgeCatalogQuery.data?.entries) {
      setKnowledgeCatalog(knowledgeCatalogQuery.data.entries);
    }
  }, [knowledgeCatalogQuery.data]);
  useEffect(() => {
    if (knowledgeIndexRunsQuery.data?.index_runs) {
      setKnowledgeIndexRuns(knowledgeIndexRunsQuery.data.index_runs);
    }
  }, [knowledgeIndexRunsQuery.data]);
  useEffect(() => {
    if (!modelProvider) return;
    setModelForm((current) => ({
      ...current,
      provider: modelProvider.provider || current.provider,
      backend: modelProvider.backend || current.backend,
      model: modelProvider.model || current.model,
      baseUrl: modelProvider.base_url || "",
      apiPath: modelProvider.api_path || "",
      authEnv: modelProvider.auth_env || current.authEnv,
      globalUncachedTokenBudget:
        modelProvider.global_uncached_token_budget === undefined
          ? current.globalUncachedTokenBudget
          : String(modelProvider.global_uncached_token_budget),
      globalCostBudgetUsd:
        modelProvider.global_cost_budget_usd === undefined
          ? current.globalCostBudgetUsd
          : String(modelProvider.global_cost_budget_usd),
      globalToolCallBudget:
        modelProvider.global_tool_call_budget === undefined
          ? current.globalToolCallBudget
          : String(modelProvider.global_tool_call_budget),
    }));
  }, [modelProvider]);
  useEffect(() => {
    if (runtimeV3ModelRoles.length && !runtimeV3ModelRoles.some((role) => role.role === selectedModelRole)) {
      setSelectedModelRole(runtimeV3ModelRoles[0].role);
    }
  }, [runtimeV3ModelRoles, selectedModelRole]);
  const selectedRoleProfile = roleProfiles.find((profile) => profile.role === selectedModelRole) || null;
  useEffect(() => {
    if (!selectedRoleProfile) return;
    setRoleModelForm({
      inheritDefault: selectedRoleProfile.inherit_default,
      provider: selectedRoleProfile.profile_provider || "",
      backend: selectedRoleProfile.profile_backend || "",
      model: selectedRoleProfile.profile_model || "",
      baseUrl: selectedRoleProfile.profile_base_url || "",
      apiPath: selectedRoleProfile.profile_api_path || "",
      authEnv: selectedRoleProfile.profile_auth_env || "",
      apiKey: "",
      clearApiKey: false,
      temperature: selectedRoleProfile.temperature === null ? "" : String(selectedRoleProfile.temperature),
      maxContextTokens: selectedRoleProfile.max_context_tokens === null ? "" : String(selectedRoleProfile.max_context_tokens),
      maxOutputTokens: selectedRoleProfile.max_output_tokens === null ? "" : String(selectedRoleProfile.max_output_tokens),
      reasoningEffort: selectedRoleProfile.reasoning_effort || "",
      perRunTokenBudget: selectedRoleProfile.per_run_token_budget === null ? "" : String(selectedRoleProfile.per_run_token_budget),
      maxToolCalls: selectedRoleProfile.max_tool_calls === null ? "" : String(selectedRoleProfile.max_tool_calls),
      fallbackChainJson: JSON.stringify(selectedRoleProfile.fallback_routes || [], null, 2),
      notes: selectedRoleProfile.notes || "",
    });
  }, [selectedRoleProfile]);
  const mcpConnectors = mcpConnectorConfig?.connectors || [];
  const mcpToolSchemas = mcpConnectorConfig?.tool_schemas || [];
  useEffect(() => {
    if (!mcpConnectors.length) {
      setSelectedMcpConnectorId("");
      return;
    }
    setSelectedMcpConnectorId((current) =>
      current && mcpConnectors.some((connector) => connector.server_id === current)
        ? current
        : mcpConnectors[0].server_id,
    );
  }, [mcpConnectors]);
  const selectedMcpConnector = mcpConnectors.find((connector) => connector.server_id === selectedMcpConnectorId) || null;
  useEffect(() => {
    if (!selectedMcpConnector) return;
    setMcpConnectorForm({
      serverId: selectedMcpConnector.server_id,
      enabled: selectedMcpConnector.enabled,
      transport: selectedMcpConnector.transport,
      commandJson: JSON.stringify(selectedMcpConnector.command || [], null, 2),
      url: selectedMcpConnector.url || "",
      riskLevel: selectedMcpConnector.risk_level,
      credentialEnv: selectedMcpConnector.credential_env || [],
      promptHint: selectedMcpConnector.prompt_hint || "",
      notes: selectedMcpConnector.notes || "",
      approvalStatus: selectedMcpConnector.approval_status,
    });
  }, [selectedMcpConnector]);

  const refreshGlobal = async () => {
    await queryClient.invalidateQueries({ queryKey: global.root });
  };

  const saveApiBase = async () => {
    const next = persistApiBase(apiBaseDraft);
    setApiBaseState(next);
    await queryClient.invalidateQueries();
  };

  const saveModelProvider = async () => {
    const payload = (await api.updateModelProvider({
      provider: modelForm.provider,
      backend: modelForm.backend,
      model: modelForm.model,
      base_url: modelForm.baseUrl || null,
      api_path: modelForm.apiPath || null,
      auth_env: modelForm.authEnv || null,
      api_key: modelForm.apiKey || null,
      inherit_default: modelForm.inheritDefault === false ? false : true,
      global_uncached_token_budget: optionalInt(modelForm.globalUncachedTokenBudget),
      global_cost_budget_usd: optionalFloat(modelForm.globalCostBudgetUsd),
      global_tool_call_budget: optionalInt(modelForm.globalToolCallBudget),
      actor_id: "operator",
    })) as ModelProviderStatusResponse;
    setModelProvider(payload.model_provider);
    setModelForm((current) => ({ ...current, apiKey: "" }));
    await queryClient.invalidateQueries({ queryKey: global.modelProvider });
    await queryClient.invalidateQueries({ queryKey: global.runtimeV3ModelRoles });
    await queryClient.invalidateQueries({ queryKey: global.modelCapabilities });
  };

  const checkModelProvider = async (liveProbe = false) => {
    const payload = (await api.checkModelProvider({
      role: selectedModelRole,
      live_probe: liveProbe,
      include_tools: true,
      actor_id: "operator",
    })) as ModelProviderCheckResponse;
    setModelProviderCheck(payload);
    await queryClient.invalidateQueries({ queryKey: global.modelCapabilities });
  };

  const saveRoleModelProfile = async () => {
    const fallbackChain = parseFallbackRoutes(roleModelForm.fallbackChainJson);
    const payload = (await api.updateModelRoleProfile(selectedModelRole, {
      inherit_default: roleModelForm.inheritDefault,
      provider: blankToNull(roleModelForm.provider),
      backend: blankToNull(roleModelForm.backend),
      model: blankToNull(roleModelForm.model),
      base_url: blankToNull(roleModelForm.baseUrl),
      api_path: blankToNull(roleModelForm.apiPath),
      auth_env: blankToNull(roleModelForm.authEnv),
      temperature: optionalFloat(roleModelForm.temperature),
      max_context_tokens: optionalInt(roleModelForm.maxContextTokens),
      max_output_tokens: optionalInt(roleModelForm.maxOutputTokens),
      reasoning_effort: blankToNull(roleModelForm.reasoningEffort),
      per_run_token_budget: optionalInt(roleModelForm.perRunTokenBudget),
      max_tool_calls: optionalInt(roleModelForm.maxToolCalls),
      fallback_chain: fallbackChain,
      notes: roleModelForm.notes,
      api_key: roleModelForm.apiKey || null,
      clear_api_key: roleModelForm.clearApiKey,
      actor_id: "operator",
    })) as { model_provider: ModelProviderStatus; role_profiles: RoleModelProviderStatus[] };
    if (payload.model_provider) setModelProvider(payload.model_provider);
    if (payload.role_profiles) setRoleProfiles(payload.role_profiles);
    setRoleModelForm((current) => ({ ...current, apiKey: "", clearApiKey: false }));
    await queryClient.invalidateQueries({ queryKey: global.modelProvider });
    await queryClient.invalidateQueries({ queryKey: global.runtimeV3ModelRoles });
    await queryClient.invalidateQueries({ queryKey: global.modelCapabilities });
  };

  const saveMcpConnector = async (formPatch: Partial<McpConnectorForm> = {}) => {
    const nextForm = { ...mcpConnectorForm, ...formPatch };
    const serverId = nextForm.serverId.trim();
    if (!serverId) throw new Error("MCP connector id is required.");
    const payload = (await api.updateMcpConnector(
      serverId,
      buildMcpConnectorUpdateRequest(nextForm),
    )) as { connector?: { server_id?: string } };
    setSelectedMcpConnectorId(payload.connector?.server_id || serverId);
    await queryClient.invalidateQueries({ queryKey: global.mcpConnectors });
    await queryClient.invalidateQueries({ queryKey: global.toolInventory });
  };

  const deleteMcpConnector = async () => {
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    if (!serverId) throw new Error("Select an MCP connector first.");
    await api.deleteMcpConnector(serverId);
    setSelectedMcpConnectorId("");
    await queryClient.invalidateQueries({ queryKey: global.mcpConnectors });
    await queryClient.invalidateQueries({ queryKey: global.toolInventory });
  };

  const probeMcpConnector = async () => {
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    if (!serverId) throw new Error("Save or select an MCP connector first.");
    const payload = (await api.probeMcpConnector(serverId, {
      actor_id: "operator",
      timeout_seconds: 10,
      discover_tools: true,
      persist_discovered_tools: true,
      protocol_version: "2025-11-25",
      reason: "operator probed external MCP server and refreshed its tool catalog",
    })) as MCPConnectorProbeResponse;
    setMcpProbeResult(payload);
    if (payload.connector_config) setMcpConnectorConfig(payload.connector_config);
    await queryClient.invalidateQueries({ queryKey: global.mcpConnectors });
    await queryClient.invalidateQueries({ queryKey: global.toolInventory });
  };

  const reindexKnowledge = async () => {
    await api.scheduleReindexKnowledge({
      actor_id: "operator",
      reason: "Operator requested Knowledge reindex from Settings.",
    });
    await queryClient.invalidateQueries({ queryKey: global.knowledgeCatalog });
    await queryClient.invalidateQueries({ queryKey: global.knowledgeIndexRuns });
  };

  return {
    L,
    t,
    locale,
    health: healthQuery.data ?? null,
    systemStatus: systemStatusQuery.data ?? null,
    apiBase,
    apiBaseDraft,
    setApiBaseDraft,
    saveApiBase,
    modelProvider,
    modelProviderCapabilities,
    modelProviderCheck,
    modelForm,
    setModelForm,
    roleProfiles,
    runtimeV3ModelRoles,
    selectedModelRole,
    setSelectedModelRole,
    selectedRoleProfile,
    roleModelForm,
    setRoleModelForm,
    mcpConnectorConfig,
    mcpConnectors,
    selectedMcpConnectorId,
    setSelectedMcpConnectorId,
    mcpConnectorForm,
    setMcpConnectorForm,
    mcpProbeResult,
    mcpToolSchemas,
    selectedMcpToolName,
    setSelectedMcpToolName,
    knowledgeCatalog,
    knowledgeHits: [],
    knowledgeIndexRuns,
    runAction,
    refreshGlobal,
    saveModelProvider,
    checkModelProvider,
    saveRoleModelProfile,
    saveMcpConnector,
    probeMcpConnector,
    deleteMcpConnector,
    reindexKnowledge,
    onOpenWorkspace,
  };
}


