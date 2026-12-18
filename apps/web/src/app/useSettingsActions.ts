import type { Dispatch, SetStateAction } from "react";
import type { QueryClient } from "@tanstack/react-query";

import { api } from "../api";
import { netsecQueryKeys } from "../product/query-keys";
import type { WorkspaceId } from "../product/workspaces";
import type {
  MCPConnectorConfigResponse,
  MCPConnectorMutationResponse,
  MCPConnectorProbeResponse,
  ModelProviderCapabilityCatalog,
  ModelProviderCheckResponse,
  ModelProviderStatus,
  ModelProviderStatusResponse,
  ModelRoleProfileStatusResponse,
  ModelRoleProfileUpdateRequest,
  RoleModelProviderStatus,
  RuntimeV3ModelRoleCatalogResponse,
} from "../types";
import {
  blankToNull,
  optionalFloat,
  optionalInt,
  parseFallbackRoutes,
} from "../app-support";
import { roleLabel } from "../features/settings/settings-support";
import {
  buildMcpConnectorUpdateRequest,
} from "./requestBuilders";
import type {
  L10n,
  McpConnectorForm,
  ModelForm,
  RoleModelForm,
} from "../features/settings/settings-types";

type SettingsActionsDeps = {
  L: L10n;
  queryClient: QueryClient;
  selectedModelRole: string;
  modelForm: ModelForm;
  setModelForm: Dispatch<SetStateAction<ModelForm>>;
  roleModelForm: RoleModelForm;
  setRoleModelForm: Dispatch<SetStateAction<RoleModelForm>>;
  setModelProvider: Dispatch<SetStateAction<ModelProviderStatus | null>>;
  setRoleProfiles: Dispatch<SetStateAction<RoleModelProviderStatus[]>>;
  setModelProviderCapabilities: Dispatch<SetStateAction<ModelProviderCapabilityCatalog | null>>;
  setModelProviderCheck: Dispatch<SetStateAction<ModelProviderCheckResponse | null>>;
  selectedMcpConnectorId: string;
  setSelectedMcpConnectorId: Dispatch<SetStateAction<string>>;
  mcpConnectorForm: McpConnectorForm;
  mcpProbeForm: {
    timeoutSeconds: string;
    protocolVersion: string;
  };
  setMcpConnectorConfig: Dispatch<SetStateAction<MCPConnectorConfigResponse | null>>;
  setMcpProbeResult: Dispatch<SetStateAction<MCPConnectorProbeResponse | null>>;
  currentEngagementId: string;
  setNotice: Dispatch<SetStateAction<string>>;
  shortStatusLabel: (value?: string | null) => string;
  inspectAgentToolCatalog: () => Promise<unknown>;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
};

export function useSettingsActions({
  L,
  queryClient,
  selectedModelRole,
  modelForm,
  setModelForm,
  roleModelForm,
  setRoleModelForm,
  setModelProvider,
  setRoleProfiles,
  setModelProviderCapabilities,
  setModelProviderCheck,
  selectedMcpConnectorId,
  setSelectedMcpConnectorId,
  mcpConnectorForm,
  mcpProbeForm,
  setMcpConnectorConfig,
  setMcpProbeResult,
  currentEngagementId,
  setNotice,
  shortStatusLabel,
  inspectAgentToolCatalog,
}: SettingsActionsDeps) {
  function refreshAgentToolCatalogInBackground() {
    if (!currentEngagementId) return;
    void inspectAgentToolCatalog().catch((error) => {
      setNotice(
        L("settings.mcp.agentCatalogRefreshFailed", {
          error: error instanceof Error ? error.message : String(error),
        }),
      );
    });
  }

  async function refreshModelProviderCapabilities() {
    const payload = (await api.modelProviderCapabilities()) as ModelProviderCapabilityCatalog;
    setModelProviderCapabilities(payload);
    queryClient.setQueryData(netsecQueryKeys.global.modelCapabilities, payload);
  }

  async function refreshRuntimeV3ModelRoles() {
    const payload = (await api.runtimeV3ModelRoles()) as RuntimeV3ModelRoleCatalogResponse;
    setRoleProfiles(payload.role_profiles || []);
    queryClient.setQueryData(netsecQueryKeys.global.runtimeV3ModelRoles, payload);
  }

  async function saveModelProvider() {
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
      actor_id: "operator",
    })) as ModelProviderStatusResponse;
    setModelProvider(payload.model_provider);
    queryClient.setQueryData(netsecQueryKeys.global.modelProvider, payload);
    await refreshRuntimeV3ModelRoles().catch(() => {
      void queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.runtimeV3ModelRoles });
    });
    setModelForm((current) => ({ ...current, apiKey: "" }));
    void refreshModelProviderCapabilities().catch(() => {
      void queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.modelCapabilities });
    });
    setNotice(L("generated.savedModelProviderMetadataAndRuntimeSecret"));
  }

  async function checkModelProvider(liveProbe = false) {
    const payload = (await api.checkModelProvider({
      role: selectedModelRole,
      live_probe: liveProbe,
      include_tools: true,
      actor_id: "operator",
    })) as ModelProviderCheckResponse;
    setModelProviderCheck(payload);
    setNotice(
      liveProbe
        ? L("settings.model.connectionTestedNotice", { status: payload.probe_status, provider: payload.capability.provider, model: payload.capability.model })
        : L("settings.model.configurationCheckedNotice", { provider: payload.capability.provider, model: payload.capability.model }),
    );
    void refreshModelProviderCapabilities().catch(() => {
      void queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.modelCapabilities });
    });
  }

  async function saveRoleModelProfile() {
    const fallbackChain = parseFallbackRoutes(roleModelForm.fallbackChainJson);
    const request: ModelRoleProfileUpdateRequest = {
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
      per_run_token_budget: optionalInt(roleModelForm.perRunTokenBudget),
      max_tool_calls: optionalInt(roleModelForm.maxToolCalls),
      fallback_chain: fallbackChain,
      notes: roleModelForm.notes,
      api_key: roleModelForm.apiKey || null,
      clear_api_key: roleModelForm.clearApiKey,
      actor_id: "operator",
    };
    const payload = (await api.updateModelRoleProfile(selectedModelRole, request)) as ModelRoleProfileStatusResponse;
    setModelProvider(payload.model_provider);
    queryClient.setQueryData(netsecQueryKeys.global.modelProvider, {
      model_provider: payload.model_provider,
      role_profiles: payload.role_profiles || [],
    } satisfies ModelProviderStatusResponse);
    await refreshRuntimeV3ModelRoles().catch(() => {
      void queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.runtimeV3ModelRoles });
    });
    setRoleModelForm((current) => ({ ...current, apiKey: "", clearApiKey: false }));
    void refreshModelProviderCapabilities().catch(() => {
      void queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.modelCapabilities });
    });
    setNotice(
      L("generated.savedModelProfileWithoutExposingSecrets", { value1: roleLabel(selectedModelRole, L) }),
    );
  }

  async function saveMcpConnector(formPatch: Partial<McpConnectorForm> = {}) {
    const nextForm = { ...mcpConnectorForm, ...formPatch };
    const serverId = nextForm.serverId.trim();
    if (!serverId) {
      throw new Error("MCP connector id is required.");
    }
    const payload = (await api.updateMcpConnector(serverId, buildMcpConnectorUpdateRequest(nextForm))) as MCPConnectorMutationResponse;
    setMcpConnectorConfig(payload);
    queryClient.setQueryData(netsecQueryKeys.global.mcpConnectors, payload);
    setSelectedMcpConnectorId(payload.connector?.server_id || serverId);
    setNotice(
      L("generated.savedExternalMcpConnectorAvailability", { value1: serverId, value2: shortStatusLabel(payload.connector?.availability), value3: payload.connector?.availability || "unknown" }),
    );
    refreshAgentToolCatalogInBackground();
  }

  async function deleteMcpConnector() {
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    if (!serverId) {
      throw new Error("Select an MCP connector first.");
    }
    const payload = (await api.deleteMcpConnector(serverId)) as MCPConnectorMutationResponse;
    setMcpConnectorConfig(payload);
    queryClient.setQueryData(netsecQueryKeys.global.mcpConnectors, payload);
    setSelectedMcpConnectorId(payload.connectors[0]?.server_id || "");
    setNotice(L("generated.deletedExternalMcpConnector", { value1: serverId }));
    refreshAgentToolCatalogInBackground();
  }

  async function probeMcpConnector() {
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    if (!serverId) {
      throw new Error("Save or select an MCP connector first.");
    }
    const timeoutSeconds = Number(mcpProbeForm.timeoutSeconds || "10");
    const payload = (await api.probeMcpConnector(serverId, {
      actor_id: "operator",
      timeout_seconds: Number.isFinite(timeoutSeconds) ? Math.max(1, Math.min(60, timeoutSeconds)) : 10,
      discover_tools: true,
      persist_discovered_tools: true,
      protocol_version: mcpProbeForm.protocolVersion.trim() || "2025-11-25",
      reason: "operator probed external MCP server and refreshed its tool catalog",
    })) as MCPConnectorProbeResponse;
    setMcpProbeResult(payload);
    if (payload.connector_config) {
      setMcpConnectorConfig(payload.connector_config);
      queryClient.setQueryData(netsecQueryKeys.global.mcpConnectors, payload.connector_config);
    }
    setNotice(
      L("settings.mcp.probeSummary", { value1: serverId, value2: shortStatusLabel(payload.status), value3: payload.tool_count, value4: payload.persisted_tool_count }),
    );
    if (payload.persisted_tool_count) refreshAgentToolCatalogInBackground();
  }

  return {
    saveModelProvider,
    checkModelProvider,
    saveRoleModelProfile,
    saveMcpConnector,
    deleteMcpConnector,
    probeMcpConnector,
    refreshModelProviderCapabilities,
  };
}
