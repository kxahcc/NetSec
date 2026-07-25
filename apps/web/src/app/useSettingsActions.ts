import type { Dispatch, SetStateAction } from "react";

import { api } from "../api";
import type { WorkspaceId } from "../product/workspaces";
import type {
  MCPConnectorConfigResponse,
  MCPConnectorMutationResponse,
  MCPConnectorProbeResponse,
  MCPExternalToolCallResponse,
  MCPToolSchemaMutationResponse,
  ModelAgentRole,
  ModelProviderCapabilityCatalog,
  ModelProviderCheckResponse,
  ModelProviderStatus,
  ModelProviderStatusResponse,
  ModelRoleProfileStatusResponse,
  ModelRoleProfileUpdateRequest,
  RoleModelProviderStatus,
} from "../types";
import {
  MCP_AGENT_ROLES,
  ROLE_LABELS,
  blankToNull,
  optionalFloat,
  optionalInt,
  parseFallbackRoutes,
  parseJsonObject,
} from "../app-support";
import {
  buildMcpConnectorUpdateRequest,
  buildMcpToolSchemaImportRequest,
  buildMcpToolSchemaReviewRequest,
} from "./requestBuilders";
import type {
  L10n,
  McpConnectorForm,
  McpToolCallForm,
  McpToolSchemaForm,
  ModelForm,
  RoleModelForm,
} from "../features/settings/settings-types";

type SettingsActionsDeps = {
  L: L10n;
  selectedModelRole: ModelAgentRole;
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
  selectedMcpToolName: string;
  setSelectedMcpToolName: Dispatch<SetStateAction<string>>;
  mcpConnectorForm: McpConnectorForm;
  mcpProbeForm: {
    timeoutSeconds: string;
    discoverTools: boolean;
    importDiscoveredSchemas: boolean;
    protocolVersion: string;
  };
  mcpToolSchemaForm: McpToolSchemaForm;
  mcpToolCallForm: McpToolCallForm;
  setMcpConnectorConfig: Dispatch<SetStateAction<MCPConnectorConfigResponse | null>>;
  setMcpProbeResult: Dispatch<SetStateAction<MCPConnectorProbeResponse | null>>;
  setMcpToolCallResult: Dispatch<SetStateAction<MCPExternalToolCallResponse | null>>;
  currentEngagementId: string;
  selectedAssetIds: string[];
  setNotice: Dispatch<SetStateAction<string>>;
  shortStatusLabel: (value?: string | null) => string;
  inspectAgentToolCatalog: () => Promise<unknown>;
  refreshEngagement: (engagementId?: string, options?: { silent?: boolean; includeEvents?: boolean }) => Promise<unknown>;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
};

export function useSettingsActions({
  L,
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
  selectedMcpToolName,
  setSelectedMcpToolName,
  mcpConnectorForm,
  mcpProbeForm,
  mcpToolSchemaForm,
  mcpToolCallForm,
  setMcpConnectorConfig,
  setMcpProbeResult,
  setMcpToolCallResult,
  currentEngagementId,
  selectedAssetIds,
  setNotice,
  shortStatusLabel,
  inspectAgentToolCatalog,
  refreshEngagement,
}: SettingsActionsDeps) {
  async function refreshModelProviderCapabilities() {
    const payload = (await api.modelProviderCapabilities()) as ModelProviderCapabilityCatalog;
    setModelProviderCapabilities(payload);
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
      actor_id: "operator",
    })) as ModelProviderStatusResponse;
    setModelProvider(payload.model_provider);
    setRoleProfiles(payload.role_profiles || []);
    setModelForm((current) => ({ ...current, apiKey: "" }));
    await refreshModelProviderCapabilities();
    setNotice(L("模型供应商和本地运行时密钥已保存。", "Saved model provider metadata and runtime secret."));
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
        ? L(
            `模型实时探测 ${payload.probe_status}：${payload.capability.provider}/${payload.capability.model}。`,
            `Model live probe ${payload.probe_status} for ${payload.capability.provider}/${payload.capability.model}.`,
          )
        : L(
            `已检查模型能力：${payload.capability.provider}/${payload.capability.model}。`,
            `Checked model capability for ${payload.capability.provider}/${payload.capability.model}.`,
          ),
    );
    await refreshModelProviderCapabilities();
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
    setRoleProfiles(payload.role_profiles || []);
    setRoleModelForm((current) => ({ ...current, apiKey: "", clearApiKey: false }));
    await refreshModelProviderCapabilities();
    setNotice(
      L(
        `已保存 ${ROLE_LABELS[selectedModelRole]} 的角色模型配置，密钥不会在页面回显。`,
        `Saved ${ROLE_LABELS[selectedModelRole]} model profile without exposing secrets.`,
      ),
    );
  }

  async function saveMcpConnector() {
    const serverId = mcpConnectorForm.serverId.trim();
    if (!serverId) {
      throw new Error("MCP connector id is required.");
    }
    const payload = (await api.updateMcpConnector(serverId, buildMcpConnectorUpdateRequest(mcpConnectorForm))) as MCPConnectorMutationResponse;
    setMcpConnectorConfig(payload);
    setSelectedMcpConnectorId(payload.connector?.server_id || serverId);
    setNotice(
      L(
        `已保存外部 MCP 连接器 ${serverId}，可用性：${shortStatusLabel(payload.connector?.availability)}。`,
        `Saved external MCP connector ${serverId}; availability ${payload.connector?.availability || "unknown"}.`,
      ),
    );
    if (currentEngagementId) {
      await inspectAgentToolCatalog();
    }
  }

  async function deleteMcpConnector() {
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    if (!serverId) {
      throw new Error("Select an MCP connector first.");
    }
    const payload = (await api.deleteMcpConnector(serverId)) as MCPConnectorMutationResponse;
    setMcpConnectorConfig(payload);
    setSelectedMcpConnectorId(payload.connectors[0]?.server_id || "");
    setNotice(L(`已删除外部 MCP 连接器 ${serverId}。`, `Deleted external MCP connector ${serverId}.`));
    if (currentEngagementId) {
      await inspectAgentToolCatalog();
    }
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
      discover_tools: mcpProbeForm.discoverTools,
      import_discovered_schemas: mcpProbeForm.importDiscoveredSchemas,
      protocol_version: mcpProbeForm.protocolVersion.trim() || "2025-11-25",
      reason: mcpProbeForm.importDiscoveredSchemas
        ? "operator probed external MCP connector and imported pending schemas"
        : "operator probed external MCP connector tools/list",
    })) as MCPConnectorProbeResponse;
    setMcpProbeResult(payload);
    if (payload.connector_config) {
      setMcpConnectorConfig(payload.connector_config);
    }
    setNotice(
      L(
        `MCP 探测 ${serverId}：${shortStatusLabel(payload.status)}，发现 ${payload.tool_count} 个工具，导入 ${payload.imported_tool_count} 个待审核 schema。`,
        `MCP probe ${serverId}: ${payload.status}, ${payload.tool_count} discovered, ${payload.imported_tool_count} imported pending.`,
      ),
    );
    if (currentEngagementId && payload.imported_tool_count) {
      await inspectAgentToolCatalog();
    }
  }

  async function importMcpToolSchema() {
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    const toolName = mcpToolSchemaForm.toolName.trim();
    if (!serverId || !toolName) {
      throw new Error("Select an MCP connector and tool name first.");
    }
    const payload = (await api.importMcpToolSchema(
      serverId,
      toolName,
      buildMcpToolSchemaImportRequest(mcpToolSchemaForm),
    )) as MCPToolSchemaMutationResponse;
    setMcpConnectorConfig(payload);
    setSelectedMcpConnectorId(serverId);
    setSelectedMcpToolName(payload.tool_schema?.tool_name || toolName);
    setNotice(
      L(
        `已导入 MCP 工具 schema ${serverId}/${toolName}，审核状态：${shortStatusLabel(payload.tool_schema?.review_status)}。`,
        `Imported MCP tool schema ${serverId}/${toolName}; review ${payload.tool_schema?.review_status || "pending"}.`,
      ),
    );
    if (currentEngagementId) {
      await inspectAgentToolCatalog();
    }
  }

  async function reviewMcpToolSchema() {
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    const toolName = mcpToolSchemaForm.toolName.trim() || selectedMcpToolName;
    if (!serverId || !toolName) {
      throw new Error("Select an MCP tool schema first.");
    }
    const payload = (await api.reviewMcpToolSchema(
      serverId,
      toolName,
      buildMcpToolSchemaReviewRequest(mcpToolSchemaForm),
    )) as MCPToolSchemaMutationResponse;
    setMcpConnectorConfig(payload);
    setSelectedMcpConnectorId(serverId);
    setSelectedMcpToolName(payload.tool_schema?.tool_name || toolName);
    setNotice(
      L(
        `已审核 MCP 工具 schema ${serverId}/${toolName}，可用性：${shortStatusLabel(payload.tool_schema?.availability)}。`,
        `Reviewed MCP tool schema ${serverId}/${toolName}; availability ${payload.tool_schema?.availability || "unknown"}.`,
      ),
    );
    if (currentEngagementId) {
      await inspectAgentToolCatalog();
    }
  }

  async function deleteMcpToolSchema() {
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    const toolName = mcpToolSchemaForm.toolName.trim() || selectedMcpToolName;
    if (!serverId || !toolName) {
      throw new Error("Select an MCP tool schema first.");
    }
    const payload = (await api.deleteMcpToolSchema(serverId, toolName)) as MCPToolSchemaMutationResponse;
    setMcpConnectorConfig(payload);
    setSelectedMcpToolName(payload.tool_schemas.find((schema) => schema.server_id === serverId)?.tool_name || "");
    setNotice(L(`已删除 MCP 工具 schema ${serverId}/${toolName}。`, `Deleted MCP tool schema ${serverId}/${toolName}.`));
    if (currentEngagementId) {
      await inspectAgentToolCatalog();
    }
  }

  async function callExternalMcpTool() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement before calling an external MCP tool.");
    }
    const serverId = mcpConnectorForm.serverId.trim() || selectedMcpConnectorId;
    const toolName = mcpToolSchemaForm.toolName.trim() || selectedMcpToolName;
    if (!serverId || !toolName) {
      throw new Error("Select an MCP connector and reviewed tool schema first.");
    }
    const timeoutSeconds = Number(mcpToolCallForm.timeoutSeconds || "30");
    const payload = (await api.callExternalMcpTool(currentEngagementId, serverId, toolName, {
      agent_role: MCP_AGENT_ROLES.includes(mcpToolCallForm.agentRole) ? mcpToolCallForm.agentRole : "supervisor",
      current_phase: mcpToolCallForm.currentPhase.trim() || null,
      target_asset_ids: selectedAssetIds,
      arguments: parseJsonObject(mcpToolCallForm.argumentsJson, "External MCP call arguments"),
      dry_run: mcpToolCallForm.dryRun,
      confirmed: mcpToolCallForm.confirmed,
      actor_id: "operator",
      reason: mcpToolCallForm.reason.trim() || "Operator-reviewed external MCP tool call.",
      timeout_seconds: Number.isFinite(timeoutSeconds) ? Math.max(1, Math.min(120, timeoutSeconds)) : 30,
      redact_response: true,
    })) as MCPExternalToolCallResponse;
    setMcpToolCallResult(payload);
    setNotice(
      L(
        `外部 MCP ${serverId}/${toolName}：${shortStatusLabel(payload.status)}（${shortStatusLabel(payload.decision)}）。`,
        `External MCP ${serverId}/${toolName}: ${payload.status} (${payload.decision}).`,
      ),
    );
    await refreshEngagement(currentEngagementId);
  }

  return {
    saveModelProvider,
    checkModelProvider,
    saveRoleModelProfile,
    saveMcpConnector,
    deleteMcpConnector,
    probeMcpConnector,
    importMcpToolSchema,
    reviewMcpToolSchema,
    deleteMcpToolSchema,
    callExternalMcpTool,
    refreshModelProviderCapabilities,
  };
}
