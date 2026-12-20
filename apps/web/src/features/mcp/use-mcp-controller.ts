import { useEffect, useState, type Dispatch, type SetStateAction } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api";
import { netsecQueryKeys } from "../../product/query-keys";
import type {
  MCPConnectorConfigResponse,
  MCPConnectorProbeResponse,
  MCPConnectorStatus,
  MCPToolSchemaStatus,
} from "../../types";
import type { McpConnectorForm } from "../settings/settings-types";

function blankToNull(value: string): string | null {
  const trimmed = value.trim();
  return trimmed || null;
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
  promptHint: "",
  notes: "",
  approvalStatus: "pending",
};

export type McpConnectorController = {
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
  saveMcpConnector: (formPatch?: Partial<McpConnectorForm>) => Promise<void>;
  deleteMcpConnector: () => Promise<void>;
  probeMcpConnector: () => Promise<void>;
  mcpLoading: boolean;
  mcpError: Error | null;
};

export function useMcpConnectorController(): McpConnectorController {
  const queryClient = useQueryClient();
  const global = netsecQueryKeys.global;
  const [mcpConnectorConfig, setMcpConnectorConfig] = useState<MCPConnectorConfigResponse | null>(null);
  const [selectedMcpConnectorId, setSelectedMcpConnectorId] = useState("");
  const [selectedMcpToolName, setSelectedMcpToolName] = useState("");
  const [mcpProbeResult, setMcpProbeResult] = useState<MCPConnectorProbeResponse | null>(null);
  const [mcpConnectorForm, setMcpConnectorForm] = useState<McpConnectorForm>(emptyMcpForm);

  const mcpConnectorsQuery = useQuery({
    queryKey: global.mcpConnectors,
    queryFn: () => api.mcpConnectors() as Promise<MCPConnectorConfigResponse>,
    refetchInterval: 60_000,
  });
  useEffect(() => {
    if (mcpConnectorsQuery.data) setMcpConnectorConfig(mcpConnectorsQuery.data);
  }, [mcpConnectorsQuery.data]);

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
      promptHint: selectedMcpConnector.prompt_hint || "",
      notes: selectedMcpConnector.notes || "",
      approvalStatus: selectedMcpConnector.approval_status,
    });
  }, [selectedMcpConnector]);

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

  return {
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
    saveMcpConnector,
    deleteMcpConnector,
    probeMcpConnector,
    mcpLoading: mcpConnectorsQuery.isLoading,
    mcpError: (mcpConnectorsQuery.error as Error | null) || null,
  };
}
