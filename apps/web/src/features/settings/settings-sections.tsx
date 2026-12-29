import { Button, Form, Input, Segmented, Select, Space, Tabs, message } from "antd";
import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api";
import { providerLabel } from "../../product/model-route";

import { Badge, Panel } from "../../components/ui";
import {
  ModelProviderCheckSummary,
  McpConnectorFormPanel,
  McpConnectorList,
  McpToolCatalogPanel,
  McpServiceCatalog,
  RoleAdvancedFields,
  RoleProfileSummary,
  getBackendOptions,
  getProviderPresetMap,
} from "./settings-detail-panels";
import { McpConnectorCredentials } from "./McpConnectorCredentials";
import type { Locale } from "../../i18n";
import type {
  ModelProviderCapabilityCatalog,
  ModelProviderCheckResponse,
  ModelProviderStatus,
  RoleModelProviderStatus,
} from "../../types";
import {
  configSourceLabel,
  providerFamilyLabel,
  roleProfileTone,
  routeSelectionLabel,
  settingsActionLabel,
  storageBackendLabel,
} from "./settings-support";
import type {
  L10n,
  McpConnectorForm,
  ModelForm,
  RoleModelForm,
  RunAction,
  RuntimeFormWithRisk,
  SettingsPageProps,
  WorkspaceId,
} from "./settings-types";
import { SettingsFormGrid } from "./SettingsFormGrid";

export function SettingsSectionTabs({
  L,
  items,
  activeId,
  onSelect,
}: {
  L: L10n;
  items: Array<{
    id: string;
    title: string;
    status: string;
  }>;
  activeId: string;
  onSelect: (id: string) => void;
}) {
  return (
    <Segmented
      block
      className="settings-section-segmented"
      aria-label={L("generated.settingsSections")}
      value={activeId}
      onChange={(value) => onSelect(String(value))}
      options={items.map((item) => ({
        value: item.id,
        label: (
          <span className="settings-segment-label">
            <strong>{item.title}</strong>
            <small>{item.status}</small>
          </span>
        ),
      }))}
    />
  );
}
export function ControlPlaneSettings({
  L,
  locale,
  health,
  systemStatus,
  apiBase,
  apiBaseDraft,
  setApiBaseDraft,
  saveApiBase,
  modelProvider,
  knowledgeCatalog,
  runAction,
  refreshGlobal,
  onOpenWorkspace,
}: Pick<
  SettingsPageProps,
  | "L"
  | "locale"
  | "health"
  | "systemStatus"
  | "apiBase"
  | "apiBaseDraft"
  | "setApiBaseDraft"
  | "saveApiBase"
  | "modelProvider"
  | "knowledgeCatalog"
  | "runAction"
  | "refreshGlobal"
  | "onOpenWorkspace"
>) {
  const knowledge = systemStatus?.knowledge;
  const embeddingProvider = knowledge?.embedding_provider?.trim() || "";
  const embeddingModel = knowledge?.embedding_model?.trim() || "";
  const embeddingStatusLabel = !knowledge?.embedding_configured
    ? L("generated.embeddingDisabled")
    : embeddingProvider && embeddingModel
      ? `${embeddingProvider}/${embeddingModel}`
      : L("generated.embeddingWorksButConfigurationNeedsAdjustment");
  const retrievalStatusLabel = knowledge?.retrieval_strategy === "hybrid"
    ? storageBackendLabel(knowledge.vector_retrieval_backend, L)
    : knowledge?.retrieval_strategy === "bm25"
      ? L("generated.lexicalRetrieval")
      : knowledge?.embedding_configured
        ? storageBackendLabel(knowledge.vector_retrieval_backend, L)
        : L("generated.lexicalRetrieval");
  return (
    <Panel
      id="settings-connection"
      title={L("generated.controlPlaneConnection")}
      eyebrow={L("generated.runtimeEntry")}
      span="span-12"
    >
      <div className="connection-board">
        <section className="settings-card strong">
          <div className="settings-section-head">
            <div>
              <p className="eyebrow">{L("generated.apiBase")}</p>
              <h3>
                {health?.status === "ok"
                  ? L("generated.controlPlaneConnected")
                  : L("generated.waitingForControlPlane")}
              </h3>
            </div>
            <Badge tone={health?.status === "ok" ? "ok" : "warn"}>
              {health?.status === "ok"
                ? L("generated.online")
                : L("generated.offline")}
            </Badge>
          </div>
          <Form layout="vertical" size="large" className="settings-antd-form">
            <SettingsFormGrid>
              <Form.Item label={L("generated.controlPlaneUrl")}>
                <Input
                  value={apiBaseDraft}
                  placeholder="http://127.0.0.1:8000"
                  onChange={(event) => setApiBaseDraft(event.target.value)}
                />
              </Form.Item>
              <Form.Item label={L("generated.currentConnection")}>
                <Input value={apiBase || L("generated.sameOrigin")} readOnly />
              </Form.Item>
            </SettingsFormGrid>
          </Form>
          <Space className="settings-form-actions" wrap>
            <Button type="primary" onClick={saveApiBase}>
              {L("generated.saveAndReconnect")}
            </Button>
            <Button
              onClick={() =>
                runAction(
                  refreshGlobal,
                  L("generated.refreshControlPlaneFailed"),
                )
              }
            >
              {L("generated.refreshStatus")}
            </Button>
            <Button onClick={() => onOpenWorkspace("agent_chat")}>
              {L("generated.backToAgent")}
            </Button>
          </Space>
          {!health ? (
            <p className="muted">
              {L(
                "generated.ifOnlyTheWebPreviewIsRunningStartTheControlPlaneApi",
              )}
            </p>
          ) : null}
        </section>
        <section className="settings-card">
          <div className="settings-mini-metrics">
            <span>
              {storageBackendLabel(systemStatus?.runtime?.database_mode, L)}
            </span>
            <span>
              {embeddingStatusLabel}
            </span>
            <span>
              {systemStatus?.tools?.missing_count ?? 0}{" "}
              {L("generated.missingTools")}
            </span>
          </div>
          <div className="setup-checklist">
            {[
              {
                label: L("generated.modelProvider"),
                ok: Boolean(
                  systemStatus?.model?.configured || modelProvider?.configured,
                ),
                detail: modelProvider
                  ? `${providerLabel(modelProvider.provider)} · ${modelProvider.model}`
                  : L("generated.notConfigured.a614210e"),
              },
              {
                label: L("generated.agentExecutionTrunk"),
                ok: Boolean(
                  systemStatus?.runtime?.agent_execution?.primary_runtime ===
                    "runtime_v3_agent_kernel" &&
                  systemStatus?.runtime?.agent_execution?.normal_task_owner ===
                    "runtime_v3_run_manager",
                ),
                detail: systemStatus?.runtime?.agent_execution
                  ? L("settings.runtimeV3KernelDetail")
                  : L("generated.waitingForControlPlaneStatus"),
              },
              {
                label: L("generated.persistentDatabase"),
                ok: Boolean(systemStatus?.runtime?.database_configured),
                detail: storageBackendLabel(
                  systemStatus?.runtime?.database_mode,
                  L,
                ),
              },
              {
                label: L("settings.connection.knowledgeRag"),
                ok: Boolean(systemStatus?.knowledge),
                detail: `${retrievalStatusLabel} · ${knowledge?.source_count ?? knowledgeCatalog.length} ${L("generated.sources.07cc5865")}`,
              },
              {
                label: L("settings.tools.agentCapabilities"),
                ok: Boolean(
                  (systemStatus?.tools?.builtin_callable ?? 0) +
                    (systemStatus?.tools?.adapter_callable ?? 0) +
                    (systemStatus?.tools?.external_mcp_callable ?? 0) +
                    (systemStatus?.tools?.external_cli_configured ?? 0) >
                    0,
                ),
                detail: L("settings.tools.controlPlaneSummary", {
                  callable:
                    (systemStatus?.tools?.builtin_callable ?? 0) +
                    (systemStatus?.tools?.adapter_callable ?? 0) +
                    (systemStatus?.tools?.external_mcp_callable ?? 0) +
                    (systemStatus?.tools?.external_cli_configured ?? 0),
                  total:
                    (systemStatus?.tools?.builtin_total ?? 0) +
                    (systemStatus?.tools?.adapter_total ?? 0) +
                    (systemStatus?.tools?.external_mcp_total ?? 0) +
                    (systemStatus?.tools?.external_cli_total ?? 0),
                  adapters: systemStatus?.tools?.adapter_callable ?? 0,
                }),
              },
            ].map((item) => (
              <div className="setup-check" key={item.label}>
                <span className={item.ok ? "ok" : "warn"}>
                  {item.ok ? "✓" : "!"}
                </span>
                <div>
                  <strong>{item.label}</strong>
                  <small>{item.detail}</small>
                </div>
              </div>
            ))}
          </div>
          {systemStatus?.recommended_actions?.length ? (
            <div className="soft-result-card">
              <strong>{L("generated.recommendedActions")}</strong>
              {/* A list, not a paragraph dump: each recommendation is one next step, they
                  are bounded (the producer writes at most five), and the list used to cut
                  the fourth and fifth without saying so. */}
              <ul className="recommended-actions">
                {systemStatus.recommended_actions.map((action, index) => (
                  <li key={`${index}-${action}`}>{settingsActionLabel(action, L)}</li>
                ))}
              </ul>
            </div>
          ) : null}
        </section>
      </div>
    </Panel>
  );
}
export {
  ModelProviderSettings,
  RoleModelSettings,
} from "./model-settings-sections";
export { ToolRuntimeSettings as KaliToolRuntimeSettings } from "./tool-runtime-settings";

export function McpConnectorSettings({
  L,
  t,
  mcpConnectorConfig,
  mcpConnectors,
  selectedMcpConnectorId,
  setSelectedMcpConnectorId,
  mcpConnectorForm,
  setMcpConnectorForm,
  mcpProbeResult,
  mcpToolSchemas,
  runAction,
  saveMcpConnector,
  probeMcpConnector,
  deleteMcpConnector,
}: Pick<
  SettingsPageProps,
  | "L"
  | "t"
  | "mcpConnectorConfig"
  | "mcpConnectors"
  | "selectedMcpConnectorId"
  | "setSelectedMcpConnectorId"
  | "mcpConnectorForm"
  | "setMcpConnectorForm"
  | "mcpProbeResult"
  | "mcpToolSchemas"
  | "runAction"
  | "saveMcpConnector"
  | "probeMcpConnector"
  | "deleteMcpConnector"
>) {
  const mcpMetrics = mcpConnectorConfig?.metrics || {};
  const selectedConnector = mcpConnectors.find((connector) => connector.server_id === selectedMcpConnectorId) || null;
  const selectedConnectorToolCount = mcpToolSchemas.filter((tool) => tool.server_id === selectedMcpConnectorId).length;
  return (
    <Panel
      id="settings-mcp"
      title={t("settings.mcp.panelTitle")}
      eyebrow={t("settings.mcp.panelEyebrow")}
      span="span-12"
    >
      <div className="settings-mini-metrics">
        <span>
          {String(mcpMetrics.connector_count || 0)}{" "}
          {t("settings.mcp.connectors")}
        </span>
        <span>
          {String(mcpMetrics.enabled_count || 0)} {t("common.enabled")}
        </span>
        <span>
          {String(mcpMetrics.available_tool_count ?? mcpMetrics.tool_schema_count ?? 0)}
          /{String(mcpMetrics.tool_schema_count || 0)}{" "}
          {t("settings.mcp.callableTools")}
        </span>
        <Badge
          tone={
            mcpConnectorConfig?.source === "runtime_config" ? "ok" : "neutral"
          }
        >
          {configSourceLabel(mcpConnectorConfig?.source, L)}
        </Badge>
      </div>
      <div className="mcp-settings-layout">
        <McpConnectorList
          t={t}
          mcpConnectors={mcpConnectors}
          selectedMcpConnectorId={selectedMcpConnectorId}
          setSelectedMcpConnectorId={setSelectedMcpConnectorId}
          setMcpConnectorForm={setMcpConnectorForm}
        />
        <section className="settings-card mcp-server-workspace">
          <Tabs
            className="settings-product-tabs"
            destroyOnHidden
            items={[
              {
                key: "server",
                label: t("settings.mcp.serverSettings"),
                children: (
                  <McpConnectorFormPanel
                    t={t}
                    connector={selectedConnector}
                    toolCount={selectedConnectorToolCount}
                    mcpConnectorForm={mcpConnectorForm}
                    setMcpConnectorForm={setMcpConnectorForm}
                    runAction={runAction}
                    saveMcpConnector={saveMcpConnector}
                    probeMcpConnector={probeMcpConnector}
                    deleteMcpConnector={deleteMcpConnector}
                  />
                ),
              },
              {
                key: "tools",
                label: L("settings.mcp.toolsTabWithCount", { count: selectedConnectorToolCount }),
                disabled: !selectedMcpConnectorId,
                children: (
                  <McpToolCatalogPanel
                    L={L}
                    t={t}
                    selectedMcpConnectorId={selectedMcpConnectorId}
                    connector={selectedConnector}
                    mcpToolSchemas={mcpToolSchemas}
                    mcpProbeResult={mcpProbeResult}
                  />
                ),
              },
              {
                // The tools inside one MCP depend on services (NVD, Shodan, ...);
                // this tab answers "what does this server need, and is it ready?"
                // without leaving the MCP page.
                key: "services",
                label: t("settings.mcp.servicesTab"),
                disabled: !selectedMcpConnectorId,
                children: (
                  <Space orientation="vertical" size="middle" style={{ width: "100%" }}>
                    <McpConnectorCredentials
                      t={t}
                      L={L}
                      connector={selectedConnector}
                      runAction={runAction}
                    />
                    <McpServiceCatalog t={t} L={L} connector={selectedConnector} />
                  </Space>
                ),
              },
            ]}
          />
        </section>
      </div>
    </Panel>
  );
}
