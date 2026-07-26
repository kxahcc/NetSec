import { Button, Form, Input, Segmented, Space, Tabs } from "antd";

import { Badge, Panel } from "../../components/ui";
import { AdvancedSection } from "../../components/product-workspace";
import { ModelProviderCheckSummary, McpConnectorFormPanel, McpConnectorList, McpSchemaReviewPanel, RoleAdvancedFields, RoleProfileSummary, getBackendOptions, getProviderPresetMap } from "./settings-detail-panels";
import type { Locale } from "../../i18n";
import type { ModelAgentRole, ModelProviderCapabilityCatalog, ModelProviderCheckResponse, ModelProviderStatus, RoleModelProviderStatus } from "../../types";
import {
  MODEL_AGENT_ROLES,
  PRODUCT_PROVIDER_PRESETS,
  RISK_MODE_DESCRIPTION_KEYS,
  ROLE_LABELS,
  configSourceLabel,
  providerFamilyLabel,
  roleDescription,
  roleProfileTone,
  routeSelectionLabel,
  settingsActionLabel,
  shortStatusLabel,
  storageBackendLabel,
  type ApiProviderPreset,
  type ProductProviderPreset,
} from "./settings-support";
import type {
  L10n,
  McpConnectorForm,
  McpToolCallForm,
  McpToolSchemaForm,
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
  passiveTools,
  webTools,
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
  | "passiveTools"
  | "webTools"
  | "runAction"
  | "refreshGlobal"
  | "onOpenWorkspace"
>) {
  return (
    <Panel id="settings-connection" title={L("generated.controlPlaneConnection")} eyebrow={L("generated.runtimeEntry")} span="span-12">
      <div className="connection-board">
        <section className="settings-card strong">
          <div className="settings-section-head">
            <div>
              <p className="eyebrow">{L("generated.apiBase")}</p>
              <h3>{health?.status === "ok" ? L("generated.controlPlaneConnected") : L("generated.waitingForControlPlane")}</h3>
            </div>
            <Badge tone={health?.status === "ok" ? "ok" : "warn"}>
              {health?.status === "ok" ? L("generated.online") : L("generated.offline")}
            </Badge>
          </div>
          <Form layout="vertical" size="large" className="settings-antd-form">
            <SettingsFormGrid>
              <Form.Item label={L("generated.controlPlaneUrl")}>
                <Input value={apiBaseDraft} placeholder="http://127.0.0.1:8000" onChange={(event) => setApiBaseDraft(event.target.value)} />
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
            <Button onClick={() => runAction(refreshGlobal, L("generated.refreshControlPlaneFailed"))}>
              {L("generated.refreshStatus")}
            </Button>
            <Button onClick={() => onOpenWorkspace("cockpit")}>
              {L("generated.backToAgentCockpit")}
            </Button>
          </Space>
          {!health ? (
            <p className="muted">
              {L("generated.ifOnlyTheWebPreviewIsRunningStartTheControlPlaneApi")}
            </p>
          ) : null}
        </section>
        <section className="settings-card">
          <div className="settings-mini-metrics">
            <span>{storageBackendLabel(systemStatus?.runtime?.database_mode, L)}</span>
            <span>
              {systemStatus?.knowledge?.embedding_configured
                ? `${systemStatus.knowledge.embedding_provider}/${systemStatus.knowledge.embedding_model || "-"}`
                : L("generated.embeddingDisabled")}
            </span>
            <span>
              {systemStatus?.tools?.missing_count ?? 0} {L("generated.missingTools")}
            </span>
          </div>
          <div className="setup-checklist">
            {[
              {
                label: L("generated.modelProvider"),
                ok: Boolean(systemStatus?.model?.configured || modelProvider?.configured),
                detail: modelProvider ? `${modelProvider.provider}/${modelProvider.model}` : L("generated.notConfigured.a614210e"),
              },
              {
                label: "Agent Worker",
                ok: Boolean(
                  systemStatus?.runtime?.agent_worker?.online &&
                    (systemStatus.runtime.agent_worker.model_secret_configured || systemStatus?.model?.configured),
                ),
                detail: systemStatus?.runtime?.agent_worker
                  ? `${shortStatusLabel(systemStatus.runtime.agent_worker.status, L)} · ${
                      systemStatus.runtime.agent_worker.model_secret_configured
                        ? L("generated.modelSecretReady")
                        : systemStatus?.model?.configured
                          ? L("generated.modelConfiguredByRuntimeEnvironment")
                          : L("generated.modelSecretMissing")
                    }`
                  : L("generated.notStarted.4eff5729"),
              },
              {
                label: L("generated.agentExecutionTrunk"),
                ok: Boolean(systemStatus?.runtime?.agent_execution?.normal_task_owner === "agent_worker_llm_tool_loop"),
                detail: systemStatus?.runtime?.agent_execution
                  ? `${shortStatusLabel(systemStatus.runtime.agent_execution.primary_runtime, L)} · ${shortStatusLabel(systemStatus.runtime.agent_execution.maintenance_dispatcher, L)}`
                  : L("generated.waitingForControlPlaneStatus"),
              },
              {
                label: L("generated.persistentDatabase"),
                ok: Boolean(systemStatus?.runtime?.database_configured),
                detail: storageBackendLabel(systemStatus?.runtime?.database_mode, L),
              },
              {
                label: "Knowledge / RAG",
                ok: Boolean(systemStatus?.knowledge),
                detail: `${
                  systemStatus?.knowledge?.embedding_configured
                    ? storageBackendLabel(systemStatus.knowledge.vector_retrieval_backend, L)
                    : L("generated.lexicalRetrieval")
                } · ${systemStatus?.knowledge?.source_count ?? knowledgeCatalog.length} ${L("generated.sources.07cc5865")}`,
              },
              {
                label: L("generated.kaliTools"),
                ok: Boolean(systemStatus && systemStatus.tools.missing_count === 0),
                detail: `${systemStatus?.tools?.web_available ?? webTools.filter((tool) => tool.available).length}/${
                  systemStatus?.tools?.web_total ?? webTools.length
                } Web`,
              },
            ].map((item) => (
              <div className="setup-check" key={item.label}>
                <span className={item.ok ? "ok" : "warn"}>{item.ok ? "✓" : "!"}</span>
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
              {systemStatus.recommended_actions.slice(0, 3).map((action) => (
                <p key={action}>{settingsActionLabel(action, L)}</p>
              ))}
            </div>
          ) : null}
          {passiveTools.length || webTools.length ? (
            <AdvancedSection title={L("generated.toolSummary")} className="compact-advanced">
              <div className="settings-mini-metrics">
                <span>{passiveTools.length} OSINT</span>
                <span>{webTools.length} Web</span>
                <span>{webTools.filter((tool) => tool.available).length} {L("generated.available")}</span>
              </div>
            </AdvancedSection>
          ) : null}
        </section>
      </div>
    </Panel>
  );
}

export { ModelProviderSettings, RoleModelSettings } from "./model-settings-sections";

export function RiskModeSettings({
  L,
  locale,
  riskModes,
  riskModeLabel,
  engagementForm,
  setEngagementForm,
  intakeForm,
  setIntakeForm,
}: Pick<SettingsPageProps, "L" | "locale" | "riskModes" | "riskModeLabel" | "engagementForm" | "setEngagementForm" | "intakeForm" | "setIntakeForm">) {
  return (
    <Panel id="settings-risk" title={L("generated.riskMode")} eyebrow={L("generated.executionBoundary")} span="span-12">
      <div className="risk-mode-card-grid">
        {riskModes.map((mode) => {
          const selected = engagementForm.riskMode === mode;
          return (
            <Button
              type="text"
              key={mode}
              className={`risk-mode-card ${selected ? "selected" : ""}`}
              onClick={() => {
                setEngagementForm({ ...engagementForm, riskMode: mode });
                setIntakeForm({ ...intakeForm, riskMode: mode });
              }}
            >
              <div>
                <strong>{riskModeLabel(mode)}</strong>
                <span>{L(RISK_MODE_DESCRIPTION_KEYS[mode] || mode)}</span>
              </div>
              <Badge tone={selected ? "ok" : "neutral"}>{selected ? L("generated.current.b2ea54b4") : L("generated.available.9b29bc8c")}</Badge>
            </Button>
          );
        })}
      </div>
      <p className="muted product-help-inline">
        {L("generated.riskModeControlsHowThePlatformHandlesAgentProposedExecutionTheAuthorized")}
      </p>
    </Panel>
  );
}

export function McpConnectorSettings({
  L,
  t,
  locale,
  mcpConnectorConfig,
  mcpConnectors,
  selectedMcpConnectorId,
  setSelectedMcpConnectorId,
  mcpConnectorForm,
  setMcpConnectorForm,
  mcpProbeResult,
  mcpToolSchemaForm,
  setMcpToolSchemaForm,
  mcpToolCallForm,
  setMcpToolCallForm,
  mcpToolCallResult,
  riskModes,
  riskModeLabel,
  mcpSchemaReviewStatuses,
  runAction,
  saveMcpConnector,
  probeMcpConnector,
  deleteMcpConnector,
  importMcpToolSchema,
  reviewMcpToolSchema,
  callExternalMcpTool,
}: Pick<
  SettingsPageProps,
  | "L"
  | "t"
  | "locale"
  | "mcpConnectorConfig"
  | "mcpConnectors"
  | "selectedMcpConnectorId"
  | "setSelectedMcpConnectorId"
  | "mcpConnectorForm"
  | "setMcpConnectorForm"
  | "mcpProbeResult"
  | "mcpToolSchemaForm"
  | "setMcpToolSchemaForm"
  | "mcpToolCallForm"
  | "setMcpToolCallForm"
  | "mcpToolCallResult"
  | "riskModes"
  | "riskModeLabel"
  | "mcpSchemaReviewStatuses"
  | "runAction"
  | "saveMcpConnector"
  | "probeMcpConnector"
  | "deleteMcpConnector"
  | "importMcpToolSchema"
  | "reviewMcpToolSchema"
  | "callExternalMcpTool"
>) {
  const mcpMetrics = mcpConnectorConfig?.metrics || {};
  return (
    <Panel id="settings-mcp" title={t("settings.mcp.panelTitle")} eyebrow={t("settings.mcp.panelEyebrow")} span="span-12">
      <div className="settings-mini-metrics">
        <span>
          {String(mcpMetrics.connector_count || 0)} {t("settings.mcp.connectors")}
        </span>
        <span>
          {String(mcpMetrics.enabled_count || 0)} {t("common.enabled")}
        </span>
        <span>
          {String(mcpMetrics.tool_schema_approved_count || 0)} {t("settings.mcp.approvedTools")}
        </span>
        <Badge tone={mcpConnectorConfig?.source === "runtime_config" ? "ok" : "neutral"}>{configSourceLabel(mcpConnectorConfig?.source, L)}</Badge>
      </div>
      <Tabs
        className="settings-product-tabs"
        items={[
          {
            key: "connectors",
            label: t("settings.mcp.connectors"),
            children: (
              <div className="mcp-settings-layout">
                <McpConnectorList
                  t={t}
                  locale={locale}
                  mcpConnectors={mcpConnectors}
                  selectedMcpConnectorId={selectedMcpConnectorId}
                  setSelectedMcpConnectorId={setSelectedMcpConnectorId}
                  setMcpConnectorForm={setMcpConnectorForm}
                />
                <section className="settings-card">
                  <McpConnectorFormPanel
                    t={t}
                    mcpConnectorForm={mcpConnectorForm}
                    setMcpConnectorForm={setMcpConnectorForm}
                    runAction={runAction}
                    saveMcpConnector={saveMcpConnector}
                    probeMcpConnector={probeMcpConnector}
                    deleteMcpConnector={deleteMcpConnector}
                  />
                </section>
              </div>
            ),
          },
          {
            key: "schema",
            label: t("settings.mcp.schemaTab"),
            children: (
              <McpSchemaReviewPanel
                L={L}
                locale={locale}
                riskModes={riskModes}
                riskModeLabel={riskModeLabel}
                mcpProbeResult={mcpProbeResult}
                mcpToolSchemaForm={mcpToolSchemaForm}
                setMcpToolSchemaForm={setMcpToolSchemaForm}
                mcpToolCallForm={mcpToolCallForm}
                setMcpToolCallForm={setMcpToolCallForm}
                mcpToolCallResult={mcpToolCallResult}
                mcpSchemaReviewStatuses={mcpSchemaReviewStatuses}
                runAction={runAction}
                importMcpToolSchema={importMcpToolSchema}
                reviewMcpToolSchema={reviewMcpToolSchema}
                callExternalMcpTool={callExternalMcpTool}
              />
            ),
          },
        ]}
      />
    </Panel>
  );
}

// Deprecated: Settings now uses RuntimeDataSettings for database, embedding,
// pgvector migration and reindex. Keep this non-exported legacy view only until
// the next mechanical dead-code cleanup removes the old JSX safely.
function DeprecatedKnowledgeRuntimeSettings({
  L,
  locale,
  knowledgeCatalog,
  knowledgeHits,
  knowledgeIndexRuns,
  runAction,
  reindexKnowledge,
  onOpenWorkspace,
}: Pick<SettingsPageProps, "L" | "locale" | "knowledgeCatalog" | "knowledgeHits" | "knowledgeIndexRuns" | "runAction" | "reindexKnowledge" | "onOpenWorkspace">) {
  const latestKnowledgeIndex = knowledgeIndexRuns[0] || null;
  return (
    <Panel id="settings-knowledge" title={L("generated.knowledgeEmbedding")} eyebrow="RAG" span="span-12">
      <div className="settings-card compact">
        <div className="settings-mini-metrics">
          <span>
            {knowledgeCatalog.length} {L("generated.sources.5cd74ca0")}
          </span>
          <span>
            {knowledgeCatalog.filter((entry) => entry.source.status === "active").length} {L("generated.active.7ba7a22d")}
          </span>
          <span>
            {knowledgeHits.length} {L("generated.hits.e5ab87d8")}
          </span>
        </div>
        <div className="soft-result-card">
          <strong>{L("generated.indexStatus")}</strong>
          <span>
            {latestKnowledgeIndex
              ? `${storageBackendLabel(latestKnowledgeIndex.backend, L)} · ${latestKnowledgeIndex.chunk_count} ${L("generated.chunks")} · ${
                  latestKnowledgeIndex.embedding_provider || L("generated.noEmbedding")
                }/${latestKnowledgeIndex.embedding_model || "-"}`
              : L("generated.noIndexRunYet")}
          </span>
        </div>
        <p className="muted">
          {L("generated.knowledgeIsLoadedByDefaultIntoAgentContextSourcesWebpageCitationsVersions")}
        </p>
        <Space className="settings-form-actions" wrap>
          <Button type="primary" onClick={() => onOpenWorkspace("knowledge")}>
            {L("generated.openKnowledge")}
          </Button>
          <Button onClick={() => runAction(reindexKnowledge, L("generated.reindexKnowledgeFailed"))}>{L("generated.reindex.bdb9d9ec")}</Button>
        </Space>
      </div>
    </Panel>
  );
}

export function KaliToolRuntimeSettings({
  L,
  passiveTools,
  webTools,
  readiness,
  onOpenWorkspace,
}: Pick<SettingsPageProps, "L" | "passiveTools" | "webTools" | "readiness" | "onOpenWorkspace">) {
  return (
    <Panel id="settings-tools" title={L("generated.kaliTools.2f2ddb16")} eyebrow={L("generated.nativeToolRuntime")} span="span-12">
      <div className="settings-card compact">
        <div className="settings-mini-metrics">
          <span>{passiveTools.length} OSINT</span>
          <span>{webTools.length} Web</span>
          <span>
            {readiness?.metrics?.missing_tool_count || 0} {L("generated.missing")}
          </span>
        </div>
        <p className="muted">
          {L("generated.scannersShellFileIoAndWebpageRetrievalAreNativeToolRuntimeCapabilities")}
        </p>
        <Space className="settings-form-actions" wrap>
          <Button type="primary" onClick={() => onOpenWorkspace("validation")}>
            {L("generated.checkDeployment")}
          </Button>
          <Button onClick={() => onOpenWorkspace("assets")}>{L("generated.assetTools")}</Button>
        </Space>
      </div>
    </Panel>
  );
}
