import { Button, Form, Input, Segmented, Space } from "antd";

import { Badge, Panel } from "../../components/ui";
import { AdvancedSection } from "../../components/product-workspace";
import { ModelProviderCheckSummary, McpConnectorFormPanel, McpConnectorList, McpSchemaReviewPanel, RoleAdvancedFields, RoleProfileSummary, getBackendOptions, getProviderPresetMap } from "./settings-detail-panels";
import type { Locale } from "../../i18n";
import type { ModelAgentRole, ModelProviderCapabilityCatalog, ModelProviderCheckResponse, ModelProviderStatus, RoleModelProviderStatus } from "../../types";
import {
  MODEL_AGENT_ROLES,
  PRODUCT_PROVIDER_PRESETS,
  RISK_MODE_DESCRIPTIONS,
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
      aria-label={L("设置分组", "Settings sections")}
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
    <Panel id="settings-connection" title={L("控制面连接", "Control Plane connection")} eyebrow={L("运行入口", "Runtime entry")} span="span-12">
      <div className="connection-board">
        <section className="settings-card strong">
          <div className="settings-section-head">
            <div>
              <p className="eyebrow">{L("API 地址", "API Base")}</p>
              <h3>{health?.status === "ok" ? L("控制面已连接", "Control Plane connected") : L("等待连接控制面", "Waiting for Control Plane")}</h3>
            </div>
            <Badge tone={health?.status === "ok" ? "ok" : "warn"}>
              {health?.status === "ok" ? L("在线", "online") : L("离线", "offline")}
            </Badge>
          </div>
          <Form layout="vertical" size="large" className="settings-antd-form">
            <SettingsFormGrid>
              <Form.Item label={L("控制面地址", "Control Plane URL")}>
                <Input value={apiBaseDraft} placeholder="http://127.0.0.1:8765" onChange={(event) => setApiBaseDraft(event.target.value)} />
              </Form.Item>
              <Form.Item label={L("当前连接", "Current connection")}>
                <Input value={apiBase || L("同源模式", "same-origin")} readOnly />
              </Form.Item>
            </SettingsFormGrid>
          </Form>
          <Space className="settings-form-actions" wrap>
            <Button type="primary" onClick={saveApiBase}>
              {L("保存并重连", "Save and reconnect")}
            </Button>
            <Button onClick={() => runAction(refreshGlobal, L("刷新控制面状态失败", "Refresh Control Plane failed"))}>
              {L("刷新状态", "Refresh status")}
            </Button>
            <Button onClick={() => onOpenWorkspace("cockpit")}>
              {L("返回 Agent 对话", "Back to Agent cockpit")}
            </Button>
          </Space>
          {!health ? (
            <p className="muted">
              {L(
                "如果只启动了前端预览，请先启动控制面 API；默认地址是 http://127.0.0.1:8765。修改后刷新状态即可。",
                "If only the Web preview is running, start the Control Plane API first. The default URL is http://127.0.0.1:8765.",
              )}
            </p>
          ) : null}
        </section>
        <section className="settings-card">
          <div className="settings-mini-metrics">
            <span>{storageBackendLabel(systemStatus?.runtime?.database_mode, locale)}</span>
            <span>
              {systemStatus?.knowledge?.embedding_configured
                ? `${systemStatus.knowledge.embedding_provider}/${systemStatus.knowledge.embedding_model || "-"}`
                : L("向量模型未启用", "Embedding disabled")}
            </span>
            <span>
              {systemStatus?.tools?.missing_count ?? 0} {L("缺失工具", "missing tools")}
            </span>
          </div>
          <div className="setup-checklist">
            {[
              {
                label: L("模型供应商", "Model provider"),
                ok: Boolean(systemStatus?.model?.configured || modelProvider?.configured),
                detail: modelProvider ? `${modelProvider.provider}/${modelProvider.model}` : L("尚未配置", "not configured"),
              },
              {
                label: L("持久化数据库", "Persistent database"),
                ok: Boolean(systemStatus?.runtime?.database_configured),
                detail: storageBackendLabel(systemStatus?.runtime?.database_mode, locale),
              },
              {
                label: "Knowledge / RAG",
                ok: Boolean(systemStatus?.knowledge?.source_count),
                detail: `${systemStatus?.knowledge?.source_count ?? knowledgeCatalog.length} ${L("个来源", "sources")}`,
              },
              {
                label: L("Kali 工具", "Kali tools"),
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
              <strong>{L("建议动作", "Recommended actions")}</strong>
              {systemStatus.recommended_actions.slice(0, 3).map((action) => (
                <p key={action}>{settingsActionLabel(action, locale)}</p>
              ))}
            </div>
          ) : null}
          {passiveTools.length || webTools.length ? (
            <AdvancedSection title={L("工具统计", "Tool summary")} className="compact-advanced">
              <div className="settings-mini-metrics">
                <span>{passiveTools.length} OSINT</span>
                <span>{webTools.length} Web</span>
                <span>{webTools.filter((tool) => tool.available).length} {L("可用", "available")}</span>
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
    <Panel id="settings-risk" title={L("风险模式", "Risk mode")} eyebrow={L("执行边界", "Execution boundary")} span="span-12">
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
                <span>{RISK_MODE_DESCRIPTIONS[mode as keyof typeof RISK_MODE_DESCRIPTIONS]?.[locale] || mode}</span>
              </div>
              <Badge tone={selected ? "ok" : "neutral"}>{selected ? L("当前模式", "Current") : L("可选择", "Available")}</Badge>
            </Button>
          );
        })}
      </div>
      <p className="muted product-help-inline">
        {L(
          "风险模式只决定平台如何处理 Agent 提出的执行动作；授权边界仍由用户给定的 Scope 控制。",
          "Risk mode controls how the platform handles Agent-proposed execution. The authorized boundary is still defined by operator Scope.",
        )}
      </p>
    </Panel>
  );
}

export function McpConnectorSettings({
  L,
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
    <Panel id="settings-mcp" title={L("外部 MCP 连接器", "External MCP connectors")} eyebrow={L("MCP 客户端", "MCP client")} span="span-12">
      <div className="settings-section-head">
        <div>
          <h3>{L("用户提供的外部能力", "Operator-provided external tools")}</h3>
          <p className="muted">
            {L(
              "Kali 本地安全工具、shell、文件、Knowledge 和网页获取属于内置 Tool Runtime；MCP 只用于接入外部服务。",
              "Kali local security tools, shell, files, Knowledge and webpage retrieval are native Tool Runtime capabilities; MCP is for external services.",
            )}
          </p>
        </div>
        <Badge tone={mcpConnectorConfig?.source === "runtime_config" ? "ok" : "neutral"}>{configSourceLabel(mcpConnectorConfig?.source, locale)}</Badge>
      </div>
      <div className="settings-mini-metrics">
        <span>
          {String(mcpMetrics.connector_count || 0)} {L("连接器", "connectors")}
        </span>
        <span>
          {String(mcpMetrics.enabled_count || 0)} {L("已启用", "enabled")}
        </span>
        <span>
          {String(mcpMetrics.tool_schema_approved_count || 0)} {L("已审核工具", "approved tools")}
        </span>
      </div>
      <div className="mcp-settings-layout">
        <McpConnectorList
          L={L}
          locale={locale}
          mcpConnectors={mcpConnectors}
          selectedMcpConnectorId={selectedMcpConnectorId}
          setSelectedMcpConnectorId={setSelectedMcpConnectorId}
          setMcpConnectorForm={setMcpConnectorForm}
        />
        <section className="settings-card">
          <McpConnectorFormPanel
            L={L}
            mcpConnectorForm={mcpConnectorForm}
            setMcpConnectorForm={setMcpConnectorForm}
            runAction={runAction}
            saveMcpConnector={saveMcpConnector}
            probeMcpConnector={probeMcpConnector}
            deleteMcpConnector={deleteMcpConnector}
          />
          <McpSchemaReviewPanel
            L={L}
            locale={locale}
            mcpProbeResult={mcpProbeResult}
            mcpToolSchemaForm={mcpToolSchemaForm}
            setMcpToolSchemaForm={setMcpToolSchemaForm}
            mcpToolCallForm={mcpToolCallForm}
            setMcpToolCallForm={setMcpToolCallForm}
            mcpSchemaReviewStatuses={mcpSchemaReviewStatuses}
            runAction={runAction}
            importMcpToolSchema={importMcpToolSchema}
            reviewMcpToolSchema={reviewMcpToolSchema}
            callExternalMcpTool={callExternalMcpTool}
          />
        </section>
      </div>
    </Panel>
  );
}

export function KnowledgeRuntimeSettings({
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
    <Panel id="settings-knowledge" title={L("Knowledge 与向量索引", "Knowledge & Embedding")} eyebrow="RAG" span="span-12">
      <div className="settings-card compact">
        <div className="settings-mini-metrics">
          <span>
            {knowledgeCatalog.length} {L("知识源", "sources")}
          </span>
          <span>
            {knowledgeCatalog.filter((entry) => entry.source.status === "active").length} {L("启用", "active")}
          </span>
          <span>
            {knowledgeHits.length} {L("命中", "hits")}
          </span>
        </div>
        <div className="soft-result-card">
          <strong>{L("索引状态", "Index status")}</strong>
          <span>
            {latestKnowledgeIndex
              ? `${storageBackendLabel(latestKnowledgeIndex.backend, locale)} · ${latestKnowledgeIndex.chunk_count} ${L("片段", "chunks")} · ${
                  latestKnowledgeIndex.embedding_provider || L("无向量模型", "no embedding")
                }/${latestKnowledgeIndex.embedding_model || "-"}`
              : L("尚未运行索引", "No index run yet")}
          </span>
        </div>
        <p className="muted">
          {L(
            "Knowledge 默认参与 Agent 上下文；导入、网页引用、版本和重建索引在知识库页面维护。",
            "Knowledge is loaded by default into Agent context; sources, webpage citations, versions and reindexing are managed on the Knowledge page.",
          )}
        </p>
        <Space className="settings-form-actions" wrap>
          <Button type="primary" onClick={() => onOpenWorkspace("knowledge")}>
            {L("打开知识库", "Open Knowledge")}
          </Button>
          <Button onClick={() => runAction(reindexKnowledge, L("重建知识索引失败", "Reindex knowledge failed"))}>{L("重建索引", "Reindex")}</Button>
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
    <Panel id="settings-tools" title={L("Kali 工具环境", "Kali tools")} eyebrow={L("内置工具运行时", "Native Tool Runtime")} span="span-12">
      <div className="settings-card compact">
        <div className="settings-mini-metrics">
          <span>{passiveTools.length} OSINT</span>
          <span>{webTools.length} Web</span>
          <span>
            {readiness?.metrics?.missing_tool_count || 0} {L("缺失", "missing")}
          </span>
        </div>
        <p className="muted">
          {L(
            "扫描器、shell、文件读写和网页获取都是内置工具能力，由 Tool Runtime 按 Agent 决策调度。",
            "Scanners, shell, file IO and webpage retrieval are native Tool Runtime capabilities scheduled by Agent decisions.",
          )}
        </p>
        <Space className="settings-form-actions" wrap>
          <Button type="primary" onClick={() => onOpenWorkspace("validation")}>
            {L("检查部署环境", "Check deployment")}
          </Button>
          <Button onClick={() => onOpenWorkspace("assets")}>{L("查看资产工具", "Asset tools")}</Button>
        </Space>
      </div>
    </Panel>
  );
}
