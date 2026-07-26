import { Button, Form, Input, InputNumber, Select, Space, Switch, Tag } from "antd";

import { AdvancedSection } from "../../components/product-workspace";
import { Badge, Empty } from "../../components/ui";
import type { Locale } from "../../i18n";
import type { ModelProviderCapabilityCatalog, ModelProviderCheckResponse, RoleModelProviderStatus } from "../../types";
import { providerFamilyLabel, shortStatusLabel, type ApiProviderPreset } from "./settings-support";
import type { L10n, McpConnectorForm, McpToolCallForm, McpToolSchemaForm, RoleModelForm, RunAction, SettingsPageProps } from "./settings-types";
import { SettingsFormGrid } from "./SettingsFormGrid";

type ProviderPresetMap = Map<string, ApiProviderPreset>;

export function ModelProviderCheckSummary({
  t,
  locale,
  modelProviderCheck,
}: {
  t: SettingsPageProps["t"];
  locale: Locale;
  modelProviderCheck: ModelProviderCheckResponse;
}) {
  return (
    <div className="soft-result-card">
      <strong>{t("settings.model.lastCheck")}</strong>
      <span>
        {modelProviderCheck.capability.provider}/{modelProviderCheck.capability.model} · {modelProviderCheck.live_probe ? t("settings.model.live") : t("settings.model.static")} ·{" "}
        {shortStatusLabel(modelProviderCheck.probe_status, t)}
      </span>
      {modelProviderCheck.probe_error ? (
        <p>
          {modelProviderCheck.probe_error_type || "error"}: {modelProviderCheck.probe_error}
        </p>
      ) : null}
    </div>
  );
}

export function RoleProfileSummary({
  t,
  locale,
  selectedRoleProfile,
}: {
  t: SettingsPageProps["t"];
  locale: Locale;
  selectedRoleProfile: RoleModelProviderStatus;
}) {
  return (
    <div className="soft-result-card">
      <span>
        {selectedRoleProfile.provider}/{selectedRoleProfile.model} · {providerFamilyLabel(selectedRoleProfile.resolved_backend, t)}
      </span>
      <small>
        {t("settings.roles.summaryBudget")} {selectedRoleProfile.per_run_token_budget || "-"} tokens · {t("settings.roles.toolCalls")} {selectedRoleProfile.max_tool_calls ?? "-"} ·{" "}
        {t("settings.roles.fallback")} {selectedRoleProfile.fallback_configured_count}/{selectedRoleProfile.fallback_count}
      </small>
    </div>
  );
}

export function RoleAdvancedFields({
  L,
  locale,
  backendOptions,
  roleModelForm,
  setRoleModelForm,
}: {
  L: L10n;
  locale: Locale;
  backendOptions: string[];
  roleModelForm: RoleModelForm;
  setRoleModelForm: (value: RoleModelForm) => void;
}) {
  return (
    <>
      <SettingsFormGrid>
        <Form.Item label={L("generated.backend.4319c19e")}>
          <Select
            value={roleModelForm.backend}
            onChange={(value) => setRoleModelForm({ ...roleModelForm, backend: value })}
            options={[
              { value: "", label: L("generated.inheritAuto") },
              ...backendOptions.map((backend) => ({ value: backend, label: providerFamilyLabel(backend, L) })),
            ]}
          />
        </Form.Item>
        <Form.Item label={L("generated.baseUrl")}>
          <Input value={roleModelForm.baseUrl} onChange={(event) => setRoleModelForm({ ...roleModelForm, baseUrl: event.target.value })} />
        </Form.Item>
        <Form.Item label={L("generated.apiPath")}>
          <Input value={roleModelForm.apiPath} onChange={(event) => setRoleModelForm({ ...roleModelForm, apiPath: event.target.value })} />
        </Form.Item>
        <Form.Item label={L("generated.apiKeyEnvironment")}>
          <Input
            placeholder={roleModelForm.inheritDefault ? L("generated.blankInheritEnv") : "ROLE_MODEL_API_KEY"}
            value={roleModelForm.authEnv}
            onChange={(event) => setRoleModelForm({ ...roleModelForm, authEnv: event.target.value })}
          />
        </Form.Item>
        <NumberField label="Temperature" value={roleModelForm.temperature} min={0} max={2} step={0.05} onChange={(value) => setRoleModelForm({ ...roleModelForm, temperature: value })} />
        <NumberField label={L("generated.maxContextTokens")} value={roleModelForm.maxContextTokens} min={1024} onChange={(value) => setRoleModelForm({ ...roleModelForm, maxContextTokens: value })} />
        <NumberField label={L("generated.maxOutputTokens")} value={roleModelForm.maxOutputTokens} min={128} onChange={(value) => setRoleModelForm({ ...roleModelForm, maxOutputTokens: value })} />
        <NumberField label={L("generated.perRunTokenBudget")} value={roleModelForm.perRunTokenBudget} min={1024} onChange={(value) => setRoleModelForm({ ...roleModelForm, perRunTokenBudget: value })} />
        <NumberField label={L("generated.maxToolCalls")} value={roleModelForm.maxToolCalls} min={0} onChange={(value) => setRoleModelForm({ ...roleModelForm, maxToolCalls: value })} />
        <Form.Item label={L("generated.clearRoleKey")}>
          <Select
            value={roleModelForm.clearApiKey ? "true" : "false"}
            onChange={(value) => setRoleModelForm({ ...roleModelForm, clearApiKey: value === "true" })}
            options={[
              { value: "false", label: L("generated.keepCurrentSecret") },
              { value: "true", label: L("generated.clearOnSave") },
            ]}
          />
        </Form.Item>
      </SettingsFormGrid>
      <Form.Item label={L("generated.fallbackChainJson")}>
        <Input.TextArea autoSize={{ minRows: 4, maxRows: 10 }} spellCheck={false} value={roleModelForm.fallbackChainJson} onChange={(event) => setRoleModelForm({ ...roleModelForm, fallbackChainJson: event.target.value })} />
      </Form.Item>
      <Form.Item label={L("generated.notes")}>
        <Input.TextArea autoSize={{ minRows: 2, maxRows: 6 }} value={roleModelForm.notes} onChange={(event) => setRoleModelForm({ ...roleModelForm, notes: event.target.value })} />
      </Form.Item>
    </>
  );
}

function NumberField({ label, value, min, max, step, onChange }: { label: string; value: string; min?: number; max?: number; step?: number; onChange: (value: string) => void }) {
  return (
    <Form.Item label={label}>
      <InputNumber style={{ width: "100%" }} min={min} max={max} step={step} value={value === "" ? null : Number(value)} onChange={(next) => onChange(next === null ? "" : String(next))} />
    </Form.Item>
  );
}

export function McpConnectorList({
  t,
  locale,
  mcpConnectors,
  selectedMcpConnectorId,
  setSelectedMcpConnectorId,
  setMcpConnectorForm,
}: {
  t: SettingsPageProps["t"];
  locale: Locale;
  mcpConnectors: SettingsPageProps["mcpConnectors"];
  selectedMcpConnectorId: string;
  setSelectedMcpConnectorId: SettingsPageProps["setSelectedMcpConnectorId"];
  setMcpConnectorForm: SettingsPageProps["setMcpConnectorForm"];
}) {
  return (
    <div className="connector-list-panel">
      <Button
        htmlType="button"
        block
        className={`connector-create-button ${!selectedMcpConnectorId ? "selected" : ""}`}
        onClick={() => {
          setSelectedMcpConnectorId("");
          setMcpConnectorForm((current: McpConnectorForm) => ({ ...current, serverId: "", enabled: false }));
        }}
      >
        + {t("settings.mcp.newConnector")}
      </Button>
      {!mcpConnectors.length ? <Empty>{t("settings.mcp.empty")}</Empty> : null}
      {mcpConnectors.length ? (
        <div className="connector-list" role="list">
          {mcpConnectors.map((connector) => {
          const selected = selectedMcpConnectorId === connector.server_id;
          return (
            <div
              key={connector.server_id}
              className={`connector-list-item ${selected ? "selected" : ""}`}
              role="button"
              tabIndex={0}
              onClick={() => setSelectedMcpConnectorId(connector.server_id)}
              onKeyDown={(event) => {
                if (event.key === "Enter" || event.key === " ") {
                  event.preventDefault();
                  setSelectedMcpConnectorId(connector.server_id);
                }
              }}
            >
              <div className="connector-list-main">
                <strong>{connector.server_id}</strong>
                <span>{connector.transport}</span>
              </div>
              <Tag color={connector.availability === "ok" ? "success" : "default"}>{shortStatusLabel(connector.availability, t)}</Tag>
            </div>
          );
          })}
        </div>
      ) : null}
    </div>
  );
}

export function McpConnectorFormPanel({
  t,
  mcpConnectorForm,
  setMcpConnectorForm,
  runAction,
  saveMcpConnector,
  probeMcpConnector,
  deleteMcpConnector,
}: {
  t: SettingsPageProps["t"];
  mcpConnectorForm: McpConnectorForm;
  setMcpConnectorForm: SettingsPageProps["setMcpConnectorForm"];
  runAction: RunAction;
  saveMcpConnector: SettingsPageProps["saveMcpConnector"];
  probeMcpConnector: SettingsPageProps["probeMcpConnector"];
  deleteMcpConnector: SettingsPageProps["deleteMcpConnector"];
}) {
  return (
    <>
      <Form layout="vertical" size="large" component="div" className="settings-antd-form">
        <SettingsFormGrid>
          <Form.Item label={t("settings.mcp.connectorName")}><Input value={mcpConnectorForm.serverId} onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, serverId: event.target.value })} /></Form.Item>
          <Form.Item label={t("settings.mcp.transport")}><Select value={mcpConnectorForm.transport} onChange={(value) => setMcpConnectorForm({ ...mcpConnectorForm, transport: value })} options={[{ value: "stdio", label: "stdio" }, { value: "http", label: "HTTP" }]} /></Form.Item>
          <Form.Item label={t("settings.mcp.risk")}><Select value={mcpConnectorForm.riskLevel} onChange={(value) => setMcpConnectorForm({ ...mcpConnectorForm, riskLevel: value })} options={[{ value: "low", label: t("settings.mcp.low") }, { value: "medium", label: t("settings.mcp.medium") }, { value: "high", label: t("settings.mcp.high") }]} /></Form.Item>
          <Form.Item label={t("settings.mcp.allowedRoles")}><Input placeholder="supervisor, web_asset_intelligence, host_pentest" value={mcpConnectorForm.allowedAgentRoles} onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, allowedAgentRoles: event.target.value })} /></Form.Item>
        </SettingsFormGrid>
      {mcpConnectorForm.transport === "stdio" ? (
        <AdvancedSection
          title={t("settings.mcp.localCommand")}
          className="compact-advanced open-lite"
        >
          <Form.Item label={t("settings.mcp.commandJson")}><Input.TextArea autoSize={{ minRows: 3, maxRows: 8 }} spellCheck={false} value={mcpConnectorForm.commandJson} onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, commandJson: event.target.value })} /></Form.Item>
        </AdvancedSection>
      ) : (
        <Form.Item label={t("settings.mcp.httpUrl")}><Input value={mcpConnectorForm.url} onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, url: event.target.value })} /></Form.Item>
      )}
      <div className="switch-grid">
        <div className="switch-field">
          <Switch size="small" checked={mcpConnectorForm.enabled} onChange={(checked) => setMcpConnectorForm({ ...mcpConnectorForm, enabled: checked })} />
          <span>{t("settings.mcp.enableConnector")}</span>
        </div>
        <div className="switch-field">
          <Switch size="small" checked={mcpConnectorForm.exposeToLlm} onChange={(checked) => setMcpConnectorForm({ ...mcpConnectorForm, exposeToLlm: checked })} />
          <span>{t("settings.mcp.exposeToLlm")}</span>
        </div>
        <div className="switch-field">
          <Switch size="small" checked={mcpConnectorForm.requireSchemaReview} onChange={(checked) => setMcpConnectorForm({ ...mcpConnectorForm, requireSchemaReview: checked })} />
          <span>{t("settings.mcp.requireSchemaReview")}</span>
        </div>
      </div>
      <Space wrap>
        <Button type="primary" onClick={() => runAction(saveMcpConnector, t("settings.mcp.saveFailed"))}>
          {t("settings.mcp.save")}
        </Button>
        <Button onClick={() => runAction(probeMcpConnector, t("settings.mcp.probeFailed"))}>{t("settings.mcp.probe")}</Button>
        <Button danger onClick={() => runAction(deleteMcpConnector, t("settings.mcp.deleteFailed"))}>
          {t("common.delete")}
        </Button>
      </Space>
      </Form>
    </>
  );
}

export function McpSchemaReviewPanel({
  L,
  locale,
  riskModes,
  riskModeLabel,
  mcpProbeResult,
  mcpToolSchemaForm,
  setMcpToolSchemaForm,
  mcpToolCallForm,
  setMcpToolCallForm,
  mcpToolCallResult,
  mcpSchemaReviewStatuses,
  runAction,
  importMcpToolSchema,
  reviewMcpToolSchema,
  callExternalMcpTool,
}: {
  L: L10n;
  locale: Locale;
  riskModes: SettingsPageProps["riskModes"];
  riskModeLabel: SettingsPageProps["riskModeLabel"];
  mcpProbeResult: SettingsPageProps["mcpProbeResult"];
  mcpToolSchemaForm: McpToolSchemaForm;
  setMcpToolSchemaForm: SettingsPageProps["setMcpToolSchemaForm"];
  mcpToolCallForm: McpToolCallForm;
  setMcpToolCallForm: SettingsPageProps["setMcpToolCallForm"];
  mcpToolCallResult: SettingsPageProps["mcpToolCallResult"];
  mcpSchemaReviewStatuses: string[];
  runAction: RunAction;
  importMcpToolSchema: SettingsPageProps["importMcpToolSchema"];
  reviewMcpToolSchema: SettingsPageProps["reviewMcpToolSchema"];
  callExternalMcpTool: SettingsPageProps["callExternalMcpTool"];
}) {
  return (
    <section className="settings-card mcp-review-card">
        <div className="settings-section-head">
          <div>
            <p className="eyebrow">{L("generated.toolReview")}</p>
            <h3>{L("generated.schemaReviewAndCallPreview")}</h3>
          </div>
          <Badge tone={mcpToolSchemaForm.exposeToLlm ? "ok" : "neutral"}>
            {mcpToolSchemaForm.exposeToLlm ? L("generated.exposedToLlm") : L("generated.notExposed")}
          </Badge>
        </div>
        {mcpProbeResult ? (
          <div className="soft-result-card">
            <strong>{L("generated.lastProbe")}</strong>
            <span>
              {shortStatusLabel(mcpProbeResult.status, L)} · {mcpProbeResult.tool_count} tools · {mcpProbeResult.duration_ms} ms
            </span>
          </div>
        ) : null}
        {mcpToolCallResult ? (
          <div className="soft-result-card">
            <strong>{L("generated.lastCall")}</strong>
            <span>
              {mcpToolCallResult.tool_id} · {shortStatusLabel(mcpToolCallResult.status, L)} · {shortStatusLabel(mcpToolCallResult.decision, L)} · {riskModeLabel(mcpToolCallResult.risk_mode)}
            </span>
            {mcpToolCallResult.error ? <p>{mcpToolCallResult.error}</p> : null}
          </div>
        ) : null}
        <Form layout="vertical" size="large" component="div" className="settings-antd-form">
          <SettingsFormGrid>
            <Form.Item label={L("generated.toolName")}><Input value={mcpToolSchemaForm.toolName} onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, toolName: event.target.value })} /></Form.Item>
            <Form.Item label={L("generated.reviewStatus")}><Select value={mcpToolSchemaForm.reviewStatus} onChange={(value) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, reviewStatus: value })} options={mcpSchemaReviewStatuses.map((status) => ({ value: status, label: shortStatusLabel(status, L) }))} /></Form.Item>
            <Form.Item label={L("generated.callRiskMode")}>
              <Select
                value={mcpToolCallForm.riskMode}
                onChange={(value) => setMcpToolCallForm({ ...mcpToolCallForm, riskMode: value })}
                options={riskModes.map((mode) => ({ value: mode, label: riskModeLabel(mode) }))}
              />
            </Form.Item>
            <Form.Item label={L("generated.agentRole")}>
              <Select
                value={mcpToolCallForm.agentRole}
                onChange={(value) => setMcpToolCallForm({ ...mcpToolCallForm, agentRole: value })}
                options={[
                  { value: "supervisor", label: "Supervisor" },
                  { value: "web_asset_intelligence", label: "Web Asset" },
                  { value: "host_pentest", label: "Host Pentest" },
                ]}
              />
            </Form.Item>
            <Form.Item label={L("generated.phaseContext")}>
              <Input value={mcpToolCallForm.currentPhase} onChange={(event) => setMcpToolCallForm({ ...mcpToolCallForm, currentPhase: event.target.value })} />
            </Form.Item>
            <Form.Item label={L("generated.timeoutSeconds.144c9d6e")}>
              <InputNumber style={{ width: "100%" }} min={1} max={120} value={Number(mcpToolCallForm.timeoutSeconds || 30)} onChange={(value) => setMcpToolCallForm({ ...mcpToolCallForm, timeoutSeconds: value === null ? "30" : String(value) })} />
            </Form.Item>
          </SettingsFormGrid>
          <Form.Item label={L("generated.inputSchemaJson")}><Input.TextArea autoSize={{ minRows: 4, maxRows: 12 }} spellCheck={false} value={mcpToolSchemaForm.inputSchemaJson} onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, inputSchemaJson: event.target.value })} /></Form.Item>
          <Form.Item label={L("generated.callArgumentsJson")}>
            <Input.TextArea autoSize={{ minRows: 3, maxRows: 10 }} spellCheck={false} value={mcpToolCallForm.argumentsJson} onChange={(event) => setMcpToolCallForm({ ...mcpToolCallForm, argumentsJson: event.target.value })} />
          </Form.Item>
          <Form.Item label={L("generated.callReason")}>
            <Input value={mcpToolCallForm.reason} onChange={(event) => setMcpToolCallForm({ ...mcpToolCallForm, reason: event.target.value })} />
          </Form.Item>
        <div className="switch-grid">
          <div className="switch-field">
            <Switch size="small" checked={mcpToolSchemaForm.exposeToLlm} onChange={(checked) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, exposeToLlm: checked })} />
            <span>{L("generated.exposeSchemaToLlm")}</span>
          </div>
          <div className="switch-field">
            <Switch size="small" checked={mcpToolCallForm.dryRun} onChange={(checked) => setMcpToolCallForm({ ...mcpToolCallForm, dryRun: checked })} />
            <span>{L("generated.dryRunPreview")}</span>
          </div>
          <div className="switch-field">
            <Switch size="small" checked={mcpToolCallForm.confirmed} onChange={(checked) => setMcpToolCallForm({ ...mcpToolCallForm, confirmed: checked })} />
            <span>{L("generated.approvedByOperator")}</span>
          </div>
        </div>
        <Space wrap>
          <Button onClick={() => runAction(importMcpToolSchema, L("generated.importMcpToolSchemaFailed"))}>{L("generated.importSchema")}</Button>
          <Button onClick={() => runAction(reviewMcpToolSchema, L("generated.reviewMcpToolSchemaFailed"))}>{L("generated.reviewSchema")}</Button>
          <Button type="primary" onClick={() => runAction(callExternalMcpTool, L("generated.externalMcpToolCallFailed"))}>
            {mcpToolCallForm.dryRun ? L("generated.previewMcpCall") : L("generated.callApprovedMcpTool")}
          </Button>
        </Space>
        </Form>
    </section>
  );
}

export function getProviderPresetMap(modelProviderCapabilities: ModelProviderCapabilityCatalog | null): ProviderPresetMap {
  return new Map<string, ApiProviderPreset>((modelProviderCapabilities?.presets || []).map((preset) => [preset.provider, preset]));
}

export function getBackendOptions(modelProviderCapabilities: ModelProviderCapabilityCatalog | null) {
  const supported = modelProviderCapabilities?.supported_backends || [];
  const preferred = ["auto", "litellm", "openai_compatible", "ollama", "recorded_replay"];
  const productBackends = preferred.filter((backend) => supported.includes(backend));
  return productBackends.length ? productBackends : preferred.slice(0, 2);
}
