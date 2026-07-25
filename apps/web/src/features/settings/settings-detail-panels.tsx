import { Button, Form, Input, InputNumber, Select, Space, Switch } from "antd";

import { AdvancedSection } from "../../components/product-workspace";
import type { Locale } from "../../i18n";
import type { ModelProviderCapabilityCatalog, ModelProviderCheckResponse, RoleModelProviderStatus } from "../../types";
import { providerFamilyLabel, shortStatusLabel, type ApiProviderPreset } from "./settings-support";
import type { L10n, McpConnectorForm, McpToolCallForm, McpToolSchemaForm, RoleModelForm, RunAction, SettingsPageProps } from "./settings-types";
import { SettingsFormGrid } from "./SettingsFormGrid";

type ProviderPresetMap = Map<string, ApiProviderPreset>;

export function ModelProviderCheckSummary({
  L,
  locale,
  modelProviderCheck,
}: {
  L: L10n;
  locale: Locale;
  modelProviderCheck: ModelProviderCheckResponse;
}) {
  return (
    <div className="soft-result-card">
      <strong>{L("最近检查", "Last check")}</strong>
      <span>
        {modelProviderCheck.capability.provider}/{modelProviderCheck.capability.model} · {modelProviderCheck.live_probe ? L("实时", "live") : L("静态", "static")} ·{" "}
        {shortStatusLabel(modelProviderCheck.probe_status, locale)}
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
  L,
  locale,
  selectedRoleProfile,
}: {
  L: L10n;
  locale: Locale;
  selectedRoleProfile: RoleModelProviderStatus;
}) {
  return (
    <div className="soft-result-card">
      <span>
        {selectedRoleProfile.provider}/{selectedRoleProfile.model} · {providerFamilyLabel(selectedRoleProfile.resolved_backend, locale)}
      </span>
      <small>
        {L("预算", "Budget")} {selectedRoleProfile.per_run_token_budget || "-"} tokens · {L("工具调用", "tool calls")} {selectedRoleProfile.max_tool_calls ?? "-"} ·{" "}
        {L("备用路线", "fallback")} {selectedRoleProfile.fallback_configured_count}/{selectedRoleProfile.fallback_count}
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
        <Form.Item label={L("接入方式", "Backend")}>
          <Select
            value={roleModelForm.backend}
            onChange={(value) => setRoleModelForm({ ...roleModelForm, backend: value })}
            options={[
              { value: "", label: L("继承 / 自动", "inherit / auto") },
              ...backendOptions.map((backend) => ({ value: backend, label: providerFamilyLabel(backend, locale) })),
            ]}
          />
        </Form.Item>
        <Form.Item label={L("服务地址", "Base URL")}>
          <Input value={roleModelForm.baseUrl} onChange={(event) => setRoleModelForm({ ...roleModelForm, baseUrl: event.target.value })} />
        </Form.Item>
        <Form.Item label={L("接口路径", "API Path")}>
          <Input value={roleModelForm.apiPath} onChange={(event) => setRoleModelForm({ ...roleModelForm, apiPath: event.target.value })} />
        </Form.Item>
        <Form.Item label={L("密钥变量名", "API key environment")}>
          <Input
            placeholder={roleModelForm.inheritDefault ? L("留空继承默认变量", "blank = inherit env") : "ROLE_MODEL_API_KEY"}
            value={roleModelForm.authEnv}
            onChange={(event) => setRoleModelForm({ ...roleModelForm, authEnv: event.target.value })}
          />
        </Form.Item>
        <NumberField label="Temperature" value={roleModelForm.temperature} min={0} max={2} step={0.05} onChange={(value) => setRoleModelForm({ ...roleModelForm, temperature: value })} />
        <NumberField label={L("上下文窗口", "Max context tokens")} value={roleModelForm.maxContextTokens} min={1024} onChange={(value) => setRoleModelForm({ ...roleModelForm, maxContextTokens: value })} />
        <NumberField label={L("最大输出", "Max output tokens")} value={roleModelForm.maxOutputTokens} min={128} onChange={(value) => setRoleModelForm({ ...roleModelForm, maxOutputTokens: value })} />
        <NumberField label={L("单任务预算", "Per-run token budget")} value={roleModelForm.perRunTokenBudget} min={1024} onChange={(value) => setRoleModelForm({ ...roleModelForm, perRunTokenBudget: value })} />
        <NumberField label={L("最大工具调用", "Max tool calls")} value={roleModelForm.maxToolCalls} min={0} onChange={(value) => setRoleModelForm({ ...roleModelForm, maxToolCalls: value })} />
        <Form.Item label={L("清空角色密钥", "Clear role key")}>
          <Select
            value={roleModelForm.clearApiKey ? "true" : "false"}
            onChange={(value) => setRoleModelForm({ ...roleModelForm, clearApiKey: value === "true" })}
            options={[
              { value: "false", label: L("保留当前密钥", "Keep current secret") },
              { value: "true", label: L("保存时清空", "Clear on save") },
            ]}
          />
        </Form.Item>
      </SettingsFormGrid>
      <Form.Item label={L("备用路线 JSON", "Fallback chain JSON")}>
        <Input.TextArea autoSize={{ minRows: 4, maxRows: 10 }} spellCheck={false} value={roleModelForm.fallbackChainJson} onChange={(event) => setRoleModelForm({ ...roleModelForm, fallbackChainJson: event.target.value })} />
      </Form.Item>
      <Form.Item label={L("备注", "Notes")}>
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
  L,
  locale,
  mcpConnectors,
  selectedMcpConnectorId,
  setSelectedMcpConnectorId,
  setMcpConnectorForm,
}: {
  L: L10n;
  locale: Locale;
  mcpConnectors: SettingsPageProps["mcpConnectors"];
  selectedMcpConnectorId: string;
  setSelectedMcpConnectorId: SettingsPageProps["setSelectedMcpConnectorId"];
  setMcpConnectorForm: SettingsPageProps["setMcpConnectorForm"];
}) {
  return (
    <div className="connector-list">
      <Button
        htmlType="button"
        className={!selectedMcpConnectorId ? "selected" : ""}
        onClick={() => {
          setSelectedMcpConnectorId("");
          setMcpConnectorForm((current: McpConnectorForm) => ({ ...current, serverId: "", enabled: false }));
        }}
      >
        + {L("新连接器", "New connector")}
      </Button>
      {mcpConnectors.map((connector) => (
        <Button type="text" key={connector.server_id} className={selectedMcpConnectorId === connector.server_id ? "selected" : ""} onClick={() => setSelectedMcpConnectorId(connector.server_id)}>
          <strong>{connector.server_id}</strong>
          <span>
            {connector.transport} · {shortStatusLabel(connector.availability, locale)}
          </span>
        </Button>
      ))}
    </div>
  );
}

export function McpConnectorFormPanel({
  L,
  mcpConnectorForm,
  setMcpConnectorForm,
  runAction,
  saveMcpConnector,
  probeMcpConnector,
  deleteMcpConnector,
}: {
  L: L10n;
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
          <Form.Item label={L("连接器名称", "Connector name")}><Input value={mcpConnectorForm.serverId} onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, serverId: event.target.value })} /></Form.Item>
          <Form.Item label={L("连接方式", "Transport")}><Select value={mcpConnectorForm.transport} onChange={(value) => setMcpConnectorForm({ ...mcpConnectorForm, transport: value })} options={[{ value: "stdio", label: "stdio" }, { value: "http", label: "HTTP" }]} /></Form.Item>
          <Form.Item label={L("风险标记", "Risk")}><Select value={mcpConnectorForm.riskLevel} onChange={(value) => setMcpConnectorForm({ ...mcpConnectorForm, riskLevel: value })} options={[{ value: "low", label: L("低", "Low") }, { value: "medium", label: L("中", "Medium") }, { value: "high", label: L("高", "High") }]} /></Form.Item>
          <Form.Item label={L("允许角色", "Allowed roles")}><Input placeholder="supervisor, web_asset_intelligence, host_pentest" value={mcpConnectorForm.allowedAgentRoles} onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, allowedAgentRoles: event.target.value })} /></Form.Item>
        </SettingsFormGrid>
      {mcpConnectorForm.transport === "stdio" ? (
        <AdvancedSection
          title={L("本地进程启动参数", "Local process command")}
          className="compact-advanced open-lite"
        >
          <Form.Item label={L("启动命令 JSON", "stdio command JSON")}><Input.TextArea autoSize={{ minRows: 3, maxRows: 8 }} spellCheck={false} value={mcpConnectorForm.commandJson} onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, commandJson: event.target.value })} /></Form.Item>
        </AdvancedSection>
      ) : (
        <Form.Item label={L("MCP 服务地址", "MCP HTTP URL")}><Input value={mcpConnectorForm.url} onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, url: event.target.value })} /></Form.Item>
      )}
      <div className="switch-grid">
        <div className="switch-field">
          <Switch size="small" checked={mcpConnectorForm.enabled} onChange={(checked) => setMcpConnectorForm({ ...mcpConnectorForm, enabled: checked })} />
          <span>{L("启用连接器", "Enable connector")}</span>
        </div>
        <div className="switch-field">
          <Switch size="small" checked={mcpConnectorForm.exposeToLlm} onChange={(checked) => setMcpConnectorForm({ ...mcpConnectorForm, exposeToLlm: checked })} />
          <span>{L("暴露给 LLM", "Expose to LLM")}</span>
        </div>
        <div className="switch-field">
          <Switch size="small" checked={mcpConnectorForm.requireSchemaReview} onChange={(checked) => setMcpConnectorForm({ ...mcpConnectorForm, requireSchemaReview: checked })} />
          <span>{L("需要 Schema 审核", "Require schema review")}</span>
        </div>
      </div>
      <Space wrap>
        <Button type="primary" onClick={() => runAction(saveMcpConnector, L("保存 MCP 连接器失败", "Save MCP connector failed"))}>
          {L("保存 MCP", "Save MCP")}
        </Button>
        <Button onClick={() => runAction(probeMcpConnector, L("探测 MCP 连接器失败", "Probe MCP connector failed"))}>{L("探测工具列表", "Probe tools/list")}</Button>
        <Button danger onClick={() => runAction(deleteMcpConnector, L("删除 MCP 连接器失败", "Delete MCP connector failed"))}>
          {L("删除", "Delete")}
        </Button>
      </Space>
      </Form>
    </>
  );
}

export function McpSchemaReviewPanel({
  L,
  locale,
  mcpProbeResult,
  mcpToolSchemaForm,
  setMcpToolSchemaForm,
  mcpToolCallForm,
  setMcpToolCallForm,
  mcpSchemaReviewStatuses,
  runAction,
  importMcpToolSchema,
  reviewMcpToolSchema,
  callExternalMcpTool,
}: {
  L: L10n;
  locale: Locale;
  mcpProbeResult: SettingsPageProps["mcpProbeResult"];
  mcpToolSchemaForm: McpToolSchemaForm;
  setMcpToolSchemaForm: SettingsPageProps["setMcpToolSchemaForm"];
  mcpToolCallForm: McpToolCallForm;
  setMcpToolCallForm: SettingsPageProps["setMcpToolCallForm"];
  mcpSchemaReviewStatuses: string[];
  runAction: RunAction;
  importMcpToolSchema: SettingsPageProps["importMcpToolSchema"];
  reviewMcpToolSchema: SettingsPageProps["reviewMcpToolSchema"];
  callExternalMcpTool: SettingsPageProps["callExternalMcpTool"];
}) {
  return (
    <AdvancedSection title={L("工具 Schema 审核与调用预览", "Tool schema review and call preview")} className="compact-advanced">
        <p className="muted">
          {L(
            "Schema 通过审核并显式暴露后，Agent 才能把外部 MCP 作为可调用工具纳入上下文。",
            "After schema review and explicit exposure, the Agent can include external MCP tools in its context.",
          )}
        </p>
        {mcpProbeResult ? (
          <div className="soft-result-card">
            <strong>{L("最近探测", "Last probe")}</strong>
            <span>
              {shortStatusLabel(mcpProbeResult.status, locale)} · {mcpProbeResult.tool_count} tools · {mcpProbeResult.duration_ms} ms
            </span>
          </div>
        ) : null}
        <Form layout="vertical" size="large" component="div" className="settings-antd-form">
          <SettingsFormGrid>
            <Form.Item label={L("工具名", "Tool name")}><Input value={mcpToolSchemaForm.toolName} onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, toolName: event.target.value })} /></Form.Item>
            <Form.Item label={L("审核状态", "Review status")}><Select value={mcpToolSchemaForm.reviewStatus} onChange={(value) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, reviewStatus: value })} options={mcpSchemaReviewStatuses.map((status) => ({ value: status, label: shortStatusLabel(status, locale) }))} /></Form.Item>
          </SettingsFormGrid>
          <Form.Item label={L("输入 Schema JSON", "Input schema JSON")}><Input.TextArea autoSize={{ minRows: 4, maxRows: 12 }} spellCheck={false} value={mcpToolSchemaForm.inputSchemaJson} onChange={(event) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, inputSchemaJson: event.target.value })} /></Form.Item>
        <div className="switch-grid">
          <div className="switch-field">
            <Switch size="small" checked={mcpToolSchemaForm.exposeToLlm} onChange={(checked) => setMcpToolSchemaForm({ ...mcpToolSchemaForm, exposeToLlm: checked })} />
            <span>{L("Schema 暴露给 LLM", "Expose schema to LLM")}</span>
          </div>
          <div className="switch-field">
            <Switch size="small" checked={mcpToolCallForm.dryRun} onChange={(checked) => setMcpToolCallForm({ ...mcpToolCallForm, dryRun: checked })} />
            <span>{L("调用预览模式", "Dry-run preview")}</span>
          </div>
        </div>
        <Space wrap>
          <Button onClick={() => runAction(importMcpToolSchema, L("导入 MCP 工具 Schema 失败", "Import MCP tool schema failed"))}>{L("导入 Schema", "Import schema")}</Button>
          <Button onClick={() => runAction(reviewMcpToolSchema, L("审核 MCP 工具 Schema 失败", "Review MCP tool schema failed"))}>{L("审核 Schema", "Review schema")}</Button>
          <Button type="primary" onClick={() => runAction(callExternalMcpTool, L("调用外部 MCP 工具失败", "External MCP tool call failed"))}>
            {mcpToolCallForm.dryRun ? L("预览 MCP 调用", "Preview MCP call") : L("执行已批准 MCP 工具", "Call approved MCP tool")}
          </Button>
        </Space>
        </Form>
    </AdvancedSection>
  );
}

export function getProviderPresetMap(modelProviderCapabilities: ModelProviderCapabilityCatalog | null): ProviderPresetMap {
  return new Map<string, ApiProviderPreset>((modelProviderCapabilities?.presets || []).map((preset) => [preset.provider, preset]));
}

export function getBackendOptions(modelProviderCapabilities: ModelProviderCapabilityCatalog | null) {
  return modelProviderCapabilities?.supported_backends?.length ? modelProviderCapabilities.supported_backends : ["auto", "litellm", "legacy_openai_compatible", "ollama_legacy"];
}
