import { Alert, Button, Descriptions, Form, Input, InputNumber, Menu, Popconfirm, Select, Space, Table, Tag, Typography } from "antd";
import type { TableColumnsType } from "antd";

import { PagedItems } from "../../components/paged-items";
import { AdvancedSection } from "../../components/product-workspace";
import { Empty } from "../../components/ui";
import { mcpCheckLabel } from "../../product/mcp-check-messages";
import { providerLabel } from "../../product/model-route";
import type { Locale } from "../../i18n";
import type { ModelProviderCapabilityCatalog, ModelProviderCheckResponse, RoleModelProviderStatus } from "../../types";
import { providerFamilyLabel, shortStatusLabel, type ApiProviderPreset } from "./settings-support";
import { credentialKeyLabel } from "./credential-labels";
import type { L10n, McpConnectorForm, RoleModelForm, RunAction, SettingsPageProps } from "./settings-types";
import { SettingsFormGrid } from "./SettingsFormGrid";

type ProviderPresetMap = Map<string, ApiProviderPreset>;

export function ModelProviderCheckSummary({
  t,
  modelProviderCheck,
}: {
  t: SettingsPageProps["t"];
  modelProviderCheck: ModelProviderCheckResponse;
}) {
  const checkStatus = modelProviderCheck.live_probe
    ? shortStatusLabel(modelProviderCheck.probe_status, t)
    : t("settings.model.connectionNotTested");
  return (
    <div className="soft-result-card">
      <strong>{t("settings.model.lastCheck")}</strong>
      <Space wrap size={[8, 4]}>
        <Typography.Text code>
          {providerLabel(modelProviderCheck.capability.provider)} · {modelProviderCheck.capability.model}
        </Typography.Text>
        <Tag color={modelProviderCheck.live_probe ? "processing" : "default"}>
          {modelProviderCheck.live_probe ? t("settings.model.live") : t("settings.model.static")}
        </Tag>
        <Tag color={modelProviderCheck.live_probe && modelProviderCheck.probe_status === "ok" ? "success" : "default"}>
          {checkStatus}
        </Tag>
      </Space>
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
        {providerLabel(selectedRoleProfile.provider)} · {selectedRoleProfile.model} ·{" "}
        {providerFamilyLabel(selectedRoleProfile.resolved_backend, t)}
      </span>
      <small>
        {t("settings.roles.summaryBudget")} {selectedRoleProfile.per_run_token_budget || "-"} tokens · {t("settings.roles.toolCalls")} {selectedRoleProfile.max_tool_calls ?? "-"} ·{" "}
        {t("settings.roles.contextWindow")} {selectedRoleProfile.context_window_tokens ?? "-"} · {t("settings.roles.fallback")} {selectedRoleProfile.fallback_configured_count}/{selectedRoleProfile.fallback_count}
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
        <NumberField label={L("generated.temperature")} value={roleModelForm.temperature} min={0} max={2} step={0.05} onChange={(value) => setRoleModelForm({ ...roleModelForm, temperature: value })} />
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

function mcpApprovalLabel(status: string | undefined, t: SettingsPageProps["t"]): string {
  if (status === "approved") return t("settings.mcp.approved");
  if (status === "rejected") return t("settings.mcp.rejected");
  return t("settings.mcp.pendingApproval");
}

export function McpConnectorList({
  t,
  mcpConnectors,
  selectedMcpConnectorId,
  setSelectedMcpConnectorId,
  setMcpConnectorForm,
}: {
  t: SettingsPageProps["t"];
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
          setMcpConnectorForm({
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
          });
        }}
      >
        + {t("settings.mcp.newConnector")}
      </Button>
      {!mcpConnectors.length ? <Empty>{t("settings.mcp.empty")}</Empty> : null}
      {mcpConnectors.length ? (
        <Menu
          className="connector-list"
          mode="inline"
          selectedKeys={selectedMcpConnectorId ? [selectedMcpConnectorId] : []}
          onClick={({ key }) => setSelectedMcpConnectorId(key)}
          items={mcpConnectors.map((connector) => ({
            key: connector.server_id,
            label: (
              <div className="connector-menu-label">
                <Typography.Text strong ellipsis={{ tooltip: connector.server_id }}>
                  {connector.server_id}
                </Typography.Text>
                <Space size={[4, 4]} wrap>
                  <Tag>{connector.transport}</Tag>
                  <Tag color={connector.approval_status === "approved" ? "success" : connector.approval_status === "rejected" ? "error" : "gold"}>
                    {mcpApprovalLabel(connector.approval_status, t)}
                  </Tag>
                  <Tag color={connector.availability === "configured" ? "success" : connector.availability === "invalid" ? "error" : "default"}>
                    {shortStatusLabel(connector.availability, t)}
                  </Tag>
                </Space>
              </div>
            ),
          }))}
        />
      ) : null}
    </div>
  );
}

export function McpConnectorFormPanel({
  t,
  connector,
  toolCount,
  mcpConnectorForm,
  setMcpConnectorForm,
  runAction,
  saveMcpConnector,
  probeMcpConnector,
  deleteMcpConnector,
}: {
  t: SettingsPageProps["t"];
  connector: SettingsPageProps["mcpConnectors"][number] | null;
  toolCount: number;
  mcpConnectorForm: McpConnectorForm;
  setMcpConnectorForm: SettingsPageProps["setMcpConnectorForm"];
  runAction: RunAction;
  saveMcpConnector: SettingsPageProps["saveMcpConnector"];
  probeMcpConnector: SettingsPageProps["probeMcpConnector"];
  deleteMcpConnector: SettingsPageProps["deleteMcpConnector"];
}) {
  const commandParts = parseMcpCommandJson(mcpConnectorForm.commandJson);
  const updateCommand = (parts: string[]) => setMcpConnectorForm({
    ...mcpConnectorForm,
    commandJson: JSON.stringify(parts.map((item) => item.trim()).filter(Boolean), null, 2),
  });
  const persisted = Boolean(connector);
  const approved = connector?.approval_status === "approved";
  const rejected = connector?.approval_status === "rejected";
  const ready = connector?.availability === "configured";
  return (
    <Form layout="vertical" size="large" component="div" className="settings-antd-form">
      {connector ? (
        <>
          <Descriptions size="small" column={{ xs: 1, sm: 3 }}>
            <Descriptions.Item label={t("settings.mcp.serverState")}>
              <Tag color={ready ? "success" : connector.availability === "invalid" ? "error" : "default"}>{shortStatusLabel(connector.availability, t)}</Tag>
            </Descriptions.Item>
            <Descriptions.Item label={t("settings.mcp.serverApproval")}>
              <Tag color={approved ? "success" : rejected ? "error" : "gold"}>{mcpApprovalLabel(connector.approval_status, t)}</Tag>
            </Descriptions.Item>
            <Descriptions.Item label={t("settings.mcp.discoveredTools")}>{toolCount}</Descriptions.Item>
          </Descriptions>
          <Alert
            showIcon
            type={ready ? "success" : rejected || connector.availability === "invalid" ? "error" : "info"}
            title={ready ? t("settings.mcp.readyTitle") : approved ? t("settings.mcp.approvedDisabledTitle") : rejected ? t("settings.mcp.rejectedTitle") : t("settings.mcp.pendingTitle")}
            description={ready ? t("settings.mcp.readyDescription") : approved ? t("settings.mcp.approvedDisabledDescription") : rejected ? t("settings.mcp.rejectedDescription") : t("settings.mcp.pendingDescription")}
          />
        </>
      ) : (
        <Alert showIcon type="info" title={t("settings.mcp.newServerTitle")} description={t("settings.mcp.newServerDescription")} />
      )}
        <SettingsFormGrid>
          <Form.Item label={t("settings.mcp.connectorName")}><Input disabled={persisted} value={mcpConnectorForm.serverId} onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, serverId: event.target.value })} /></Form.Item>
          <Form.Item label={t("settings.mcp.transport")}><Select value={mcpConnectorForm.transport} onChange={(value) => setMcpConnectorForm({ ...mcpConnectorForm, transport: value })} options={[{ value: "stdio", label: "stdio" }, { value: "http", label: "HTTP" }]} /></Form.Item>
        </SettingsFormGrid>
      {mcpConnectorForm.transport === "stdio" ? (
        <AdvancedSection
          title={t("settings.mcp.localCommand")}
          className="compact-advanced open-lite"
        >
          <SettingsFormGrid>
            <Form.Item label={t("settings.mcp.executable")}>
              <Input
                placeholder="npx"
                value={commandParts[0] || ""}
                onChange={(event) => updateCommand([event.target.value, ...commandParts.slice(1)])}
              />
            </Form.Item>
            <Form.Item label={t("settings.mcp.arguments")}>
              <Select
                mode="tags"
                tokenSeparators={["\n"]}
                placeholder={t("settings.mcp.argumentsPlaceholder")}
                value={commandParts.slice(1)}
                onChange={(values) => updateCommand([commandParts[0] || "", ...values])}
              />
            </Form.Item>
          </SettingsFormGrid>
        </AdvancedSection>
      ) : (
        <Form.Item label={t("settings.mcp.httpUrl")}><Input value={mcpConnectorForm.url} onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, url: event.target.value })} /></Form.Item>
      )}
      <Alert showIcon type="info" title={t("settings.mcp.serverApprovalHint")} />
      <AdvancedSection title={t("settings.mcp.advancedScope")} className="compact-advanced">
        <Alert showIcon type="info" title={t("settings.mcp.riskModeHint")} />
        <Form.Item label={t("settings.mcp.risk")}><Select value={mcpConnectorForm.riskLevel} onChange={(value) => setMcpConnectorForm({ ...mcpConnectorForm, riskLevel: value })} options={[{ value: "low", label: t("settings.mcp.low") }, { value: "medium", label: t("settings.mcp.medium") }, { value: "high", label: t("settings.mcp.high") }]} /></Form.Item>
        {mcpConnectorForm.transport === "stdio" ? (
          <Form.Item
            label={t("settings.mcp.credentialEnvTitle")}
            extra={t("settings.mcp.credentialEnvHint")}
          >
            <Select
              mode="tags"
              tokenSeparators={[",", " "]}
              value={mcpConnectorForm.credentialEnv}
              placeholder={t("settings.mcp.credentialEnvPlaceholder")}
              onChange={(values) => setMcpConnectorForm({
                ...mcpConnectorForm,
                credentialEnv: values
                  .map((value) => String(value).trim().toUpperCase())
                  .filter(Boolean),
              })}
            />
          </Form.Item>
        ) : null}
        <Form.Item label={t("settings.mcp.promptHint")}><Input.TextArea autoSize={{ minRows: 2, maxRows: 5 }} value={mcpConnectorForm.promptHint} onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, promptHint: event.target.value })} /></Form.Item>
        <Form.Item label={t("settings.mcp.notes")}><Input.TextArea autoSize={{ minRows: 2, maxRows: 5 }} value={mcpConnectorForm.notes} onChange={(event) => setMcpConnectorForm({ ...mcpConnectorForm, notes: event.target.value })} /></Form.Item>
      </AdvancedSection>
      <Space wrap>
        <Button type={persisted ? "default" : "primary"} onClick={() => runAction(() => saveMcpConnector(), t("settings.mcp.saveFailed"))}>
          {persisted ? t("settings.mcp.saveChanges") : t("settings.mcp.saveServer")}
        </Button>
        <Button disabled={!persisted} onClick={() => runAction(probeMcpConnector, t("settings.mcp.probeFailed"))}>{t("settings.mcp.probe")}</Button>
        {persisted && !approved ? (
          <Button type="primary" disabled={!toolCount} onClick={() => runAction(() => saveMcpConnector({ approvalStatus: "approved", enabled: true }), t("settings.mcp.approveFailed"))}>
            {t("settings.mcp.approveAndEnable")}
          </Button>
        ) : null}
        {persisted && approved ? (
          <Button onClick={() => runAction(() => saveMcpConnector({ enabled: !connector?.enabled }), t("settings.mcp.stateChangeFailed"))}>
            {connector?.enabled ? t("settings.mcp.disableServer") : t("settings.mcp.enableServer")}
          </Button>
        ) : null}
        {persisted && approved ? (
          <Popconfirm title={t("settings.mcp.revokeConfirm")} okText={t("common.confirm")} cancelText={t("common.cancel")} onConfirm={() => runAction(() => saveMcpConnector({ approvalStatus: "pending", enabled: false }), t("settings.mcp.revokeFailed"))}>
            <Button danger>{t("settings.mcp.revokeApproval")}</Button>
          </Popconfirm>
        ) : null}
        {persisted && rejected ? (
          <Button onClick={() => runAction(() => saveMcpConnector({ approvalStatus: "pending", enabled: false }), t("settings.mcp.resubmitFailed"))}>
            {t("settings.mcp.resubmitReview")}
          </Button>
        ) : null}
        {persisted && !approved && !rejected ? (
          <Popconfirm title={t("settings.mcp.rejectConfirm")} okText={t("common.confirm")} cancelText={t("common.cancel")} onConfirm={() => runAction(() => saveMcpConnector({ approvalStatus: "rejected", enabled: false }), t("settings.mcp.rejectFailed"))}>
            <Button danger>{t("settings.mcp.rejectServer")}</Button>
          </Popconfirm>
        ) : null}
        {persisted ? (
          <Popconfirm title={t("settings.mcp.deleteConfirm")} okText={t("common.confirm")} cancelText={t("common.cancel")} onConfirm={() => runAction(deleteMcpConnector, t("settings.mcp.deleteFailed"))}>
            <Button danger type="text">{t("common.delete")}</Button>
          </Popconfirm>
        ) : null}
      </Space>
    </Form>
  );
}

function parseMcpCommandJson(value: string): string[] {
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? parsed.map((item) => String(item)) : [];
  } catch {
    return [];
  }
}

/**
 * The services one MCP depends on, with their live state.
 *
 * A connector is not the unit an operator configures a key for: several
 * connectors share a service (Shodan serves tools in both cve and osint).  This
 * tab answers, without leaving the MCP page, what this server needs and whether
 * it is ready - the state comes from the same registry the Credentials page
 * edits, so the two views can never disagree.
 */
export function McpServiceCatalog({
  t,
  L,
  connector,
}: {
  t: SettingsPageProps["t"];
  L: (key: string, params?: Record<string, string | number | boolean>) => string;
  connector: SettingsPageProps["mcpConnectors"][number] | null;
}) {
  const services = connector?.services || [];
  if (!connector) return <Empty>{t("settings.mcp.selectServerFirst")}</Empty>;
  if (!services.length) return <Empty>{t("settings.mcp.servicesEmpty")}</Empty>;
  const tone: Record<string, string> = {
    ready: "green",
    degraded: "orange",
    blocked: "red",
    disabled: "default",
    unverified: "gold",
    public: "blue",
  };
  const label: Record<string, string> = {
    ready: t("settings.mcp.providerReady"),
    degraded: t("settings.mcp.providerDegraded"),
    blocked: t("settings.mcp.providerBlocked"),
    disabled: t("settings.mcp.providerDisabled"),
    unverified: t("settings.mcp.providerUnverified"),
    public: t("settings.mcp.providerPublic"),
  };
  return (
    <div className="credential-providers">
      <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 8 }}>
        {L("settings.mcp.serviceCatalogHint")}
      </Typography.Paragraph>
      <PagedItems
        items={services}
        pageSize={6}
        className="credential-provider-list"
        pagerClassName="product-list-pager"
        resetKey={services[0]?.provider_id || ""}
        getKey={(service) => service.provider_id}
        renderItem={(service) => (
          <div className="credential-provider-row">
            <div className="connector-credential-head">
              <Typography.Text strong>{service.label}</Typography.Text>
              <Tag color={tone[service.state] || "default"}>{label[service.state] || service.state}</Tag>
              <Tag>{L("settings.mcp.serviceToolsCount", { count: service.tool_count })}</Tag>
              {service.source_url ? (
                <Typography.Link href={service.source_url} target="_blank" rel="noreferrer">
                  {service.public ? t("settings.mcp.publicSourceLink") : t("settings.mcp.credentialSource")}
                </Typography.Link>
              ) : null}
            </div>
            {service.purpose ? (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                {service.purpose}
              </Typography.Text>
            ) : null}
            {service.missing_keys?.length ? (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                {L("settings.mcp.serviceMissingKeys", {
                  keys: service.missing_keys.map((name) => credentialKeyLabel(L, name)).join("、"),
                })}
              </Typography.Text>
            ) : null}
          </div>
        )}
      />
    </div>
  );
}

export function McpToolCatalogPanel({
  L,
  t,
  selectedMcpConnectorId,
  connector,
  mcpToolSchemas,
  mcpProbeResult,
}: {
  L: L10n;
  t: SettingsPageProps["t"];
  selectedMcpConnectorId: string;
  connector: SettingsPageProps["mcpConnectors"][number] | null;
  mcpToolSchemas: SettingsPageProps["mcpToolSchemas"];
  mcpProbeResult: SettingsPageProps["mcpProbeResult"];
}) {
  const connectorTools = mcpToolSchemas.filter((schema) => schema.server_id === selectedMcpConnectorId);
  const serverReady = connector?.availability === "configured";
  type ToolRow = SettingsPageProps["mcpToolSchemas"][number];
  const columns: TableColumnsType<ToolRow> = [
    {
      title: t("settings.mcp.toolName"),
      dataIndex: "tool_name",
      key: "tool_name",
      width: 240,
      render: (_, tool) => (
        <Space orientation="vertical" size={0}>
          <Typography.Text strong>{tool.title || tool.tool_name}</Typography.Text>
          <Typography.Text type="secondary" code copyable>{tool.tool_name}</Typography.Text>
        </Space>
      ),
    },
    {
      title: t("settings.mcp.serverState"),
      key: "availability",
      width: 150,
      render: (_, tool) => {
        if (tool.availability === "available_with_server") {
          return <Tag color="success">{t("settings.mcp.availableWithServer")}</Tag>;
        }
        if (tool.availability === "blocked_by_server") {
          return <Tag color="warning">{L("settings.tools.status.blockedByServer")}</Tag>;
        }
        return <Tag>{t("settings.mcp.cataloged")}</Tag>;
      },
    },
    {
      title: t("settings.mcp.credentialState"),
      key: "credential",
      width: 170,
      render: (_, tool) => {
        if (tool.credential_mode === "unverified") {
          return <Tag color="orange">{L("settings.tools.status.credentialUnverified")}</Tag>;
        }
        if (tool.credential_mode === "blocked" || tool.availability === "blocked_by_credentials") {
          const keys = (tool.missing_credentials || []).map((name) => credentialKeyLabel(L, name)).join("、");
          return (
            <Tag color="orange">
              {keys
                ? L("settings.tools.status.credentialMissing", { keys })
                : L("settings.tools.status.credentialBlocked")}
            </Tag>
          );
        }
        if (tool.credential_mode === "degraded") {
          return <Tag color="gold">{L("settings.tools.status.degraded")}</Tag>;
        }
        if (tool.credential_mode === "ready" || tool.credential_mode === "public") {
          return <Tag color="success">{L("settings.tools.status.credentialReady")}</Tag>;
        }
        return <Tag>{L("settings.tools.status.credentialUnverified")}</Tag>;
      },
    },
    {
      title: t("settings.mcp.description"),
      dataIndex: "description",
      key: "description",
      render: (value: string) => (
        <Typography.Text type="secondary" ellipsis={{ tooltip: value || t("settings.mcp.noToolDescription") }}>
          {value || t("settings.mcp.noToolDescription")}
        </Typography.Text>
      ),
    },
  ];
  return (
    <Space orientation="vertical" size="middle" style={{ width: "100%" }}>
      <div className="settings-section-head compact">
        <div>
          <p className="eyebrow">{t("settings.mcp.toolCatalog")}</p>
          <h3>{selectedMcpConnectorId || t("settings.mcp.selectConnector")}</h3>
        </div>
        <Tag>{L("settings.mcp.toolCount", { count: connectorTools.length })}</Tag>
      </div>
        {mcpProbeResult ? (
          <div className={`soft-result-card ${mcpProbeResult.status === "ok" ? "" : "is-error"}`}>
            <strong>{L("generated.lastProbe")}</strong>
            <span>
              {shortStatusLabel(mcpProbeResult.status, L)} · {L("settings.mcp.toolCount", { count: mcpProbeResult.tool_count })} · {mcpProbeResult.duration_ms} ms
            </span>
            {mcpProbeResult.error ? <p>{mcpProbeResult.error}</p> : null}
            {mcpProbeResult.checks.length ? (
              <ul className="mcp-check-list">
                {mcpProbeResult.checks.map((check) => {
                  const words = mcpCheckLabel(check, L);
                  if (!words) return null;
                  return (
                    <li key={`${check.check_id}:${check.status}`}>
                      <Tag color={check.status === "ok" ? "success" : check.status === "warn" ? "gold" : "error"}>
                        {shortStatusLabel(check.status, L)}
                      </Tag>
                      <span>{words}</span>
                    </li>
                  );
                })}
              </ul>
            ) : null}
          </div>
        ) : null}
        {connector ? <Alert type={serverReady ? "success" : "info"} showIcon title={serverReady ? t("settings.mcp.catalogReady") : t("settings.mcp.catalogFollowsServer")} /> : null}
      {!selectedMcpConnectorId ? (
        <Empty>{t("settings.mcp.selectConnectorFirst")}</Empty>
      ) : !connectorTools.length ? (
        <Alert type="info" showIcon title={t("settings.mcp.noToolSchemas")} description={t("settings.mcp.probeToImport")} />
      ) : (
        <Table
          rowKey={(tool) => `${tool.server_id}:${tool.tool_name}`}
          columns={columns}
          dataSource={connectorTools}
          size="middle"
          tableLayout="fixed"
          pagination={{ pageSize: 8, showSizeChanger: false, showLessItems: true }}
          scroll={{ x: 930 }}
          expandable={{
            expandedRowRender: (tool) => (
              <Descriptions bordered size="small" column={1}>
                <Descriptions.Item label={t("settings.mcp.inputSchema")}>
                  <Input.TextArea readOnly autoSize={{ minRows: 4, maxRows: 16 }} value={JSON.stringify(tool.input_schema || {}, null, 2)} />
                </Descriptions.Item>
                {Object.keys(tool.output_schema || {}).length ? (
                  <Descriptions.Item label={t("settings.mcp.outputSchema")}>
                    <Input.TextArea readOnly autoSize={{ minRows: 3, maxRows: 12 }} value={JSON.stringify(tool.output_schema || {}, null, 2)} />
                  </Descriptions.Item>
                ) : null}
              </Descriptions>
            ),
          }}
        />
      )}
    </Space>
  );
}

export function getProviderPresetMap(modelProviderCapabilities: ModelProviderCapabilityCatalog | null): ProviderPresetMap {
  return new Map<string, ApiProviderPreset>((modelProviderCapabilities?.presets || []).map((preset) => [preset.provider, preset]));
}

export function getBackendOptions(modelProviderCapabilities: ModelProviderCapabilityCatalog | null) {
  const supported = modelProviderCapabilities?.supported_backends || [];
  const preferred = ["auto", "litellm", "openai_compatible", "ollama"];
  const productBackends = preferred.filter((backend) => supported.includes(backend));
  return productBackends.length ? productBackends : preferred.slice(0, 2);
}
