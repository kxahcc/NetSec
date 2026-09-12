import { useMemo } from "react";
import { ReloadOutlined } from "@ant-design/icons";
import { Alert, Button, Empty, Space, Table, Tabs, Tag, Tooltip, Typography } from "antd";
import type { TableColumnsType } from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api";
import { netsecQueryKeys } from "../../product/query-keys";
import type { PlatformToolInventoryItem, PlatformToolInventoryResponse } from "../../types";
import type { SettingsPageProps } from "./settings-types";

const { Paragraph, Text } = Typography;

export function ToolRuntimeSettings({
  L,
  locale,
}: Pick<SettingsPageProps, "L" | "locale">) {
  const queryClient = useQueryClient();
  const inventoryQuery = useQuery({
    queryKey: netsecQueryKeys.global.toolInventory,
    queryFn: () => api.toolInventory() as Promise<PlatformToolInventoryResponse>,
    refetchOnWindowFocus: true,
    staleTime: 10_000,
  });
  const refreshInventory = useMutation({
    mutationFn: () => api.toolInventory(true) as Promise<PlatformToolInventoryResponse>,
    onSuccess: (payload) => queryClient.setQueryData(netsecQueryKeys.global.toolInventory, payload),
  });
  const inventory = inventoryQuery.data;
  const items = inventory?.items || [];
  const metrics = inventory?.metrics || {};
  const groups = useMemo(
    () => ({
      builtins: items.filter((item) => item.layer === "agent_builtin" || item.layer === "platform_service"),
      adapters: items.filter((item) => item.layer === "native_adapter"),
      kali: items.filter((item) => item.layer === "kali_binary"),
      integrations: items.filter((item) => item.layer === "local_integration"),
      externalMcp: items.filter((item) => item.layer === "external_mcp"),
    }),
    [items],
  );
  // "工具目录" is the complete system-integrated tool set: the Kali binaries
  // plus the local services the control plane drives over their APIs
  // (ZAP/Burp/Metasploit).  A disabled local service is part of the inventory
  // too -- hiding it is what made Burp look like it did not exist.
  const toolCatalog = useMemo(
    () => [...groups.kali, ...groups.integrations],
    [groups.integrations, groups.kali],
  );
  const missingKali = useMemo(() => groups.kali.filter((item) => item.availability === "missing"), [groups.kali]);
  const unregisteredKali = useMemo(() => groups.kali.filter((item) => !item.registered), [groups.kali]);

  const columns: TableColumnsType<PlatformToolInventoryItem> = [
    {
      title: L("settings.tools.columns.capability"),
      dataIndex: "title",
      key: "title",
      width: 250,
      render: (_, item) => (
        <Space orientation="vertical" size={0}>
          <Text strong ellipsis={{ tooltip: toolDisplayTitle(item, locale, L) }}>
            {toolDisplayTitle(item, locale, L)}
          </Text>
          <Text type="secondary" code ellipsis={{ tooltip: item.item_id }}>{item.item_id}</Text>
        </Space>
      ),
    },
    {
      title: L("settings.tools.columns.status"),
      key: "status",
      width: 150,
      render: (_, item) => <ToolStatusTag item={item} L={L} />,
    },
    {
      title: L("settings.tools.columns.runtime"),
      key: "runtime",
      width: 220,
      render: (_, item) => (
        <Space orientation="vertical" size={0}>
          <Text>{item.binary || L("settings.tools.internal")}</Text>
          {item.resolved_path ? (
            <Tooltip title={item.resolved_path}>
              <Text type="secondary" ellipsis>{item.resolved_path}</Text>
            </Tooltip>
          ) : null}
        </Space>
      ),
    },
    {
      title: L("settings.tools.columns.scope"),
      key: "scope",
      width: 260,
      render: (_, item) => (
        <Space wrap size={[4, 4]}>
          <Tag>{item.category}</Tag>
          <Tag color={riskColor(item.risk_level)}>{riskLabel(item.risk_level, L)}</Tag>
          {item.phases.slice(0, 2).map((phase) => <Tag key={phase}>{phase}</Tag>)}
          {item.phases.length > 2 ? <Tag>+{item.phases.length - 2}</Tag> : null}
        </Space>
      ),
    },
    {
      title: L("settings.tools.columns.details"),
      key: "details",
      width: 320,
      render: (_, item) => {
        const details = toolDisplayDetails(item, locale, L);
        return (
          <Paragraph
            type={item.repair_hint ? "warning" : "secondary"}
            ellipsis={{ rows: 2, tooltip: details }}
            style={{ marginBottom: 0 }}
          >
            {details}
          </Paragraph>
        );
      },
    },
  ];

  const table = (rows: PlatformToolInventoryItem[]) => rows.length ? (
    <Table
      rowKey="item_id"
      columns={columns}
      dataSource={rows}
      size="middle"
      tableLayout="fixed"
      pagination={{ pageSize: 10, showSizeChanger: false, showLessItems: true }}
      scroll={{ x: 1120 }}
      className="tool-inventory-table"
    />
  ) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("settings.tools.empty")} />;

  return (
    <section id="settings-tools" className="settings-domain-section tool-runtime-card">
      <div className="settings-section-head">
        <div>
          <h3>{L("settings.tools.inventoryTitle")}</h3>
          <p className="muted">{L("settings.tools.description")}</p>
        </div>
        <Space wrap>
          <Button
            icon={<ReloadOutlined />}
            loading={inventoryQuery.isFetching || refreshInventory.isPending}
            onClick={() => refreshInventory.mutate()}
          >
            {L("settings.tools.refresh")}
          </Button>
        </Space>
      </div>

      <div className="settings-mini-metrics">
        <span>{metric(metrics, "builtin_callable")}/{metric(metrics, "builtin_total")} {L("settings.tools.builtins")}</span>
        <span>{metric(metrics, "adapter_callable")}/{metric(metrics, "adapter_total")} {L("settings.tools.adapters")}</span>
        <span>
          {metric(metrics, "kali_registered") + metric(metrics, "system_integration_callable")}/
          {metric(metrics, "kali_known") + metric(metrics, "system_integration_total")} {L("settings.tools.toolCatalog")}
        </span>
        <span>
          {metric(metrics, "external_mcp_callable")}/{metric(metrics, "external_mcp_total")} {L("settings.tools.externalMcp")}
        </span>
      </div>

      {inventoryQuery.isError ? (
        <Alert
          type="error"
          showIcon
          title={L("settings.tools.loadFailed")}
          description={toolInventoryError(inventoryQuery.error, L)}
        />
      ) : null}
      {inventory?.warnings.length ? (
        <Alert type="warning" showIcon title={L("settings.tools.discoveryWarnings")} description={inventory.warnings.join("\n")} />
      ) : null}

      <Tabs
        className="tool-inventory-tabs"
        items={[
          {
            key: "kali",
            label: `${L("settings.tools.toolCatalog")} (${toolCatalog.length})`,
            children: (
              <Space orientation="vertical" size="middle" style={{ width: "100%" }}>
                <Alert type="info" showIcon title={L("settings.tools.toolCatalogNotice")} />
                {missingKali.length ? (
                  <Alert
                    type="warning"
                    showIcon
                    title={L("settings.tools.toolCatalogMissing", { count: String(missingKali.length) })}
                    description={missingKali
                      .map((item) => `${item.binary || item.item_id}${item.repair_hint ? ` — ${item.repair_hint}` : ""}`)
                      .join("\n")}
                  />
                ) : null}
                {unregisteredKali.length ? (
                  <Alert
                    type="info"
                    showIcon
                    title={L("settings.tools.toolCatalogUnregistered", { count: String(unregisteredKali.length) })}
                    description={unregisteredKali.map((item) => item.binary || item.item_id).join("、")}
                  />
                ) : null}
                {table(toolCatalog)}
              </Space>
            ),
          },
          { key: "adapters", label: `${L("settings.tools.adapters")} (${groups.adapters.length})`, children: table(groups.adapters) },
          { key: "builtins", label: `${L("settings.tools.builtins")} (${groups.builtins.length})`, children: table(groups.builtins) },
          {
            key: "externalMcp",
            label: `${L("settings.tools.externalMcp")} (${metric(metrics, "external_mcp_server_count")} / ${metric(metrics, "external_mcp_total")})`,
            children: (
              <Space orientation="vertical" size="middle" style={{ width: "100%" }}>
                <Alert
                  type="info"
                  showIcon
                  title={L("settings.tools.mcpServerBoundaryNotice")}
                  description={L("settings.tools.mcpCatalogReadOnly")}
                />
                {groups.externalMcp.length ? table(groups.externalMcp) : (
                  <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("settings.tools.noMcpServers")} />
                )}
              </Space>
            ),
          },
        ]}
      />

      {inventory ? (
        <Space wrap className="settings-form-actions">
          <Text type="secondary">{L("settings.tools.registryPath")}: <Text code>{inventory.registry_path}</Text></Text>
          <Text type="secondary">MCP: <Text code>{inventory.mcp_runtime_store_path}</Text></Text>
        </Space>
      ) : null}
    </section>
  );
}

const BUILTIN_TOOL_KEYS: Record<string, string> = {
  tool_call: "toolCall",
  tool_detail: "toolDetail",
  prompt_get: "promptGet",
  resource_read: "resourceRead",
  tool_search: "toolSearch",
  online_search: "onlineSearch",
  credential_candidate_query: "credentialCandidateQuery",
  knowledge_get_chunk: "knowledgeGetChunk",
  knowledge_get_document_metadata: "knowledgeGetDocumentMetadata",
  knowledge_get_section: "knowledgeGetSection",
  knowledge_graph_expand: "knowledgeGraphExpand",
  knowledge_search: "knowledgeSearch",
  knowledge_verify_citation: "knowledgeVerifyCitation",
  skill_load: "skillLoad",
  skill_search: "skillSearch",
  skill_unload: "skillUnload",
  skill_suggest: "skillSuggest",
  skill_chain: "skillChain",
  tool_inventory_query: "toolInventoryQuery",
  tool_registration_enable: "toolRegistrationEnable",
  tool_registration_propose: "toolRegistrationPropose",
};

function toolDisplayTitle(
  item: PlatformToolInventoryItem,
  locale: SettingsPageProps["locale"],
  L: SettingsPageProps["L"],
): string {
  if (locale === "en-US") return item.title;
  const key = BUILTIN_TOOL_KEYS[item.item_id];
  return key ? L(`settings.tools.items.${key}.title`) : item.title;
}

function toolDisplayDetails(
  item: PlatformToolInventoryItem,
  locale: SettingsPageProps["locale"],
  L: SettingsPageProps["L"],
): string {
  if (item.layer === "external_mcp") {
    return locale === "en-US" && item.notes ? item.notes : L("settings.tools.details.externalMcp");
  }
  if (item.layer === "local_integration") {
    return item.notes || L("settings.tools.details.localIntegration");
  }
  if (item.layer === "kali_binary") {
    if (item.availability === "missing") {
      return item.registered
        ? L("settings.tools.details.missingDependency", { binary: item.binary })
        : L("settings.tools.details.optionalDependencyMissing", { binary: item.binary });
    }
    return item.registered
      ? L("settings.tools.details.registeredBinary", { count: item.tool_ids.length })
      : L("settings.tools.details.unregisteredBinary");
  }
  if (locale === "en-US") {
    return item.repair_hint || item.notes || L("settings.tools.noAdditionalDetails");
  }
  if (item.repair_hint) {
    return item.availability === "missing"
      ? L("settings.tools.details.missingDependency", { binary: item.binary })
      : L("settings.tools.details.needsReview");
  }
  const key = BUILTIN_TOOL_KEYS[item.item_id];
  if (key) return L(`settings.tools.items.${key}.description`);
  if (item.layer === "native_adapter") return L("settings.tools.details.nativeAdapter");
  return L("settings.tools.noAdditionalDetails");
}

function ToolStatusTag({ item, L }: { item: PlatformToolInventoryItem; L: SettingsPageProps["L"] }) {
  if (item.layer === "local_integration") {
    if (!item.enabled) return <Tag>{L("settings.tools.status.disabled")}</Tag>;
    if (!item.registered) return <Tag color="warning">{L("settings.tools.status.unregistered")}</Tag>;
    if (item.callable) return <Tag color="success">{L("settings.tools.status.callable")}</Tag>;
    return <Tag color="error">{L("settings.tools.status.missing")}</Tag>;
  }
  if (item.layer === "external_mcp" && item.source === "external_mcp_connector") {
    if (item.availability === "available") return <Tag color="success">{L("settings.tools.status.serverReady")}</Tag>;
    if (item.availability === "pending_approval") return <Tag color="gold">{L("settings.tools.status.pendingApproval")}</Tag>;
    if (item.availability === "invalid") return <Tag color="error">{L("settings.tools.status.serverInvalid")}</Tag>;
    return <Tag>{L("settings.tools.status.serverDisabled")}</Tag>;
  }
  if (item.layer === "external_mcp" && item.source === "external_mcp_schema") {
    if ((item.credential_mode || "") === "blocked") {
      // The server is approved and enabled, but the tool's service has no key:
      // saying "available with server" here would contradict the Agent catalog,
      // which already tells the model this tool is blocked.
      return (
        <Tag color="orange">
          {L("settings.tools.status.credentialMissing", {
            keys: (item.missing_credentials || []).join(", "),
          })}
        </Tag>
      );
    }
    if (item.callable) return <Tag color="success">{L("settings.tools.status.availableWithServer")}</Tag>;
    if (item.availability === "pending_approval") return <Tag color="gold">{L("settings.tools.status.serverPending")}</Tag>;
    if (item.availability === "invalid") return <Tag color="error">{L("settings.tools.status.serverInvalid")}</Tag>;
    return <Tag>{L("settings.tools.status.serverDisabled")}</Tag>;
  }
  if (item.availability === "pending_approval") return <Tag color="gold">{L("settings.tools.status.pendingApproval")}</Tag>;
  if (item.layer === "kali_binary" && item.availability === "missing" && !item.registered) {
    return <Tag>{L("settings.tools.status.optionalMissing")}</Tag>;
  }
  if (item.availability === "missing") return <Tag color="error">{L("settings.tools.status.missing")}</Tag>;
  if (item.availability === "invalid") return <Tag color="error">{L("settings.tools.status.invalid")}</Tag>;
  if (item.availability === "disabled") return <Tag>{L("settings.tools.status.disabled")}</Tag>;
  if (item.layer === "kali_binary" && !item.registered) return <Tag>{L("settings.tools.status.environmentOnly")}</Tag>;
  if (!item.registered) return <Tag color="warning">{L("settings.tools.status.unregistered")}</Tag>;
  if (item.callable) return <Tag color="success">{L("settings.tools.status.callable")}</Tag>;
  if (item.availability === "internal") return <Tag color="processing">{L("settings.tools.status.internal")}</Tag>;
  return <Tag color="warning">{L("settings.tools.status.detected")}</Tag>;
}

function metric(metrics: Record<string, string | number | boolean>, name: string): number {
  const value = Number(metrics[name] || 0);
  return Number.isFinite(value) ? value : 0;
}

function riskColor(risk: string): string {
  if (risk === "critical") return "magenta";
  if (risk === "high") return "red";
  if (risk === "medium") return "orange";
  return "blue";
}

function riskLabel(risk: string, L: SettingsPageProps["L"]): string {
  const normalized = ["low", "medium", "high", "critical"].includes(risk) ? risk : "unknown";
  return L(`settings.tools.risk.${normalized}`);
}

function toolInventoryError(error: unknown, L: SettingsPageProps["L"]): string {
  const message = String(error || "");
  if (/not found|404/i.test(message)) return L("settings.tools.restartControlPlane");
  return L("settings.tools.loadFailedDetail");
}
