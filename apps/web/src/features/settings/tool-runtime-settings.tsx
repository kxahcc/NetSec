import { useMemo, useState } from "react";
import { ReloadOutlined } from "@ant-design/icons";
import { Alert, Button, Empty, Select, Space, Table, Tabs, Tag, Tooltip, Typography } from "antd";
import type { TableColumnsType } from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api";
import {
  runtimeV3CapabilityLabel,
  runtimeV3ProviderLabel,
} from "../../components/runtime-v3-format";
import { netsecQueryKeys } from "../../product/query-keys";
import type {
  OperatorEnvironmentProfilesResponse,
  PlatformToolInventoryItem,
  PlatformToolInventoryResponse,
} from "../../types";
import { OperatorToolSourcesPanel } from "./OperatorToolSourcesPanel";
import type { SettingsPageProps } from "./settings-types";

const { Paragraph, Text } = Typography;

export function ToolRuntimeSettings({
  L,
  locale,
}: Pick<SettingsPageProps, "L" | "locale">) {
  const queryClient = useQueryClient();
  const [selectedEnvironment, setSelectedEnvironment] = useState("");
  const inventoryKey = useMemo(
    () => [...netsecQueryKeys.global.toolInventory, selectedEnvironment || "default"] as const,
    [selectedEnvironment],
  );
  const environmentQuery = useQuery({
    queryKey: netsecQueryKeys.global.operatorEnvironmentProfiles,
    queryFn: () => api.operatorEnvironmentProfiles() as Promise<OperatorEnvironmentProfilesResponse>,
  });
  const inventoryQuery = useQuery({
    queryKey: inventoryKey,
    queryFn: () => api.toolInventory(false, selectedEnvironment) as Promise<PlatformToolInventoryResponse>,
    refetchOnWindowFocus: true,
    staleTime: 10_000,
  });
  const refreshInventory = useMutation({
    mutationFn: () => api.toolInventory(true, selectedEnvironment) as Promise<PlatformToolInventoryResponse>,
    onSuccess: (payload) => queryClient.setQueryData(inventoryKey, payload),
  });
  const inventory = inventoryQuery.data;
  const items = inventory?.items || [];
  const metrics = inventory?.metrics || {};
  const groups = useMemo(
    () => ({
      builtins: items.filter((item) => item.layer === "agent_builtin"),
      adapters: items.filter((item) => item.layer === "native_adapter"),
      externalMcp: items.filter((item) => item.layer === "external_mcp"),
      externalCli: items.filter((item) => item.layer === "external_cli"),
    }),
    [items],
  );

  const columns: TableColumnsType<PlatformToolInventoryItem> = [
    {
      title: L("settings.tools.columns.capability"),
      dataIndex: "title",
      key: "title",
      width: 156,
      render: (_, item) => (
        <Space orientation="vertical" size={0}>
          <Text strong ellipsis={{ tooltip: toolDisplayTitle(item, locale, L) }}>
            {toolDisplayTitle(item, locale, L)}
          </Text>
          <Text type="secondary" code ellipsis={{ tooltip: item.item_id }}>{item.item_id}</Text>
          <Text type="secondary" ellipsis={{ tooltip: item.source }}>{item.source}</Text>
        </Space>
      ),
    },
    {
      title: L("settings.tools.columns.status"),
      key: "status",
      width: 90,
      render: (_, item) => <ToolStatusTag item={item} L={L} />,
    },
    {
      title: L("settings.tools.columns.runtime"),
      key: "runtime",
      width: 118,
      render: (_, item) => (
        <Space orientation="vertical" size={0}>
          <Text>{toolRuntimeLabel(item, L)}</Text>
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
      width: 100,
      render: (_, item) => (
        <Space wrap size={[4, 4]}>
          <Tag>{toolCategoryLabel(item.category, locale, L)}</Tag>
          <Tag color={riskColor(item.risk_level)}>{riskLabel(item.risk_level, L)}</Tag>
        </Space>
      ),
    },
    {
      title: L("settings.tools.columns.details"),
      key: "details",
      width: 136,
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
      scroll={{ x: 600 }}
      className="tool-inventory-table"
    />
  ) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("settings.tools.empty")} />;

  return (
    <>
      <section id="settings-tools" className="settings-domain-section tool-runtime-card">
      <div className="settings-section-head">
        <div>
          <h3>{L("settings.tools.inventoryTitle")}</h3>
          <p className="muted">{L("settings.tools.description")}</p>
        </div>
        <Space wrap>
          <Select
            aria-label={L("settings.tools.environmentSelect")}
            allowClear
            showSearch
            optionFilterProp="label"
            value={selectedEnvironment || undefined}
            placeholder={L("settings.tools.environmentDefault")}
            style={{ width: 240 }}
            loading={environmentQuery.isLoading}
            options={(environmentQuery.data?.profiles || []).map((profile) => ({
              value: profile.profile_id,
              label: profile.title ? `${profile.title} (${profile.profile_id})` : profile.profile_id,
            }))}
            onChange={(value) => setSelectedEnvironment(value || "")}
          />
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
          {metric(metrics, "external_mcp_callable")}/{metric(metrics, "external_mcp_total")} {L("settings.tools.externalMcp")}
        </span>
        <span>
          {metric(metrics, "external_cli_configured")}/{metric(metrics, "external_cli_total")} {L("operatorTools.tabs.cli")}
        </span>
      </div>
      <Text type="secondary">
        {L("settings.tools.environmentScope", {
          environment: inventory?.environment_profile || L("settings.tools.environmentDefault"),
        })}
      </Text>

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
          { key: "adapters", label: `${L("settings.tools.adapters")} (${groups.adapters.length})`, children: table(groups.adapters) },
          { key: "builtins", label: `${L("settings.tools.builtins")} (${groups.builtins.length})`, children: table(groups.builtins) },
          {
            key: "externalCli",
            label: `${L("operatorTools.tabs.cli")} (${groups.externalCli.length})`,
            children: table(groups.externalCli),
          },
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
      <OperatorToolSourcesPanel />
    </>
  );
}

function toolDisplayTitle(
  item: PlatformToolInventoryItem,
  _locale: SettingsPageProps["locale"],
  L: SettingsPageProps["L"],
): string {
  if (item.layer === "external_cli") return item.title || item.item_id;
  if (item.layer !== "external_mcp") {
    const label = runtimeV3CapabilityLabel(L, item.item_id);
    if (label !== L("runtimeV3.capability.unknown")) return label;
  }
  return item.title || item.item_id;
}

function toolCategoryLabel(
  category: string,
  locale: SettingsPageProps["locale"],
  L: SettingsPageProps["L"],
): string {
  const normalized = String(category || "").trim().toLowerCase().replace(/[-\s]+/g, "_");
  const key = `settings.tools.category.${normalized || "other"}`;
  const label = L(key);
  if (label !== key) return label;
  return locale === "en-US" ? category || L("settings.tools.category.other") : L("settings.tools.category.other");
}

function toolRuntimeLabel(
  item: PlatformToolInventoryItem,
  L: SettingsPageProps["L"],
): string {
  if (item.layer === "external_cli") return L("operatorTools.cli.environmentRuntime");
  if (item.binary) return item.binary;
  if (item.runtime_provider) return runtimeV3ProviderLabel(L, item.runtime_provider);
  if (item.layer === "external_mcp") return L("settings.tools.externalMcp");
  if (item.layer === "agent_builtin") return L("settings.tools.internal");
  return L("settings.tools.runtime.reviewedAdapter");
}

function toolRepairHint(
  item: PlatformToolInventoryItem,
  locale: SettingsPageProps["locale"],
  L: SettingsPageProps["L"],
): string {
  const dependencyHints = dependencyHint(item, L);
  if (dependencyHints) return dependencyHints;
  if (item.layer === "external_cli") return "";
  const hint = String(item.repair_hint || "").trim();
  if (!hint) return "";
  const pythonPrefix = "required Python module is not installed:";
  const binaryPrefix = "required binary is not installed:";
  if (hint.startsWith(pythonPrefix)) {
    return L("settings.tools.hint.pythonModuleMissing", {
      module: hint.slice(pythonPrefix.length).trim(),
    });
  }
  if (hint.startsWith(binaryPrefix)) {
    return L("settings.tools.hint.binaryMissing", {
      binary: hint.slice(binaryPrefix.length).trim(),
    });
  }
  if (hint === "no environment provider has a registered handler") {
    return L("settings.tools.hint.providerMissing");
  }
  if (hint === "all provider dependencies are unavailable") {
    return L("settings.tools.hint.providerUnavailable");
  }
  if (hint === "capability is not registered") {
    return L("settings.tools.hint.capabilityMissing");
  }
  if (hint.startsWith("environment unsupported")) {
    return L("settings.tools.hint.environmentUnsupported");
  }
  return locale === "en-US" ? hint : L("settings.tools.hint.unavailable");
}

function dependencyHint(
  item: PlatformToolInventoryItem,
  L: SettingsPageProps["L"],
): string {
  const parts: string[] = [];
  const seen = new Set<string>();
  const add = (value: string) => {
    if (!seen.has(value)) {
      seen.add(value);
      parts.push(value);
    }
  };
  for (const dependency of item.dependencies || []) {
    if (dependency.status === "available" || dependency.kind === "handler") continue;
    if (dependency.optional && dependency.status === "unavailable") {
      add(L("settings.tools.hint.optionalBinaryMissing", { binary: dependency.name }));
      continue;
    }
    if (dependency.status === "unverified") {
      add(L("settings.tools.hint.dependencyUnverified", { dependency: dependency.name }));
      continue;
    }
    if (dependency.kind === "python_module") {
      add(L("settings.tools.hint.pythonModuleMissing", { module: dependency.name }));
    } else if (dependency.kind === "binary") {
      add(L("settings.tools.hint.binaryMissing", { binary: dependency.name }));
    } else {
      add(dependency.detail || dependency.name);
    }
  }
  return parts.slice(0, 3).join(" · ");
}

function toolDisplayDetails(
  item: PlatformToolInventoryItem,
  locale: SettingsPageProps["locale"],
  L: SettingsPageProps["L"],
): string {
  const hint = toolRepairHint(item, locale, L);
  if (hint) return hint;
  if (item.layer === "external_cli") return item.notes || L("operatorTools.cli.description");
  if (locale === "en-US" && item.notes) return item.notes;
  if (item.layer === "external_mcp") return L("settings.tools.details.externalMcp");
  if (item.layer === "native_adapter") return L("settings.tools.details.nativeAdapter");
  if (item.layer === "agent_builtin") {
    const descriptionKey = `runtimeV3.capabilityDescription.${item.item_id}`;
    const localized = L(descriptionKey);
    if (localized !== descriptionKey) return localized;
  }
  return locale === "en-US"
    ? item.notes || L("settings.tools.details.builtin")
    : L("settings.tools.details.builtin");
}

function ToolStatusTag({ item, L }: { item: PlatformToolInventoryItem; L: SettingsPageProps["L"] }) {
  if (item.layer === "external_cli") {
    return (
      <Tag color={item.callable ? "blue" : "default"}>
        {item.callable ? L("operatorTools.cli.configuredTag") : L("operatorTools.cli.disabled")}
      </Tag>
    );
  }
  if (item.layer === "external_mcp" && item.item_id.startsWith("mcp.server.")) {
    if (item.availability === "available") return <Tag color="success">{L("settings.tools.status.serverReady")}</Tag>;
    if (item.availability === "pending_approval") return <Tag color="gold">{L("settings.tools.status.pendingApproval")}</Tag>;
    if (item.availability === "invalid") return <Tag color="error">{L("settings.tools.status.serverInvalid")}</Tag>;
    return <Tag>{L("settings.tools.status.serverDisabled")}</Tag>;
  }
  if (item.layer === "external_mcp") {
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
  if (item.availability === "missing") return <Tag color="error">{L("settings.tools.status.missing")}</Tag>;
  if (item.availability === "invalid") return <Tag color="error">{L("settings.tools.status.invalid")}</Tag>;
  if (item.availability === "disabled") return <Tag>{L("settings.tools.status.disabled")}</Tag>;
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
