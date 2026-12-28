import { useMemo, useState } from "react";
import { ReloadOutlined } from "@ant-design/icons";
import { Alert, Button, Empty, Select, Space, Table, Tabs, Tag, Tooltip, Typography } from "antd";
import type { TableColumnsType } from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api";
import { PagedItems } from "../../components/paged-items";
import {
  runtimeV3CapabilityLabel,
  runtimeV3ProviderLabel,
} from "../../components/runtime-v3-format";
import { netsecQueryKeys } from "../../product/query-keys";
import type {
  OperatorEnvironmentProfilesResponse,
  PlatformToolInstallation,
  PlatformToolInventoryItem,
  PlatformToolInventoryResponse,
} from "../../types";
import { OperatorToolSourcesPanel } from "./OperatorToolSourcesPanel";
import type { SettingsPageProps } from "./settings-types";

const { Paragraph, Text } = Typography;

export function ToolRuntimeSettings({
  L,
  locale,
  onNavigateSection,
}: Pick<SettingsPageProps, "L" | "locale"> & {
  onNavigateSection?: (section: string) => void;
}) {
  const queryClient = useQueryClient();
  const [selectedEnvironment, setSelectedEnvironment] = useState("");
  const [activeInventoryTab, setActiveInventoryTab] = useState("adapters");
  const [selectedMcpServerId, setSelectedMcpServerId] = useState("");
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
  const installationRows = inventory?.installations || [];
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
  const mcpServerRows = groups.externalMcp.filter((item) => item.item_id.startsWith("mcp.server."));
  const mcpToolRows = groups.externalMcp.filter((item) => !item.item_id.startsWith("mcp.server."));
  const activeMcpServerId = selectedMcpServerId || mcpServerRows[0]?.external_mcp_server_id || "";
  const selectedMcpTools = mcpToolRows.filter(
    (item) => item.external_mcp_server_id === activeMcpServerId,
  );
  const builtinCallable = metric(metrics, "builtin_callable");
  const builtinTotal = metric(metrics, "builtin_total");
  const adapterCallable = metric(metrics, "adapter_callable");
  const adapterTotal = metric(metrics, "adapter_total");
  const externalMcpCallable = metric(metrics, "external_mcp_callable");
  const externalMcpTotal = metric(metrics, "external_mcp_total");
  const externalCliConfigured = metric(metrics, "external_cli_configured");
  const externalCliTotal = metric(metrics, "external_cli_total");
  const adapterMissing = Math.max(0, adapterTotal - adapterCallable);
  const mcpReady = mcpToolRows.filter(
    (item) => item.callable && (item.credential_mode === "ready" || item.credential_mode === "public"),
  ).length;
  const mcpDegraded = mcpToolRows.filter(
    (item) => item.callable && item.credential_mode === "degraded",
  ).length;
  const mcpCredentialBlocked = mcpToolRows.filter(
    (item) => !item.callable && ["blocked", "unverified"].includes(item.credential_mode || ""),
  ).length;
  const needsConfiguration = adapterMissing + mcpCredentialBlocked;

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
          {item.installation_version ? (
            <Text type="secondary" ellipsis>
              {item.installation_version} · {installationOriginLabel(item.installation_origin || "", L)}
            </Text>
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
            type={toolRepairHint(item, locale, L) ? "warning" : "secondary"}
            ellipsis={{ rows: 2, tooltip: details }}
            style={{ marginBottom: 0 }}
          >
            {details}
          </Paragraph>
        );
      },
    },
  ];

  const installationColumns: TableColumnsType<PlatformToolInstallation> = [
    {
      title: L("settings.tools.installations.columns.tool"),
      dataIndex: "tool",
      key: "tool",
      width: 150,
      render: (_, item) => (
        <Space orientation="vertical" size={0}>
          <Text strong>{item.tool}</Text>
          {item.upstream ? <Text type="secondary">{item.upstream}</Text> : null}
        </Space>
      ),
    },
    {
      title: L("settings.tools.installations.columns.version"),
      dataIndex: "version",
      key: "version",
      width: 110,
      render: (value: string) => <Tag>{value || "unknown"}</Tag>,
    },
    {
      title: L("settings.tools.installations.columns.origin"),
      dataIndex: "installation_origin",
      key: "origin",
      width: 140,
      render: (value: string) => <Tag color="blue">{installationOriginLabel(value, L)}</Tag>,
    },
    {
      title: L("settings.tools.installations.columns.path"),
      dataIndex: "resolved_path",
      key: "path",
      render: (_, item) => (
        <Tooltip title={item.resolved_path || item.entrypoint}>
          <Text code ellipsis>{item.resolved_path || item.entrypoint || "-"}</Text>
        </Tooltip>
      ),
    },
    {
      title: L("settings.tools.installations.columns.scope"),
      dataIndex: "environment_profiles",
      key: "scope",
      width: 130,
      render: (_, item) => (
        <Space wrap size={[4, 4]}>
          {item.environment_profiles.length
            ? item.environment_profiles.map((profile) => <Tag key={profile}>{profile}</Tag>)
            : <Tag>{L("settings.tools.installations.sharedScope")}</Tag>}
        </Space>
      ),
    },
  ];

  const table = (rows: PlatformToolInventoryItem[]) => rows.length ? (
    <Table
      rowKey="item_id"
      columns={columns}
      dataSource={[...rows].sort(
        (left, right) =>
          Number(left.callable) - Number(right.callable)
          || left.item_id.localeCompare(right.item_id),
      )}
      size="middle"
      tableLayout="fixed"
      pagination={{ pageSize: 10, showSizeChanger: false, showLessItems: true }}
      scroll={{ x: 600 }}
      className="tool-inventory-table"
    />
  ) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("settings.tools.empty")} />;

  return (
    <section id="settings-tools" className="settings-domain-section tool-runtime-card">
      <div className="settings-section-head tool-runtime-head">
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

      <Text type="secondary">
        {L("settings.tools.environmentScope", {
          environment: inventory?.environment_profile || L("settings.tools.environmentDefault"),
        })}
      </Text>

      <div className="tool-health-grid">
        <ToolHealthCard
          label={L("settings.tools.builtins")}
          value={`${builtinCallable}/${builtinTotal}`}
          detail={builtinCallable === builtinTotal
            ? L("settings.tools.health.allReady")
            : L("settings.tools.health.unavailableCount", { count: Math.max(0, builtinTotal - builtinCallable) })}
          tone={builtinCallable === builtinTotal ? "ok" : "warn"}
        />
        <ToolHealthCard
          label={L("settings.tools.adapters")}
          value={`${adapterCallable}/${adapterTotal}`}
          detail={adapterMissing === 0
            ? L("settings.tools.health.allReady")
            : L("settings.tools.health.adapterMissing", { count: adapterMissing })}
          tone={adapterMissing === 0 ? "ok" : "warn"}
        />
        <ToolHealthCard
          label={L("settings.tools.externalMcp")}
          value={`${externalMcpCallable}/${externalMcpTotal}`}
          detail={externalMcpTotal
            ? L("settings.tools.health.mcpDetail", {
                ready: mcpReady,
                degraded: mcpDegraded,
                blocked: mcpCredentialBlocked,
              })
            : L("settings.tools.health.mcpEmpty")}
          tone={mcpCredentialBlocked === 0 ? "ok" : "warn"}
        />
        <ToolHealthCard
          label={L("operatorTools.tabs.cli")}
          value={`${externalCliConfigured}/${externalCliTotal}`}
          detail={externalCliTotal
            ? L("settings.tools.health.cliDetail", {
                configured: externalCliConfigured,
                total: externalCliTotal,
              })
            : L("settings.tools.health.cliEmpty")}
          tone={externalCliTotal === externalCliConfigured ? "ok" : "neutral"}
        />
      </div>

      <div className="tool-runtime-guide">
        <div>
          <strong>{L("settings.tools.guide.title")}</strong>
          <p>{L("settings.tools.guide.description")}</p>
        </div>
        <Space wrap>
          {onNavigateSection ? (
            <Button onClick={() => onNavigateSection("settings-mcp")}>
              {L("settings.tools.guide.openMcp")}
            </Button>
          ) : null}
          {onNavigateSection ? (
            <Button onClick={() => onNavigateSection("settings-credentials")}>
              {L("settings.tools.guide.openCredentials")}
            </Button>
          ) : null}
          <Button type="link" onClick={() => setActiveInventoryTab("integration")}>
            {L("settings.tools.guide.openIntegration")}
          </Button>
        </Space>
      </div>

      {needsConfiguration > 0 ? (
        <Alert
          type="warning"
          showIcon
          title={L("settings.tools.summary.needsConfiguration", { count: needsConfiguration })}
          description={L("settings.tools.summary.needsConfigurationDetail")}
        />
      ) : inventory ? (
        <Alert type="success" showIcon title={L("settings.tools.summary.ready")} />
      ) : null}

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
        activeKey={activeInventoryTab}
        onChange={setActiveInventoryTab}
        items={[
          {
            key: "adapters",
            label: `${L("settings.tools.adapters")} (${groups.adapters.length})`,
            children: table(groups.adapters),
          },
          {
            key: "builtins",
            label: `${L("settings.tools.builtins")} (${groups.builtins.length})`,
            children: table(groups.builtins),
          },
          {
            key: "externalMcp",
            label: L("settings.tools.tab.mcpCount", {
              servers: mcpServerRows.length,
              tools: mcpToolRows.length,
            }),
            children: (
              <Space orientation="vertical" size="middle" style={{ width: "100%" }}>
                <Alert
                  type="info"
                  showIcon
                  title={L("settings.tools.mcpServerBoundaryNotice")}
                  description={L("settings.tools.mcpCatalogReadOnly")}
                />
                {mcpServerRows.length ? (
                  <>
                    <PagedItems
                      items={mcpServerRows}
                      pageSize={6}
                      className="mcp-server-grid"
                      pagerClassName="product-list-pager"
                      resetKey={activeMcpServerId}
                      getKey={(server) => server.item_id}
                      renderItem={(server) => {
                        const serverId = server.external_mcp_server_id || server.title;
                        const stats = mcpServerStats(mcpToolRows, serverId);
                        const selected = serverId === activeMcpServerId;
                        return (
                          <button
                            type="button"
                            className={`mcp-server-card${selected ? " is-selected" : ""}`}
                            aria-pressed={selected}
                            onClick={() => setSelectedMcpServerId(serverId)}
                          >
                            <span className="mcp-server-card-head">
                              <strong>{server.title || serverId}</strong>
                              <ToolStatusTag item={server} L={L} />
                            </span>
                            <span>{L("settings.tools.mcp.serverSummary", {
                              callable: stats.callable,
                              total: stats.total,
                            })}</span>
                            <span className="mcp-server-card-meta">
                              {stats.blocked > 0
                                ? L("settings.tools.mcp.serverBlocked", { count: stats.blocked })
                                : L("settings.tools.mcp.serverCredentialReady")}
                              {stats.degraded > 0 ? ` · ${L("settings.tools.mcp.serverDegraded", { count: stats.degraded })}` : ""}
                            </span>
                          </button>
                        );
                      }}
                    />
                    <div className="mcp-tool-workspace">
                      <div className="mcp-tool-workspace-head">
                        <strong>{L("settings.tools.mcp.toolWorkspace", { server: activeMcpServerId })}</strong>
                        <Text type="secondary">{L("settings.tools.mcpCatalogReadOnly")}</Text>
                      </div>
                      {table(selectedMcpTools)}
                    </div>
                    {onNavigateSection ? (
                      <div>
                        <Button onClick={() => onNavigateSection("settings-mcp")}>
                          {L("settings.tools.mcp.configure")}
                        </Button>
                      </div>
                    ) : null}
                  </>
                ) : (
                  <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("settings.tools.noMcpServers")} />
                )}
              </Space>
            ),
          },
          {
            key: "installations",
            label: L("settings.tools.tab.installations", { count: installationRows.length }),
            children: inventory?.installation_manifest?.loaded && installationRows.length ? (
              <Space orientation="vertical" size="middle" style={{ width: "100%" }}>
                <Alert
                  type="info"
                  showIcon
                  title={L("settings.tools.installations.notice", {
                    path: inventory.installation_manifest.path,
                  })}
                />
                <Table<PlatformToolInstallation>
                  rowKey="tool"
                  columns={installationColumns}
                  dataSource={installationRows}
                  size="middle"
                  pagination={{ pageSize: 10, showSizeChanger: false, showLessItems: true }}
                  scroll={{ x: 760 }}
                />
              </Space>
            ) : (
              <Empty
                image={Empty.PRESENTED_IMAGE_SIMPLE}
                description={L("settings.tools.installations.empty")}
              />
            ),
          },
          {
            key: "integration",
            label: L("settings.tools.tab.integration"),
            children: <OperatorToolSourcesPanel />,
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

function ToolHealthCard({
  label,
  value,
  detail,
  tone,
}: {
  label: string;
  value: string;
  detail: string;
  tone: "ok" | "warn" | "neutral";
}) {
  return (
    <div className={`tool-health-card is-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{detail}</small>
    </div>
  );
}

function mcpServerStats(
  tools: PlatformToolInventoryItem[],
  serverId: string,
): { total: number; callable: number; blocked: number; degraded: number } {
  const rows = tools.filter((item) => item.external_mcp_server_id === serverId);
  return {
    total: rows.length,
    callable: rows.filter((item) => item.callable).length,
    blocked: rows.filter(
      (item) => !item.callable && ["blocked", "unverified"].includes(item.credential_mode || ""),
    ).length,
    degraded: rows.filter(
      (item) => item.callable && item.credential_mode === "degraded",
    ).length,
  };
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

const INSTALLATION_ORIGIN_KEYS: Record<string, string> = {
  apt: "settings.tools.installations.origin.apt",
  apt_extracted_bundle: "settings.tools.installations.origin.aptExtracted",
  docker: "settings.tools.installations.origin.docker",
  npm_user: "settings.tools.installations.origin.npmUser",
  official_archive: "settings.tools.installations.origin.officialArchive",
  pipx: "settings.tools.installations.origin.pipx",
  remote_vm: "settings.tools.installations.origin.remoteVm",
  tool_venv: "settings.tools.installations.origin.toolVenv",
  user_release: "settings.tools.installations.origin.userRelease",
  user_repository: "settings.tools.installations.origin.userRepository",
  user_wrapper: "settings.tools.installations.origin.userWrapper",
};

function installationOriginLabel(
  origin: string,
  L: SettingsPageProps["L"],
): string {
  const normalized = String(origin || "").trim().toLowerCase();
  const key = INSTALLATION_ORIGIN_KEYS[normalized];
  if (key) return L(key);
  return normalized ? L("settings.tools.installations.origin.other", { origin: normalized }) : L("settings.tools.installations.origin.unknown");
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
  if (item.layer === "external_mcp" && !item.item_id.startsWith("mcp.server.")) {
    const keys = (item.missing_credentials || []).join(", ");
    if (item.credential_mode === "blocked") {
      return keys
        ? L("settings.tools.hint.credentialMissing", { keys })
        : L("settings.tools.hint.credentialRequired");
    }
    if (item.credential_mode === "unverified") {
      return L("settings.tools.hint.credentialUnverified");
    }
    if (item.credential_mode === "degraded") {
      return L("settings.tools.hint.credentialDegraded", { keys });
    }
  }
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
    if ((item.credential_mode || "") === "unverified") {
      return <Tag color="orange">{L("settings.tools.status.credentialUnverified")}</Tag>;
    }
    if ((item.credential_mode || "") === "blocked") {
      const keys = (item.missing_credentials || []).join(", ");
      return (
        <Tag color="orange">
          {keys
            ? L("settings.tools.status.credentialMissing", { keys })
            : L("settings.tools.status.credentialBlocked")}
        </Tag>
      );
    }
    if (item.callable && item.credential_mode === "degraded") {
      return <Tag color="gold">{L("settings.tools.status.degraded")}</Tag>;
    }
    if (item.callable) return <Tag color="success">{L("settings.tools.status.availableWithServer")}</Tag>;
    if (item.availability === "pending_approval") return <Tag color="gold">{L("settings.tools.status.serverPending")}</Tag>;
    if (item.availability === "invalid") return <Tag color="error">{L("settings.tools.status.serverInvalid")}</Tag>;
    if (item.availability === "blocked_by_server") {
      return <Tag color="warning">{L("settings.tools.status.blockedByServer")}</Tag>;
    }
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
