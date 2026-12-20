import { ReloadOutlined } from "@ant-design/icons";
import { Alert, Button, Space, Tag, Typography } from "antd";
import { useQueryClient } from "@tanstack/react-query";

import { ProjectResourceBindingPanel } from "../../components/project-resource-binding-panel";
import { WorkspaceOverview } from "../../components/product-workspace";
import { useI18n } from "../../i18n";
import { useActionFeedback } from "../../product/feedback";
import { formatCount } from "../../product/number-format";
import { netsecQueryKeys } from "../../product/query-keys";
import { useProjectResourceBindings } from "../../product/use-project-resource-bindings";
import { McpConnectorSettings } from "../settings/settings-sections";
import { useMcpConnectorController } from "./use-mcp-controller";

const { Text } = Typography;

function shortStatusLabel(L: (key: string) => string, value: string): string {
  const normalized = value === "warn" ? "warning" : value;
  const key = `settings.status.${normalized}`;
  const label = L(key);
  return label === key ? normalized || L("r4.common.notAvailable") : label;
}

export function McpCatalogPage() {
  const { L, t } = useI18n();
  const feedback = useActionFeedback();
  const queryClient = useQueryClient();
  const mcp = useMcpConnectorController();
  const bindings = useProjectResourceBindings("mcp_connectors");

  const runAction = (
    action: () => Promise<unknown> | unknown,
    label?: string,
  ) => {
    void (async () => {
      const release = feedback.loading();
      try {
        await action();
      } catch (error) {
        feedback.error(
          error instanceof Error ? error.message : label || L("generated.actionFailed"),
        );
      } finally {
        release();
      }
    })();
  };

  const connectorIds = new Set(mcp.mcpConnectors.map((connector) => connector.server_id));
  const approvedCount = mcp.mcpConnectors.filter(
    (connector) => connector.approval_status === "approved" && connector.availability === "configured",
  ).length;
  const projectsWithMcp = bindings.rows.filter((row) =>
    row.enabledIds.some((id) => connectorIds.has(id)),
  ).length;
  const refresh = async () => {
    await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.mcpConnectors });
    await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.toolInventory });
    await bindings.refetch();
  };

  return (
    <div className="span-12 runtime-v3-page-stack r4-page r4-mcp-page">
      <WorkspaceOverview
        eyebrow={L("nav.mcp")}
        title={L("r4.mcp.title")}
        description={L("r4.mcp.description")}
        metrics={[
          { label: L("r4.mcp.metricConnectors"), value: formatCount(mcp.mcpConnectors.length) },
          { label: L("r4.mcp.metricApproved"), value: formatCount(approvedCount) },
          { label: L("r4.mcp.metricTools"), value: formatCount(mcp.mcpToolSchemas.length) },
          { label: L("r4.mcp.metricProjects"), value: formatCount(projectsWithMcp) },
        ]}
        actions={(
          <Button
            icon={<ReloadOutlined />}
            loading={mcp.mcpLoading || bindings.fetching}
            onClick={() => runAction(refresh, L("generated.actionFailed"))}
          >
            {L("r4.common.refresh")}
          </Button>
        )}
      />

      {mcp.mcpError ? (
        <section className="panel span-12">
          <Alert type="error" showIcon message={L("r4.mcp.loadFailed")} description={mcp.mcpError.message} />
        </section>
      ) : null}
      <ProjectResourceBindingPanel
        category="mcp_connectors"
        resourceIds={Array.from(connectorIds)}
      />

      <section className="panel span-12 r4-mcp-usage-panel">
        <div className="runtime-v3-section-head-row">
          <div>
            <p className="eyebrow">{L("r4.resources.usageTitle")}</p>
            <h2>{L("r4.resources.usageTitle")}</h2>
          </div>
          <Text type="secondary">{L("r4.resources.usageHint")}</Text>
        </div>
        {mcp.mcpConnectors.length ? (
          <div className="r4-binding-grid">
            {mcp.mcpConnectors.map((connector) => {
              const using = bindings.projectsUsing(connector.server_id);
              return (
                <article className="r4-binding-card" key={connector.server_id}>
                  <div className="r4-binding-card-head">
                    <Text strong>{connector.server_id}</Text>
                    <Space size={[4, 4]} wrap>
                      <Tag>{connector.transport}</Tag>
                      <Tag color={connector.approval_status === "approved" ? "success" : "gold"}>
                        {connector.approval_status}
                      </Tag>
                      <Tag color={connector.availability === "configured" ? "success" : connector.availability === "invalid" ? "error" : "default"}>
                        {shortStatusLabel(L, connector.availability)}
                      </Tag>
                    </Space>
                  </div>
                  <Text type="secondary">
                    {using.length
                      ? L("r4.mcp.projectsUsing", { projects: using.map((row) => row.title).join(" · ") })
                      : L("r4.mcp.noProjectsUsing")}
                  </Text>
                </article>
              );
            })}
          </div>
        ) : (
          <Text type="secondary">{t("settings.mcp.empty")}</Text>
        )}
      </section>

      <McpConnectorSettings
        L={L}
        t={t}
        mcpConnectorConfig={mcp.mcpConnectorConfig}
        mcpConnectors={mcp.mcpConnectors}
        selectedMcpConnectorId={mcp.selectedMcpConnectorId}
        setSelectedMcpConnectorId={mcp.setSelectedMcpConnectorId}
        mcpConnectorForm={mcp.mcpConnectorForm}
        setMcpConnectorForm={mcp.setMcpConnectorForm}
        mcpProbeResult={mcp.mcpProbeResult}
        mcpToolSchemas={mcp.mcpToolSchemas}
        runAction={runAction}
        saveMcpConnector={mcp.saveMcpConnector}
        probeMcpConnector={mcp.probeMcpConnector}
        deleteMcpConnector={mcp.deleteMcpConnector}
      />
    </div>
  );
}
