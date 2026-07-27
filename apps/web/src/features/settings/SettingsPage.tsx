import { useMemo, useState } from "react";
import { Button, Card, Menu, Space } from "antd";
import type { MenuProps } from "antd";

import { WorkspaceOverview } from "../../components/product-workspace";
import { Badge } from "../../components/ui";
import {
  ControlPlaneSettings,
  KaliToolRuntimeSettings,
  McpConnectorSettings,
  ModelProviderSettings,
  RiskModeSettings,
  RoleModelSettings,
} from "./settings-sections";
import { RuntimeDataSettings } from "./runtime-data-settings";
import { MODEL_AGENT_ROLES, storageBackendLabel } from "./settings-support";
import type { SettingsPageProps } from "./settings-types";

export function SettingsPage(props: SettingsPageProps) {
  const {
    L,
    t,
    locale,
    health,
    systemStatus,
    modelProvider,
    modelProviderCapabilities,
    modelProviderCheck,
    roleProfiles,
    riskModeLabel,
    engagementForm,
    mcpConnectorConfig,
    knowledgeCatalog,
    knowledgeIndexRuns,
    runAction,
    refreshGlobal,
    onOpenWorkspace,
  } = props;

  const latestKnowledgeIndex = knowledgeIndexRuns[0] || null;
  const configuredRoleCount = roleProfiles.filter((profile) => profile.configured).length;
  const roleCount = MODEL_AGENT_ROLES.length;
  const roleRouteStatus = L("settings.roles.roleCount", { count: roleCount });
  const roleRouteDetail = configuredRoleCount === roleCount
    ? L("settings.roles.allActive", { count: roleCount })
    : modelProvider?.configured
      ? L("settings.roles.activeCount", { active: configuredRoleCount, total: roleCount })
      : L("settings.roles.waitingForDefault", { count: roleCount });
  const mcpMetrics = mcpConnectorConfig?.metrics || {};
  const vectorIndexReady = Boolean(latestKnowledgeIndex?.embedding_count);
  const knowledgeSourceReady = knowledgeCatalog.length > 0;
  const databaseReady = Boolean(systemStatus?.runtime?.database_connected);
  const dataReady = databaseReady && (knowledgeSourceReady || vectorIndexReady);
  const dataDetail = vectorIndexReady
    ? L("generated.vectorIndex", { value1: latestKnowledgeIndex?.embedding_provider || "-" })
    : knowledgeSourceReady
      ? L("generated.sourcesAvailableVectorsPending")
      : L("generated.importKnowledgeOrEnableEmbeddings");
  const liveProbePassed = Boolean(modelProviderCheck?.live_probe && modelProviderCheck.probe_status === "ok");
  const liveProbeFailed = Boolean(modelProviderCheck?.live_probe && modelProviderCheck.probe_status === "failed");
  const modelStatus = !modelProvider?.configured
    ? L("generated.notSaved")
    : liveProbePassed
      ? L("generated.liveVerified")
      : liveProbeFailed
        ? L("generated.liveCheckFailed")
        : L("generated.savedNotVerified");
  const litellmStatusText = modelProviderCapabilities?.litellm_available
    ? L("generated.litellmInstalled")
    : systemStatus?.model?.fallback_active
      ? L("generated.litellmUnavailableCompatibleBackendActive")
      : L("generated.litellmUnavailable");
  const [activeSection, setActiveSection] = useState("settings-model");
  const selectedSectionKeys = useMemo(() => [activeSection], [activeSection]);
  const setupSections = [
    {
      id: "settings-model",
      title: L("generated.defaultModel"),
      ready: liveProbePassed,
      status: modelStatus,
      detail: modelProvider?.configured ? modelStatus : L("generated.configureProviderAndApiKey"),
    },
    {
      id: "settings-roles",
      title: L("generated.roleRoutes"),
      ready: configuredRoleCount === roleCount,
      status: roleRouteStatus,
      detail: roleRouteDetail,
    },
    {
      id: "settings-risk",
      title: L("generated.riskMode"),
      ready: Boolean(engagementForm.riskMode),
      status: riskModeLabel(engagementForm.riskMode),
      detail: riskModeLabel(engagementForm.riskMode),
    },
    {
      id: "settings-mcp",
      title: "MCP",
      ready: true,
      status: `${mcpMetrics.enabled_count || 0}/${mcpMetrics.connector_count || 0}`,
      detail: L("generated.optionalExternalMcpConnectors"),
    },
    {
      id: "settings-data",
      title: L("generated.dataRag"),
      ready: dataReady,
      status: storageBackendLabel(systemStatus?.runtime?.database_mode, L),
      detail: dataDetail,
    },
    {
      id: "settings-tools",
      title: L("settings.tools.navTitle"),
      ready: Boolean(systemStatus?.tools?.builtin_callable) && Boolean(systemStatus?.tools?.adapter_callable),
      status: `${systemStatus?.tools?.kali_detected ?? 0}/${systemStatus?.tools?.kali_known ?? 0}`,
      detail: L("settings.tools.navDetail", {
        detected: systemStatus?.tools?.kali_detected ?? 0,
        known: systemStatus?.tools?.kali_known ?? 0,
        callable: systemStatus?.tools?.adapter_callable ?? 0,
      }),
    },
    {
      id: "settings-connection",
      title: L("generated.controlPlane"),
      ready: health?.status === "ok",
      status: health?.status === "ok" ? L("generated.connected.ca3dbaba") : L("generated.pending.a281f1f8"),
      detail: health?.status === "ok" ? L("generated.apiContractVerified") : L("generated.checkApiUrl"),
    },
  ];
  const sectionItems = setupSections.map((section) => ({
    key: section.id,
    label: (
      <span className="settings-nav-label">
        <span>{section.title}</span>
        <small>{section.status}</small>
      </span>
    ),
  })) satisfies MenuProps["items"];
  const activeSetupSection = setupSections.find((section) => section.id === activeSection) || setupSections[0];

  return (
    <>
      <WorkspaceOverview
        eyebrow={L("generated.settings")}
        title={L("generated.configurationCenter")}
        description={L("generated.thisAreaManagesSystemLevelConfigurationOnlyExecutionApprovalsAndReportsStay")}
        metrics={[
          { label: L("generated.defaultModel"), value: modelStatus },
          { label: L("generated.roleRoutes.acffd052"), value: roleRouteStatus },
          { label: L("generated.dataBackend"), value: storageBackendLabel(systemStatus?.runtime?.database_mode, L) },
          { label: "MCP", value: `${mcpMetrics.enabled_count || 0}/${mcpMetrics.connector_count || 0}` },
        ]}
        actions={
          <Space wrap>
            <Button type="default" onClick={() => runAction(refreshGlobal, L("generated.refreshSettingsFailed"))}>
              {t("common.refresh")}
            </Button>
            <Button type="default" onClick={() => onOpenWorkspace("validation")}>
              {L("generated.deploymentValidation")}
            </Button>
          </Space>
        }
      >
        <Badge tone={health?.status === "ok" ? "ok" : "warn"}>
          {health?.status === "ok" ? L("generated.controlPlaneConnected") : L("generated.controlPlaneOffline")}
        </Badge>
        <Badge tone={modelProviderCapabilities?.litellm_available ? "ok" : systemStatus?.model?.fallback_active ? "warn" : "neutral"}>
          {litellmStatusText}
        </Badge>
        <Badge tone={systemStatus?.runtime?.database_configured ? "ok" : "neutral"}>
          {storageBackendLabel(systemStatus?.runtime?.database_mode, L)}
        </Badge>
        <Badge tone={latestKnowledgeIndex?.embedding_count ? "ok" : "neutral"}>
          {latestKnowledgeIndex?.embedding_provider
            ? `${L("generated.embedding")} ${latestKnowledgeIndex.embedding_provider}`
            : knowledgeCatalog.length
              ? L("generated.lexicalRetrievalAvailable")
              : L("generated.embeddingIndexPending")}
        </Badge>
      </WorkspaceOverview>

      <Card className="settings-product-console span-12" variant="borderless">
        <div className="settings-product-layout">
          <aside className="settings-product-sidebar" aria-label={L("generated.settingsSections.bf1c11c7")}>
            <div className="settings-product-sidebar-head">
              <span>{L("generated.domains")}</span>
              <Button size="small" type="link" onClick={() => onOpenWorkspace("cockpit")}>
                {L("generated.back")}
              </Button>
            </div>
            <Menu
              mode="inline"
              selectedKeys={selectedSectionKeys}
              onClick={({ key }) => setActiveSection(String(key))}
              items={sectionItems}
            />
          </aside>
          <main className="settings-product-main">
            <div className="settings-domain-head">
              <div>
                <p className="eyebrow">{L("generated.currentDomain")}</p>
                <h3>{activeSetupSection.title}</h3>
                <small>{activeSetupSection.detail}</small>
              </div>
              <Badge tone={activeSetupSection.ready ? "ok" : "warn"}>
                {activeSetupSection.ready ? L("generated.ready.e2c1df9a") : L("generated.needsSetup")}
              </Badge>
            </div>

            {activeSection === "settings-connection" ? <ControlPlaneSettings {...props} /> : null}
            {activeSection === "settings-model" ? <ModelProviderSettings {...props} /> : null}
            {activeSection === "settings-roles" ? <RoleModelSettings {...props} /> : null}
            {activeSection === "settings-risk" ? <RiskModeSettings {...props} /> : null}
            {activeSection === "settings-mcp" ? <McpConnectorSettings {...props} /> : null}
            {activeSection === "settings-data" ? <RuntimeDataSettings {...props} /> : null}
            {activeSection === "settings-tools" ? <KaliToolRuntimeSettings {...props} /> : null}
          </main>
        </div>
      </Card>
    </>
  );
}
