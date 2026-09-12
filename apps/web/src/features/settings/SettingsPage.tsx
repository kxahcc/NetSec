import { UserManagementPanel } from "../auth/UserManagementPanel";
import { useAuth } from "../auth/auth-context";
import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Button, Card, Menu, Space } from "antd";
import type { MenuProps } from "antd";

import { api } from "../../api";
import { WorkspaceOverview } from "../../components/product-workspace";
import { Panel } from "../../components/ui";
import { Badge } from "../../components/ui";
import { netsecQueryKeys } from "../../product/query-keys";
import type { PlatformToolInventoryResponse, RuntimeConfigurationStatus } from "../../types";
import {
  ControlPlaneSettings,
  KaliToolRuntimeSettings,
  McpConnectorSettings,
  ModelProviderSettings,
  ReportSettings,
  RiskModeSettings,
  RoleModelSettings,
  SubagentSettings,
} from "./settings-sections";
import { ArchivedConversationsCard } from "./ArchivedConversationsCard";
import { GovernancePanel } from "./GovernancePanel";
import { CredentialProvidersPanel } from "./CredentialProvidersPanel";
import { IntelligenceGovernancePanel } from "./IntelligenceGovernancePanel";
import { ProjectMemoryCard } from "./ProjectMemoryCard";
import { RuntimeDataSettings } from "./runtime-data-settings";
import { MODEL_AGENT_ROLES, storageBackendLabel } from "./settings-support";
import type { SettingsPageProps } from "./settings-types";

export function SettingsPage(props: SettingsPageProps) {
  const { user: currentUser } = useAuth();
  const isAdmin = !currentUser || currentUser.role === "admin";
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

  const toolInventoryQuery = useQuery({
    queryKey: netsecQueryKeys.global.toolInventory,
    queryFn: () => api.toolInventory() as Promise<PlatformToolInventoryResponse>,
    refetchOnWindowFocus: true,
    staleTime: 10_000,
  });
  const runtimeConfigQuery = useQuery({
    queryKey: netsecQueryKeys.global.runtimeConfig,
    queryFn: () => api.runtimeConfig() as Promise<RuntimeConfigurationStatus>,
    refetchOnWindowFocus: true,
    staleTime: 10_000,
  });
  // Nav-level summaries: the same queries the panels use, so they cost nothing
  // extra and the sidebar tells the operator what needs attention before they
  // open a domain.
  const credentialProvidersQuery = useQuery({
    queryKey: ["governance", "credential-providers"],
    queryFn: api.credentialProviders,
    staleTime: 15_000,
  });
  const subagentProfilesQuery = useQuery({
    queryKey: ["settings", "subagent-profiles"],
    queryFn: api.subagentProfiles,
    staleTime: 30_000,
  });
  const intelPendingQuery = useQuery({
    queryKey: ["governance", "intel-pending"],
    // Both governance queues expose {entries:[{status}]}; "candidate" is the
    // state that waits for an operator decision.
    queryFn: async () => {
      const [cve, evidence] = await Promise.all([api.learnedCves(), api.evidenceLearning()]);
      const pending = (payload: unknown) => {
        const entries = (payload as { entries?: Array<{ status?: string }> } | undefined)?.entries;
        return Array.isArray(entries)
          ? entries.filter((entry) => entry?.status === "candidate").length
          : 0;
      };
      return { pending_total: pending(cve) + pending(evidence) };
    },
    staleTime: 15_000,
  });
  const providerRows =
    ((credentialProvidersQuery.data as { providers?: Array<{ state?: string }> } | undefined)
      ?.providers) || [];
  const usableProviderCount = providerRows.filter(
    (row) => row.state === "ready" || row.state === "degraded",
  ).length;
  const subagentProfiles =
    ((subagentProfilesQuery.data as { profiles?: unknown[] } | undefined)?.profiles) || [];
  const intelPendingCount = Number(
    (intelPendingQuery.data as { pending_total?: number } | undefined)?.pending_total || 0,
  );
  const runtimeDatabase = runtimeConfigQuery.data?.active.database;
  const databaseMode = runtimeDatabase?.mode || systemStatus?.runtime?.database_mode;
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
  const databaseReady = runtimeDatabase?.connected ?? Boolean(systemStatus?.runtime?.database_connected);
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
  const toolMetrics = toolInventoryQuery.data?.metrics || systemStatus?.tools;
  const builtinTotal = numericMetric(toolMetrics, "builtin_total");
  const builtinCallable = numericMetric(toolMetrics, "builtin_callable");
  const adapterTotal = numericMetric(toolMetrics, "adapter_total");
  const adapterCallable = numericMetric(toolMetrics, "adapter_callable");
  const kaliKnown = numericMetric(toolMetrics, "kali_known");
  const kaliDetected = numericMetric(toolMetrics, "kali_detected");
  // The tool catalog is the Kali binaries plus the local service integrations
  // (ZAP / Burp / Metasploit RPC), so both summary lines below must count both
  // or they contradict the tools page ("48/49").
  const catalogTotal = kaliKnown + numericMetric(toolMetrics, "system_integration_total");
  const catalogCallable =
    numericMetric(toolMetrics, "kali_callable") +
    numericMetric(toolMetrics, "system_integration_callable");
  const toolMetricsAvailable = builtinTotal > 0 || adapterTotal > 0 || kaliKnown > 0;
  const toolStatus = toolMetricsAvailable
    ? `${catalogCallable}/${catalogTotal}`
    : toolInventoryQuery.isPending
      ? t("common.loading")
      : L("settings.tools.awaitingProbe");
  const toolDetail = toolMetricsAvailable
    ? L("settings.tools.navDetail", {
        callable: catalogCallable,
        total: catalogTotal,
        adapters: adapterCallable,
      })
    : L("settings.tools.awaitingProbeDetail");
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
      id: "settings-report",
      title: L("settings.report.navTitle"),
      ready: true,
      status: "",
      detail: L("settings.report.navDetail"),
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
      status: storageBackendLabel(databaseMode, L),
      detail: dataDetail,
    },
    {
      id: "settings-tools",
      title: L("settings.tools.navTitle"),
      ready: builtinCallable > 0 && adapterCallable > 0,
      status: toolStatus,
      detail: toolDetail,
    },
    {
      id: "settings-subagents",
      title: L("settings.subagents"),
      ready: true,
      status: subagentProfiles.length ? L("settings.navCount", { count: subagentProfiles.length }) : "",
      detail: L("settings.subagentsDetail"),
    },
    {
      id: "settings-archived",
      title: L("generated.archivedConversations"),
      ready: true,
      status: "",
      detail: L("generated.archivedConversationsDetail"),
    },
    {
      id: "settings-project-memory",
      title: L("generated.projectMemoryNavTitle"),
      ready: true,
      status: "",
      detail: L("generated.projectMemoryNavDetail"),
    },
    {
      id: "settings-governance",
      title: L("generated.governanceNavTitle"),
      ready: true,
      status: "",
      detail: L("generated.governanceNavDetail"),
    },
    {
      id: "settings-credentials",
      title: L("settings.credentialsNavTitle"),
      ready: true,
      status: providerRows.length ? `${usableProviderCount}/${providerRows.length}` : "",
      detail: L("settings.credentialsNavDetail"),
    },
    {
      id: "settings-intel",
      title: L("settings.intel"),
      ready: intelPendingCount === 0,
      status: L("settings.intelNavPending", { count: intelPendingCount }),
      detail: L("settings.intelDetail"),
    },
    {
      id: "settings-connection",
      title: L("generated.controlPlane"),
      ready: health?.status === "ok",
      status: health?.status === "ok" ? L("generated.connected.ca3dbaba") : L("generated.pending.a281f1f8"),
      detail: health?.status === "ok" ? L("generated.apiContractVerified") : L("generated.checkApiUrl"),
    },
  ];
  const visibleSections = isAdmin
    ? setupSections
    : setupSections.filter((section) => !["settings-governance", "settings-intel"].includes(section.id));
  const sectionItems = visibleSections.map((section) => ({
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
          { label: L("generated.dataBackend"), value: storageBackendLabel(databaseMode, L) },
          { label: "MCP", value: `${mcpMetrics.enabled_count || 0}/${mcpMetrics.connector_count || 0}` },
        ]}
        actions={
          <Space wrap>
            <Button type="default" onClick={() => runAction(refreshGlobal, L("generated.refreshSettingsFailed"))}>
              {t("common.refresh")}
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
        <Badge tone={(runtimeDatabase?.configured ?? systemStatus?.runtime?.database_configured) ? "ok" : "neutral"}>
          {storageBackendLabel(databaseMode, L)}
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
            {activeSection === "settings-report" ? <ReportSettings L={L} t={t} /> : null}
            {activeSection === "settings-mcp" ? <McpConnectorSettings {...props} /> : null}
            {activeSection === "settings-data" ? <RuntimeDataSettings {...props} /> : null}
            {activeSection === "settings-tools" ? <KaliToolRuntimeSettings {...props} /> : null}
            {activeSection === "settings-subagents" ? <SubagentSettings /> : null}
            {activeSection === "settings-archived" ? <ArchivedConversationsCard /> : null}
            {activeSection === "settings-project-memory" ? <ProjectMemoryCard /> : null}
            {isAdmin && activeSection === "settings-governance" ? <GovernancePanel L={L} runAction={runAction} /> : null}
            {isAdmin && activeSection === "settings-credentials" ? (
              <Panel id="settings-credentials" title={t("settings.credentialsNavTitle")} eyebrow={t("settings.credentialsEyebrow")} span="span-12">
                <CredentialProvidersPanel t={t} L={L} runAction={runAction} />
              </Panel>
            ) : null}
            {isAdmin && activeSection === "settings-intel" ? <IntelligenceGovernancePanel /> : null}
          </main>
        </div>
      </Card>
      <UserManagementPanel />
    </>
  );
}

function numericMetric(metrics: object | null | undefined, name: string): number {
  const value = Number((metrics as Record<string, unknown> | null | undefined)?.[name] ?? 0);
  return Number.isFinite(value) ? value : 0;
}
