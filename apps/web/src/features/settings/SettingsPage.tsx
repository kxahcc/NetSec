import { AdminPasswordPanel } from "../auth/AdminPasswordPanel";
import { useAuth } from "../auth/auth-context";
import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Button, Card, Menu, Space } from "antd";
import type { MenuProps } from "antd";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { WorkspaceOverview } from "../../components/product-workspace";
import { Panel } from "../../components/ui";
import { Badge } from "../../components/ui";
import { netsecQueryKeys } from "../../product/query-keys";
import { useActionFeedback } from "../../product/feedback";
import { useWorkspaceNavigation } from "../../product/workspace-navigation";
import type {
  PlatformToolInventoryResponse,
  RuntimeConfigurationStatus,
  RuntimePolicyView,
} from "../../types";
import {
  ControlPlaneSettings,
  KaliToolRuntimeSettings,
  McpConnectorSettings,
  ModelProviderSettings,
  RoleModelSettings,
} from "./settings-sections";
import { CredentialProvidersPanel } from "./CredentialProvidersPanel";
import { RuntimeDataSettings } from "./runtime-data-settings";
import { RuntimePolicySettings } from "./runtime-policy-settings";
import { storageBackendLabel } from "./settings-support";
import type { SettingsPageProps } from "./settings-types";
import { useSettingsController } from "./use-settings-controller";

export function SettingsPage() {
  const feedback = useActionFeedback();
  const { setActiveWorkspace } = useWorkspaceNavigation();
  const { L } = useI18n();
  const runAction = (action: () => Promise<unknown> | unknown, label?: string) => {
    void (async () => {
      const release = feedback.loading();
      try {
        await action();
      } catch (error) {
        feedback.error(userFacingErrorMessage(error, L, label || L("generated.actionFailed")));
      } finally {
        release();
      }
    })();
  };
  const props = useSettingsController({ runAction, onOpenWorkspace: setActiveWorkspace });
  return <SettingsPageContent {...props} />;
}


function SettingsPageContent(props: SettingsPageProps) {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { authRequired } = useAuth();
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
    runtimeV3ModelRoles,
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
  const runtimePolicyQuery = useQuery({
    queryKey: netsecQueryKeys.global.runtimePolicy,
    queryFn: () => api.runtimePolicy() as Promise<RuntimePolicyView>,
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
  const providerRows =
    ((credentialProvidersQuery.data as { providers?: Array<{ state?: string }> } | undefined)
      ?.providers) || [];
  const usableProviderCount = providerRows.filter(
    (row) => row.state === "ready" || row.state === "degraded",
  ).length;
  const runtimeDatabase = runtimeConfigQuery.data?.active.database;
  const retrievalStrategy = runtimeConfigQuery.data?.active.retrieval?.strategy || "bm25";
  const databaseMode = runtimeDatabase?.mode || systemStatus?.runtime?.database_mode;
  const latestKnowledgeIndex = knowledgeIndexRuns[0] || null;
  const configuredRoleCount = roleProfiles.filter((profile) => profile.configured).length;
  const roleCount = runtimeV3ModelRoles.length;
  const roleRouteStatus = roleCount
    ? L("settings.roles.roleCount", { count: roleCount })
    : L("common.loading");
  const roleRouteDetail = roleCount === 0
    ? L("common.loading")
    : configuredRoleCount === roleCount
      ? L("settings.roles.allActive", { count: roleCount })
      : modelProvider?.configured
        ? L("settings.roles.activeCount", { active: configuredRoleCount, total: roleCount })
        : L("settings.roles.waitingForDefault", { count: roleCount });
  const mcpMetrics = mcpConnectorConfig?.metrics || {};
  const vectorIndexReady = Boolean(latestKnowledgeIndex?.embedding_count);
  const knowledgeSourceReady = knowledgeCatalog.length > 0;
  const databaseReady = runtimeDatabase?.connected ?? Boolean(systemStatus?.runtime?.database_connected);
  const retrievalReady = retrievalStrategy === "bm25"
    ? knowledgeSourceReady
    : knowledgeSourceReady && vectorIndexReady;
  const dataReady = databaseReady && retrievalReady;
  const dataDetail = retrievalStrategy === "bm25"
    ? knowledgeSourceReady
      ? L("settings.knowledgeRetrieval.bm25Summary")
      : L("generated.importKnowledgeOrEnableEmbeddings")
    : vectorIndexReady
      ? L("generated.vectorIndex", { value1: latestKnowledgeIndex?.embedding_provider || "-" })
      : knowledgeSourceReady
        ? L("generated.sourcesAvailableVectorsPending")
        : L("generated.importKnowledgeOrEnableEmbeddings");
  const liveProbePassed = Boolean(modelProviderCheck?.live_probe && modelProviderCheck.probe_status === "ok");
  const liveProbeFailed = Boolean(modelProviderCheck?.live_probe && modelProviderCheck.probe_status === "failed");
  const modelStatus = !modelProvider?.configured
    ? L("settings.model.notConfigured")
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
  const externalMcpTotal = numericMetric(toolMetrics, "external_mcp_total");
  const externalMcpCallable = numericMetric(toolMetrics, "external_mcp_callable");
  const externalCliTotal = numericMetric(toolMetrics, "external_cli_total");
  const externalCliConfigured = numericMetric(toolMetrics, "external_cli_configured");
  const totalCapabilities = builtinTotal + adapterTotal + externalMcpTotal + externalCliTotal;
  const callableCapabilities = builtinCallable + adapterCallable + externalMcpCallable + externalCliConfigured;
  const toolMetricsAvailable = totalCapabilities > 0;
  const toolStatus = toolMetricsAvailable
    ? `${callableCapabilities}/${totalCapabilities}`
    : toolInventoryQuery.isPending
      ? t("common.loading")
      : L("settings.tools.awaitingProbe");
  const toolDetail = toolMetricsAvailable
    ? L("settings.tools.navDetail", {
        callable: callableCapabilities,
        total: totalCapabilities,
        adapters: adapterCallable,
      })
    : L("settings.tools.awaitingProbeDetail");
  const [activeSection, setActiveSection] = useState(
    () => searchParams.get("section") || "settings-model",
  );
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
      ready: roleCount > 0 && configuredRoleCount === roleCount,
      status: roleRouteStatus,
      detail: roleRouteDetail,
    },
    {
      id: "settings-runtime-policy",
      title: L("r4.policy.navTitle"),
      ready: Boolean(runtimePolicyQuery.data),
      status: runtimePolicyQuery.data
        ? `${L("r4.policy.revision")} #${runtimePolicyQuery.data.revision}`
        : L("common.loading"),
      detail: L("r4.policy.navDetail"),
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
      id: "settings-credentials",
      title: L("settings.credentialsNavTitle"),
      ready: true,
      status: providerRows.length ? `${usableProviderCount}/${providerRows.length}` : "",
      detail: L("settings.credentialsNavDetail"),
    },
    {
      id: "settings-connection",
      title: L("generated.controlPlane"),
      ready: health?.status === "ok",
      status: health?.status === "ok" ? L("generated.connected.ca3dbaba") : L("generated.pending.a281f1f8"),
      detail: health?.status === "ok" ? L("generated.apiContractVerified") : L("generated.checkApiUrl"),
    },
    ...(authRequired
      ? [{
          id: "settings-admin",
          title: L("auth.adminSecurity"),
          ready: true,
          status: L("auth.singleAdminStatus"),
          detail: L("auth.adminSecurityDetail"),
        }]
      : []),
  ];
  const visibleSections = setupSections;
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
            <Button type="default" onClick={() => navigate("/onboarding")}>
              {L("onboarding.openFromSettings")}
            </Button>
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
        <Badge tone={retrievalReady ? "ok" : "neutral"}>
          {retrievalStrategy === "bm25"
            ? L("settings.knowledgeRetrieval.bm25Summary")
            : latestKnowledgeIndex?.embedding_provider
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
              <Button size="small" type="link" onClick={() => onOpenWorkspace("agent_chat")}>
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
                {activeSetupSection.ready
                  ? L("generated.ready.e2c1df9a")
                  : activeSetupSection.status || L("generated.needsSetup")}
              </Badge>
            </div>

            {activeSection === "settings-connection" ? <ControlPlaneSettings {...props} /> : null}
            {activeSection === "settings-model" ? <ModelProviderSettings {...props} /> : null}
            {activeSection === "settings-roles" ? <RoleModelSettings {...props} /> : null}
            {activeSection === "settings-runtime-policy" ? (
              <RuntimePolicySettings L={L} />
            ) : null}
            {activeSection === "settings-mcp" ? <McpConnectorSettings {...props} /> : null}
            {activeSection === "settings-data" ? <RuntimeDataSettings {...props} /> : null}
            {activeSection === "settings-tools" ? (
              <KaliToolRuntimeSettings {...props} onNavigateSection={setActiveSection} />
            ) : null}
            {activeSection === "settings-credentials" ? (
              <Panel id="settings-credentials" title={t("settings.credentialsNavTitle")} eyebrow={t("settings.credentialsEyebrow")} span="span-12">
                <CredentialProvidersPanel t={t} L={L} runAction={runAction} />
              </Panel>
            ) : null}
            {authRequired && activeSection === "settings-admin" ? (
              <Panel id="settings-admin" title={L("auth.adminSecurity")} eyebrow={L("auth.adminSecurity")} span="span-12">
                <AdminPasswordPanel />
              </Panel>
            ) : null}
          </main>
        </div>
      </Card>
    </>
  );
}

function numericMetric(metrics: object | null | undefined, name: string): number {
  const value = Number((metrics as Record<string, unknown> | null | undefined)?.[name] ?? 0);
  return Number.isFinite(value) ? value : 0;
}
