import { useState } from "react";
import { Button, Segmented, Space, Steps } from "antd";

import { WorkspaceOverview } from "../../components/product-workspace";
import { Badge } from "../../components/ui";
import {
  ControlPlaneSettings,
  KaliToolRuntimeSettings,
  KnowledgeRuntimeSettings,
  McpConnectorSettings,
  ModelProviderSettings,
  RiskModeSettings,
  RoleModelSettings,
} from "./settings-sections";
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
    passiveTools,
    webTools,
    runAction,
    refreshGlobal,
    onOpenWorkspace,
  } = props;

  const latestKnowledgeIndex = knowledgeIndexRuns[0] || null;
  const configuredRoleCount = roleProfiles.filter((profile) => profile.configured).length;
  const mcpMetrics = mcpConnectorConfig?.metrics || {};
  const liveProbePassed = Boolean(modelProviderCheck?.live_probe && modelProviderCheck.probe_status === "ok");
  const liveProbeFailed = Boolean(modelProviderCheck?.live_probe && modelProviderCheck.probe_status === "failed");
  const modelStatus = !modelProvider?.configured
    ? L("未保存", "Not saved")
    : liveProbePassed
      ? L("实时验证通过", "Live verified")
      : liveProbeFailed
        ? L("实时验证失败", "Live check failed")
        : L("已保存，待验证", "Saved, not verified");
  const [activeSection, setActiveSection] = useState("settings-model");
  const setupSteps = [
    {
      id: "settings-model",
      title: L("默认模型", "Default model"),
      ready: liveProbePassed,
      detail: modelProvider?.configured ? modelStatus : L("配置 Provider 与 API Key", "Configure provider and API key"),
    },
    {
      id: "settings-roles",
      title: L("角色模型", "Role routes"),
      ready: configuredRoleCount > 0,
      detail: `${configuredRoleCount}/${MODEL_AGENT_ROLES.length}`,
    },
    {
      id: "settings-knowledge",
      title: "Knowledge / RAG",
      ready: knowledgeCatalog.length > 0 || Boolean(latestKnowledgeIndex?.embedding_count),
      detail: knowledgeCatalog.length ? L(`${knowledgeCatalog.length} 个来源`, `${knowledgeCatalog.length} sources`) : L("可稍后导入", "can import later"),
    },
    {
      id: "settings-tools",
      title: L("Kali 工具", "Kali tools"),
      ready: webTools.length > 0 && webTools.every((tool) => tool.available),
      detail: `${webTools.filter((tool) => tool.available).length}/${webTools.length}`,
    },
  ];
  const sectionItems = [
    {
      id: "settings-connection",
      title: L("控制面连接", "Control Plane"),
      status: health?.status === "ok" ? L("已连接", "Connected") : L("待连接", "Pending"),
    },
    {
      id: "settings-model",
      title: L("默认模型", "Default model"),
      status: modelStatus,
    },
    {
      id: "settings-roles",
      title: L("角色模型", "Role routes"),
      status: `${configuredRoleCount}/${MODEL_AGENT_ROLES.length}`,
    },
    {
      id: "settings-risk",
      title: L("风险模式", "Risk mode"),
      status: riskModeLabel(engagementForm.riskMode),
    },
    {
      id: "settings-mcp",
      title: "MCP",
      status: `${mcpMetrics.enabled_count || 0}/${mcpMetrics.connector_count || 0}`,
    },
    {
      id: "settings-knowledge",
      title: "Knowledge / RAG",
      status: `${knowledgeCatalog.length}`,
    },
    {
      id: "settings-tools",
      title: L("Kali 工具", "Kali tools"),
      status: `${webTools.filter((tool) => tool.available).length}/${webTools.length}`,
    },
  ];

  return (
    <>
      <WorkspaceOverview
        eyebrow={L("系统设置", "Settings")}
        title={L("配置中心", "Configuration Center")}
        description={L(
          "模型、知识库、外部连接器和 Kali 工具环境在这里集中配置；任务会话会自动读取这些能力。",
          "Configure models, knowledge base, external connectors and Kali tools here. Agent sessions will use these capabilities automatically.",
        )}
        metrics={[
          { label: L("默认模型", "Default model"), value: modelStatus },
          { label: L("角色路线", "Role routes"), value: `${configuredRoleCount}/${MODEL_AGENT_ROLES.length}` },
          { label: "MCP", value: String(mcpMetrics.connector_count || 0) },
          { label: "Knowledge", value: L(`${knowledgeCatalog.length} 个来源`, `${knowledgeCatalog.length} sources`) },
          { label: L("Kali 工具", "Kali tools"), value: String(passiveTools.length + webTools.length) },
        ]}
        actions={
          <Space wrap>
            <Button type="default" onClick={() => runAction(refreshGlobal, L("刷新设置失败", "Refresh settings failed"))}>
              {t("common.refresh")}
            </Button>
            <Button type="default" onClick={() => onOpenWorkspace("validation")}>
              {L("部署验证", "Deployment validation")}
            </Button>
          </Space>
        }
      >
        <Badge tone={health?.status === "ok" ? "ok" : "warn"}>
          {health?.status === "ok" ? L("控制面已连接", "Control Plane connected") : L("控制面未连接", "Control Plane offline")}
        </Badge>
        <Badge tone={modelProviderCapabilities?.litellm_available ? "ok" : "neutral"}>
          LiteLLM {modelProviderCapabilities?.litellm_available ? L("可用", "available") : L("扩展未启用", "extension inactive")}
        </Badge>
        <Badge tone={systemStatus?.runtime?.database_configured ? "ok" : "neutral"}>
          {storageBackendLabel(systemStatus?.runtime?.database_mode, locale)}
        </Badge>
        <Badge tone={latestKnowledgeIndex?.embedding_count ? "ok" : "neutral"}>
          {latestKnowledgeIndex?.embedding_provider
            ? `${L("向量索引", "Embedding")} ${latestKnowledgeIndex.embedding_provider}`
            : L("向量索引待建立", "Embedding index pending")}
        </Badge>
      </WorkspaceOverview>

      <section className="settings-start-path panel span-12">
        <div className="settings-start-head">
          <div>
            <p className="eyebrow">{L("首测路径", "First-run path")}</p>
            <h3>{L("按顺序完成运行配置", "Configure the runtime in order")}</h3>
          </div>
          <Button type="primary" onClick={() => onOpenWorkspace("cockpit")}>
            {L("回到 Agent", "Back to Agent")}
          </Button>
        </div>
        <Steps
          className="settings-setup-steps"
          current={Math.max(0, setupSteps.findIndex((step) => step.id === activeSection))}
          onChange={(index) => setActiveSection(setupSteps[index]?.id || "settings-model")}
          responsive
          size="small"
          items={setupSteps.map((step) => ({
            title: step.title,
            description: step.detail,
            status: step.ready ? "finish" : activeSection === step.id ? "process" : "wait",
          }))}
        />
      </section>

      <Segmented
        className="settings-section-segmented span-12"
        block
        value={activeSection}
        onChange={(value) => setActiveSection(String(value))}
        options={sectionItems.map((item) => ({
          value: item.id,
          label: (
            <span className="settings-segment-label">
              <strong>{item.title}</strong>
              <small>{item.status}</small>
            </span>
          ),
        }))}
      />

      {activeSection === "settings-connection" ? <ControlPlaneSettings {...props} /> : null}
      {activeSection === "settings-model" ? <ModelProviderSettings {...props} /> : null}
      {activeSection === "settings-roles" ? <RoleModelSettings {...props} /> : null}
      {activeSection === "settings-risk" ? <RiskModeSettings {...props} /> : null}
      {activeSection === "settings-mcp" ? <McpConnectorSettings {...props} /> : null}
      {activeSection === "settings-knowledge" ? <KnowledgeRuntimeSettings {...props} /> : null}
      {activeSection === "settings-tools" ? <KaliToolRuntimeSettings {...props} /> : null}
    </>
  );
}
