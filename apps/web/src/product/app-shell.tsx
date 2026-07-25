import {
  ApartmentOutlined,
  AppstoreOutlined,
  DatabaseOutlined,
  DeploymentUnitOutlined,
  FileTextOutlined,
  MessageOutlined,
  MenuOutlined,
  SettingOutlined,
  ThunderboltOutlined,
} from "@ant-design/icons";
import { Button, Drawer, Grid, Layout, Menu, Space, Spin, Tooltip, Typography } from "antd";
import { useEffect, useState, type ReactNode } from "react";

import { LanguageSelector } from "../components/ui";
import { ConversationSidebar } from "../features/cockpit/ConversationSidebar";
import type { AgentConversationSummary, HealthStatus } from "../types";
import { compact } from "../ui-format";
import type { WorkspaceId } from "./workspaces";

type ShellWorkspace = {
  id: WorkspaceId;
  labelKey: string;
  descriptionKey: string;
  icon: string;
};

const { Header, Sider, Content } = Layout;
const { Title } = Typography;
const { useBreakpoint } = Grid;

const WORKSPACE_ICON: Record<string, ReactNode> = {
  MessageOutlined: <MessageOutlined />,
  AppstoreOutlined: <AppstoreOutlined />,
  ApartmentOutlined: <ApartmentOutlined />,
  DeploymentUnitOutlined: <DeploymentUnitOutlined />,
  FileTextOutlined: <FileTextOutlined />,
  DatabaseOutlined: <DatabaseOutlined />,
  ThunderboltOutlined: <ThunderboltOutlined />,
  SettingOutlined: <SettingOutlined />,
};

export function ProductAppShell({
  locale,
  t,
  health,
  modelLabel,
  modelReady,
  currentEngagementId,
  loading,
  activeWorkspace,
  activeWorkspaceItem,
  workspaces,
  children,
  onWorkspaceChange,
  conversations,
  activeConversationId,
  onCreateConversation,
  onSelectConversation,
  onArchiveConversation,
}: {
  locale: "zh-CN" | "en-US";
  t: (key: string) => string;
  health: HealthStatus | null;
  modelLabel: string;
  modelReady: boolean;
  currentEngagementId: string;
  loading: boolean;
  activeWorkspace: WorkspaceId;
  activeWorkspaceItem: ShellWorkspace;
  workspaces: ShellWorkspace[];
  children: ReactNode;
  onWorkspaceChange: (workspace: WorkspaceId) => void;
  onRefresh: () => void;
  conversations: AgentConversationSummary[];
  activeConversationId: string;
  onCreateConversation: () => void;
  onSelectConversation: (conversation: AgentConversationSummary) => void;
  onArchiveConversation: (conversation: AgentConversationSummary) => void;
}) {
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
  const screens = useBreakpoint();
  const compactNavigation = screens.lg === false;
  const [mobileNavigationOpen, setMobileNavigationOpen] = useState(false);
  const apiOk = health?.status === "ok";
  const engagementLabel = currentEngagementId ? L("当前授权项目", "Active engagement") : "";
  const workspaceLabel = t(activeWorkspaceItem.labelKey);
  const menuItems = workspaces
    .filter((workspace) => workspace.id !== "settings")
    .map((workspace) => ({
      key: workspace.id,
      icon: WORKSPACE_ICON[workspace.icon] || workspace.icon,
      label: (
        <Tooltip placement="right" title={t(workspace.descriptionKey)}>
          <span>{t(workspace.labelKey)}</span>
        </Tooltip>
      ),
    }));

  useEffect(() => {
    window.scrollTo({ top: 0, left: 0, behavior: "auto" });
    setMobileNavigationOpen(false);
  }, [activeWorkspace]);

  const changeWorkspace = (workspace: WorkspaceId) => {
    setMobileNavigationOpen(false);
    onWorkspaceChange(workspace);
  };

  const sidebarContent = (
    <div className="sidebar-layout">
      <Button className="sidebar-brand" type="text" onClick={() => changeWorkspace("cockpit")}>
        <span className="brand-mark">N2</span>
        <span>
          <strong>{t("nav.product")}</strong>
          <small>{engagementLabel || t("nav.cockpit")}</small>
        </span>
      </Button>

      <Menu
        className="workspace-nav framework-menu"
        mode="inline"
        selectedKeys={[activeWorkspace]}
        items={menuItems}
        onClick={(item) => changeWorkspace(item.key as WorkspaceId)}
      />

      <ConversationSidebar
        locale={locale}
        conversations={conversations}
        activeConversationId={activeConversationId}
        onCreate={() => {
          setMobileNavigationOpen(false);
          onCreateConversation();
        }}
        onSelect={(conversation) => {
          setMobileNavigationOpen(false);
          onSelectConversation(conversation);
        }}
        onArchive={onArchiveConversation}
      />

      <div className="sidebar-footer">
        <Tooltip placement="right" title={t("nav.settings.desc")}>
          <Button
            className={`workspace-settings-button ${activeWorkspace === "settings" ? "active" : ""}`}
            onClick={() => changeWorkspace("settings")}
            icon={WORKSPACE_ICON.SettingOutlined}
            block
          >
            <span className="workspace-nav-label">{t("nav.settings")}</span>
          </Button>
        </Tooltip>
      </div>
    </div>
  );

  return (
    <Layout className="app-shell product-shell framework-shell">
      <Header className="app-header product-header framework-header">
        <div className="product-header-title">
          {compactNavigation ? (
            <Button
              className="mobile-navigation-trigger"
              type="text"
              icon={<MenuOutlined />}
              aria-label={L("打开导航与会话", "Open navigation and conversations")}
              onClick={() => setMobileNavigationOpen(true)}
            />
          ) : null}
          <div className="product-header-copy">
            <Title level={3}>{t("app.title")}</Title>
            <span className="product-header-context">{workspaceLabel}</span>
          </div>
        </div>
        <Space className="status-grid product-status-grid" size={8}>
          {loading ? <Spin size="small" aria-label={L("正在同步", "Synchronizing")} /> : null}
          <LanguageSelector />
          <Button
            type="text"
            className="header-status-chip"
            onClick={() => changeWorkspace("settings")}
            title={health ? `${health.host}:${health.port}` : L("控制面尚未连接", "Control Plane is not connected")}
          >
            <span className={`status-dot ${apiOk ? "ok" : "warn"}`} />
            {apiOk ? L("控制面已连接", "Control Plane connected") : L("控制面未连接", "Control Plane offline")}
          </Button>
          <Button
            type="text"
            className={`header-status-chip ${modelReady ? "" : "warn"}`}
            onClick={() => changeWorkspace("settings")}
            title={modelReady ? modelLabel : L("点击配置模型供应商", "Configure model provider")}
          >
            <span className={`status-dot ${modelReady ? "ok" : "warn"}`} />
            {modelReady ? compact(modelLabel, 30) : L("配置模型", "Configure model")}
          </Button>
        </Space>
      </Header>

      <Layout className="operator-shell framework-body">
        {!compactNavigation ? (
          <Sider width={236} className="workspace-sidebar framework-sider" theme="light">
            {sidebarContent}
          </Sider>
        ) : null}

        <Content className="workspace-main framework-content" aria-busy={loading}>
          <main className="dashboard-grid workspace-grid product-workspace-grid" data-workspace={activeWorkspace}>
            {children}
          </main>
        </Content>
      </Layout>

      <Drawer
        rootClassName="mobile-navigation-drawer"
        placement="left"
        width={280}
        closable={false}
        open={compactNavigation && mobileNavigationOpen}
        onClose={() => setMobileNavigationOpen(false)}
      >
        {sidebarContent}
      </Drawer>
    </Layout>
  );
}
