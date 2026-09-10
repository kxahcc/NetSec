import { useAuth } from "../features/auth/auth-context";
import {
  ApartmentOutlined,
  AppstoreOutlined,
  DatabaseOutlined,
  DashboardOutlined,
  DeploymentUnitOutlined,
  FileTextOutlined,
  LogoutOutlined,
  MenuOutlined,
  MessageOutlined,
  RadarChartOutlined,
  SettingOutlined,
  TeamOutlined,
  ThunderboltOutlined,
  UserOutlined,
} from "@ant-design/icons";
import { Button, Drawer, Dropdown, Grid, Layout, Menu, Space, Spin, Tooltip, Typography } from "antd";
import { useEffect, useMemo, useState, type ReactNode } from "react";

import { LanguageSelector } from "../components/ui";
import { ConversationSidebar } from "../features/cockpit/ConversationSidebar";
import { useI18n } from "../i18n";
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
  DashboardOutlined: <DashboardOutlined />,
  DeploymentUnitOutlined: <DeploymentUnitOutlined />,
  FileTextOutlined: <FileTextOutlined />,
  DatabaseOutlined: <DatabaseOutlined />,
  ThunderboltOutlined: <ThunderboltOutlined />,
  SettingOutlined: <SettingOutlined />,
  RadarChartOutlined: <RadarChartOutlined />,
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
  onDeleteConversation,
  onRefresh,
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
  onDeleteConversation: (conversation: AgentConversationSummary) => void;
}) {
  const { L } = useI18n();
  const screens = useBreakpoint();
  const compactNavigation = screens.lg === false;
  const [mobileNavigationOpen, setMobileNavigationOpen] = useState(false);
  const apiOk = health?.status === "ok";
  const engagementLabel = currentEngagementId ? L("generated.activeEngagement") : "";
  const workspaceLabel = t(activeWorkspaceItem.labelKey);
  const selectedWorkspaceKeys = useMemo(() => [activeWorkspace], [activeWorkspace]);
  const menuItems = useMemo(
    () =>
      workspaces
        .filter((workspace) => workspace.id !== "settings")
        .map((workspace) => ({
          key: workspace.id,
          icon: WORKSPACE_ICON[workspace.icon] || workspace.icon,
          label: (
            <Tooltip placement="right" title={t(workspace.descriptionKey)}>
              <span>{t(workspace.labelKey)}</span>
            </Tooltip>
          ),
        })),
    [t, workspaces],
  );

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
        selectedKeys={selectedWorkspaceKeys}
        items={menuItems}
        onClick={(item) => changeWorkspace(item.key as WorkspaceId)}
      />

      <ConversationSidebar
        locale={locale}
        executionReady={modelReady}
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
        onDelete={onDeleteConversation}
        onRenamed={onRefresh}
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

function UserStatusChip() {
  const { user, authRequired, onLogout, openUserManagement } = useAuth();
  const { L } = useI18n();
  if (!authRequired || !user) return null;
  const role = user.role || "user";
  const roleLabel = role === "admin" ? L("auth.roleAdmin") : role === "viewer" ? L("auth.roleViewer") : L("auth.roleUser");
  const items = [
    {
      key: "who",
      label: (
        <Space size={8}>
          <UserOutlined />
          <Space orientation="vertical" size={0}>
            <Typography.Text strong>{user.username}</Typography.Text>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {roleLabel}
            </Typography.Text>
          </Space>
        </Space>
      ),
      disabled: true,
    },
    { type: "divider" as const },
    ...(role === "admin"
      ? [{ key: "users", icon: <TeamOutlined />, label: L("auth.userManagement"), onClick: openUserManagement }]
      : []),
    { key: "logout", icon: <LogoutOutlined />, label: L("auth.signOut"), onClick: onLogout },
  ];
  return (
    <Dropdown menu={{ items }} placement="bottomRight">
      <Button type="text" className="header-status-chip user-status-chip" title={`${user.username} (${roleLabel})`}>
        <span className="status-dot ok" />
        <UserOutlined />
        <span className="user-status-name">{compact(user.username, 16)}</span>
      </Button>
    </Dropdown>
  );
}

  return (
    <Layout className="app-shell product-shell framework-shell">
      <Header className="app-header product-header framework-header">
        <div className="product-header-title">
          {compactNavigation ? (
            <Button
              className="mobile-navigation-trigger"
              type="text"
              icon={<MenuOutlined />}
              aria-label={L("generated.openNavigationAndConversations")}
              onClick={() => setMobileNavigationOpen(true)}
            />
          ) : null}
          <div className="product-header-copy">
            <Title level={3}>{t("app.title")}</Title>
            <span className="product-header-context">{workspaceLabel}</span>
          </div>
        </div>
        <Space className="status-grid product-status-grid" size={8}>
          {loading ? <Spin size="small" aria-label={L("generated.synchronizing")} /> : null}
          <LanguageSelector />
          <Button
            type="text"
            className="header-status-chip"
            onClick={() => changeWorkspace("settings")}
            title={health ? `${health.host}:${health.port}` : L("generated.controlPlaneIsNotConnected")}
          >
            <span className={`status-dot ${apiOk ? "ok" : "warn"}`} />
            {apiOk ? L("generated.controlPlaneConnected") : L("generated.controlPlaneOffline")}
          </Button>
          <Button
            type="text"
            className={`header-status-chip ${modelReady ? "" : "warn"}`}
            onClick={() => changeWorkspace("settings")}
            title={modelReady ? modelLabel : L("generated.configureModelProvider")}
          >
            <span className={`status-dot ${modelReady ? "ok" : "warn"}`} />
            {modelReady ? compact(modelLabel, 30) : L("generated.configureModel.728a0390")}
          </Button>
          <UserStatusChip />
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
        size={280}
        closable={false}
        open={compactNavigation && mobileNavigationOpen}
        onClose={() => setMobileNavigationOpen(false)}
      >
        {sidebarContent}
      </Drawer>
    </Layout>
  );
}
