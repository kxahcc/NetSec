import { useAuth } from "../features/auth/auth-context";
import {
  ApartmentOutlined,
  AppstoreOutlined,
  ClusterOutlined,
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
import { Button, Drawer, Dropdown, Grid, Layout, Menu, Space, Spin, Tooltip, Typography, type MenuProps } from "antd";
import { useEffect, useMemo, useState, type ReactNode } from "react";

import { LanguageSelector } from "../components/ui";
import { useI18n } from "../i18n";
import type { HealthStatus } from "../types";
import { compact } from "../ui-format";
import { PRODUCT_WORKSPACES, type WorkspaceId } from "./workspaces";
import { useProductProjects } from "./use-product-projects";

type ShellWorkspace = {
  id: WorkspaceId;
  labelKey: string;
  descriptionKey: string;
  icon: string;
  group: "execution" | "project" | "resources" | "system";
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
  ClusterOutlined: <ClusterOutlined />,
};

export function ProductAppShell({
  t,
  health,
  modelLabel,
  modelReady,
  currentProjectId,
  loading,
  activeWorkspace,
  activeWorkspaceItem,
  children,
  onWorkspaceChange,
}: {
  t: (key: string) => string;
  health: HealthStatus | null;
  modelLabel: string;
  modelReady: boolean;
  currentProjectId: string;
  loading: boolean;
  activeWorkspace: WorkspaceId;
  activeWorkspaceItem: ShellWorkspace;
  children: ReactNode;
  onWorkspaceChange: (workspace: WorkspaceId) => void;
}) {
  const { L } = useI18n();
  const screens = useBreakpoint();
  const compactNavigation = screens.lg === false;
  const workspaces = PRODUCT_WORKSPACES.filter((workspace) => workspace.id !== "settings");
  const [mobileNavigationOpen, setMobileNavigationOpen] = useState(false);
  const apiOk = health?.status === "ok";
  const { projects } = useProductProjects();
  const currentProject = currentProjectId
    ? projects.find((project) => project.project_id === currentProjectId)
    : undefined;
  const projectLabel = currentProject?.title
    ? compact(currentProject.title, 24)
    : currentProjectId
      ? t("r3.context.currentProject")
      : "";
  const workspaceLabel = t(activeWorkspaceItem.labelKey);
  const selectedWorkspaceKeys = useMemo(() => [activeWorkspace], [activeWorkspace]);
  const menuItems = useMemo<NonNullable<MenuProps["items"]>>(() => {
    const groups = [
      { key: "execution", labelKey: "r3.nav.groupExecution" },
      { key: "project", labelKey: "r3.nav.groupProject" },
      { key: "resources", labelKey: "r3.nav.groupResources" },
    ] as const;
    return groups.map((group) => ({
      type: "group" as const,
      key: `group-${group.key}`,
      label: <span className="r3-nav-group-label">{t(group.labelKey)}</span>,
      children: workspaces
        .filter((workspace) => workspace.id !== "settings" && workspace.group === group.key)
        .map((workspace) => ({
          key: workspace.id,
          icon: WORKSPACE_ICON[workspace.icon] || workspace.icon,
          label: (
            <Tooltip placement="right" title={t(workspace.descriptionKey)}>
              <span>{t(workspace.labelKey)}</span>
            </Tooltip>
          ),
        })),
    }));
  }, [t]);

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
      <Button className="sidebar-brand" type="text" onClick={() => changeWorkspace("agent_chat")}>
        <span className="brand-mark">V3</span>
        <span>
          <span className="g54p-brand-kicker">{L("g54p.shell.tagline")}</span>
          <strong>{t("nav.product")}</strong>
          <small>{projectLabel || t("nav.agentChat")}</small>
        </span>
      </Button>

      <Menu
        className="workspace-nav framework-menu"
        mode="inline"
        selectedKeys={selectedWorkspaceKeys}
        items={menuItems}
        onClick={(item) => changeWorkspace(item.key as WorkspaceId)}
      />

      <div className="g54p-sidebar-runtime">
        <div className="g54p-sidebar-runtime-top">
          <span>{L("g54p.shell.runtime")}</span>
          <span className={`g54p-runtime-state ${apiOk ? "ok" : "warn"}`}>
            <i className={`status-dot ${apiOk ? "ok" : "warn"}`} />
            {apiOk ? L("g54p.shell.connected") : L("g54p.shell.offline")}
          </span>
        </div>
        <strong>{projectLabel || L("g54p.shell.localOperator")}</strong>
        <small>{modelReady ? L("g54p.shell.modelReady") : L("g54p.shell.modelMissing")}</small>
        {health?.build_revision ? (
          <code>{L("g54p.shell.build", { revision: health.build_revision.slice(0, 8) })}</code>
        ) : null}
      </div>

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
      <Button
        type="text"
        className="header-status-chip user-status-chip"
        title={`${user.username} (${roleLabel})`}
        aria-label={`${user.username} (${roleLabel})`}
      >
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
            <span className="product-header-context">
              <span>{workspaceLabel}</span>
              <span className="g54p-header-separator" aria-hidden>/</span>
              <span className="g54p-header-project">
                {projectLabel || L("g54p.shell.localOperator")}
              </span>
            </span>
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
            aria-label={apiOk ? L("generated.controlPlaneConnected") : L("generated.controlPlaneOffline")}
          >
            <span className={`status-dot ${apiOk ? "ok" : "warn"}`} />
            <span className="header-status-label">
              {apiOk ? L("generated.controlPlaneConnected") : L("generated.controlPlaneOffline")}
            </span>
          </Button>
          <Button
            type="text"
            className={`header-status-chip ${modelReady ? "" : "warn"}`}
            onClick={() => changeWorkspace("settings")}
            title={modelReady ? modelLabel : L("generated.configureModelProvider")}
            aria-label={modelReady ? modelLabel : L("generated.configureModel.728a0390")}
          >
            <span className={`status-dot ${modelReady ? "ok" : "warn"}`} />
            <span className="header-status-label">
              {modelReady ? compact(modelLabel, 30) : L("generated.configureModel.728a0390")}
            </span>
          </Button>
          <UserStatusChip />
        </Space>
      </Header>

      <Layout className="operator-shell framework-body">
        {!compactNavigation ? (
          <Sider width={252} className="workspace-sidebar framework-sider" theme="light">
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
