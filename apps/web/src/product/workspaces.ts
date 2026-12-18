export type WorkspaceId =
  | "cockpit"
  | "runtime"
  | "assets"
  | "analytics"
  | "reports"
  | "knowledge"
  | "skills"
  | "settings"
  | "scope";

export type ProductWorkspace = {
  id: WorkspaceId;
  labelKey: string;
  descriptionKey: string;
  icon: string;
  path: string;
  productRole: "primary" | "management" | "advanced";
};

export const PRODUCT_WORKSPACES: ProductWorkspace[] = [
  {
    id: "cockpit",
    labelKey: "nav.cockpit",
    descriptionKey: "nav.cockpit.desc",
    icon: "MessageOutlined",
    path: "/agent",
    productRole: "primary",
  },
  {
    id: "scope",
    labelKey: "nav.scope",
    descriptionKey: "nav.scope.desc",
    icon: "RadarChartOutlined",
    path: "/scope",
    productRole: "management",
  },
  {
    id: "runtime",
    labelKey: "nav.runtime",
    descriptionKey: "nav.runtime.desc",
    icon: "AppstoreOutlined",
    path: "/tasks",
    productRole: "management",
  },
  {
    id: "assets",
    labelKey: "nav.assets",
    descriptionKey: "nav.assets.desc",
    icon: "ApartmentOutlined",
    path: "/assets",
    productRole: "primary",
  },
  {
    id: "analytics",
    labelKey: "nav.analytics",
    descriptionKey: "nav.analytics.desc",
    icon: "DashboardOutlined",
    path: "/analytics",
    productRole: "management",
  },
  {
    id: "reports",
    labelKey: "nav.reports",
    descriptionKey: "nav.reports.desc",
    icon: "FileTextOutlined",
    path: "/reports",
    productRole: "management",
  },
  {
    id: "knowledge",
    labelKey: "nav.knowledge",
    descriptionKey: "nav.knowledge.desc",
    icon: "DatabaseOutlined",
    path: "/knowledge",
    productRole: "management",
  },
  {
    id: "skills",
    labelKey: "nav.skills",
    descriptionKey: "nav.skills.desc",
    icon: "ThunderboltOutlined",
    path: "/skills",
    productRole: "management",
  },
  {
    id: "settings",
    labelKey: "nav.settings",
    descriptionKey: "nav.settings.desc",
    icon: "SettingOutlined",
    path: "/settings",
    productRole: "management",
  },

];

export const WORKSPACE_PATH_BY_ID = new Map(PRODUCT_WORKSPACES.map((workspace) => [workspace.id, workspace.path]));
export const WORKSPACE_ID_BY_PATH = new Map(PRODUCT_WORKSPACES.map((workspace) => [workspace.path, workspace.id]));
