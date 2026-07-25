export type WorkspaceId =
  | "cockpit"
  | "runtime"
  | "assets"
  | "host"
  | "reports"
  | "knowledge"
  | "skills"
  | "settings"
  | "scope"
  | "validation";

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
    id: "host",
    labelKey: "nav.host",
    descriptionKey: "nav.host.desc",
    icon: "DeploymentUnitOutlined",
    path: "/host",
    productRole: "advanced",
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
  {
    id: "scope",
    labelKey: "nav.settings.model",
    descriptionKey: "nav.settings.model.desc",
    icon: "ApartmentOutlined",
    path: "/scope",
    productRole: "advanced",
  },
  {
    id: "validation",
    labelKey: "nav.settings.validation",
    descriptionKey: "nav.settings.validation.desc",
    icon: "ThunderboltOutlined",
    path: "/validation",
    productRole: "advanced",
  },
];

export const WORKSPACE_PATH_BY_ID = new Map(PRODUCT_WORKSPACES.map((workspace) => [workspace.id, workspace.path]));
export const WORKSPACE_ID_BY_PATH = new Map(PRODUCT_WORKSPACES.map((workspace) => [workspace.path, workspace.id]));
