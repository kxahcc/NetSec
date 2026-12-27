export type WorkspaceId =
  | "agent_chat"
  | "professional"
  | "project_tasks"
  | "projects"
  | "assets"
  | "analytics"
  | "reports"
  | "resources"
  | "knowledge"
  | "skills"
  | "onboarding"
  | "settings";

export type ProductWorkspace = {
  id: WorkspaceId;
  labelKey: string;
  descriptionKey: string;
  icon: string;
  path: string;
  productRole: "primary" | "management" | "advanced";
  group: "execution" | "project" | "resources" | "system";
};

export const PRODUCT_WORKSPACES: ProductWorkspace[] = [
  {
    id: "agent_chat",
    labelKey: "nav.agentChat",
    descriptionKey: "nav.agentChat.desc",
    icon: "MessageOutlined",
    path: "/agent",
    productRole: "primary",
    group: "execution",
  },
  {
    id: "professional",
    labelKey: "nav.professional",
    descriptionKey: "nav.professional.desc",
    icon: "RadarChartOutlined",
    path: "/professional",
    productRole: "management",
    group: "execution",
  },
  {
    id: "projects",
    labelKey: "nav.projects",
    descriptionKey: "nav.projects.desc",
    icon: "AppstoreOutlined",
    path: "/projects",
    productRole: "management",
    group: "project",
  },
  {
    id: "project_tasks",
    labelKey: "nav.projectTasks",
    descriptionKey: "nav.projectTasks.desc",
    icon: "DeploymentUnitOutlined",
    path: "/project-tasks",
    productRole: "management",
    group: "project",
  },
  {
    id: "assets",
    labelKey: "nav.assets",
    descriptionKey: "nav.assets.desc",
    icon: "ApartmentOutlined",
    path: "/assets",
    productRole: "primary",
    group: "project",
  },
  {
    id: "analytics",
    labelKey: "nav.analytics",
    descriptionKey: "nav.analytics.desc",
    icon: "DashboardOutlined",
    path: "/analytics",
    productRole: "management",
    group: "project",
  },
  {
    id: "reports",
    labelKey: "nav.reports",
    descriptionKey: "nav.reports.desc",
    icon: "FileTextOutlined",
    path: "/reports",
    productRole: "management",
    group: "project",
  },
  {
    id: "resources",
    labelKey: "nav.resources",
    descriptionKey: "nav.resources.desc",
    icon: "ClusterOutlined",
    path: "/resources",
    productRole: "management",
    group: "resources",
  },
  {
    id: "knowledge",
    labelKey: "nav.knowledge",
    descriptionKey: "nav.knowledge.desc",
    icon: "DatabaseOutlined",
    path: "/knowledge",
    productRole: "management",
    group: "resources",
  },
  {
    id: "skills",
    labelKey: "nav.skills",
    descriptionKey: "nav.skills.desc",
    icon: "ThunderboltOutlined",
    path: "/skills",
    productRole: "management",
    group: "resources",
  },
  {
    id: "onboarding",
    labelKey: "onboarding.navLabel",
    descriptionKey: "onboarding.navDescription",
    icon: "RocketOutlined",
    path: "/onboarding",
    productRole: "management",
    group: "system",
  },
  {
    id: "settings",
    labelKey: "nav.settings",
    descriptionKey: "nav.settings.desc",
    icon: "SettingOutlined",
    path: "/settings",
    productRole: "management",
    group: "system",
  },

];

export const WORKSPACE_PATH_BY_ID = new Map(PRODUCT_WORKSPACES.map((workspace) => [workspace.id, workspace.path]));
export const WORKSPACE_ID_BY_PATH = new Map(PRODUCT_WORKSPACES.map((workspace) => [workspace.path, workspace.id]));
export const WORKSPACE_META = Object.fromEntries(
  PRODUCT_WORKSPACES.map((workspace) => [workspace.id, workspace]),
) as Record<WorkspaceId, ProductWorkspace>;

const RUNTIME_V3_PRODUCT_WORKSPACES: ReadonlySet<WorkspaceId> = new Set([
  "agent_chat",
  "professional",
  "projects",
  "project_tasks",
]);

export function isRuntimeV3ProductWorkspace(workspace: WorkspaceId): boolean {
  return RUNTIME_V3_PRODUCT_WORKSPACES.has(workspace);
}
