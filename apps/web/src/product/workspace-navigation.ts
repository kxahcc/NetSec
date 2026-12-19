import { useLocation, useNavigate } from "react-router-dom";

import type { WorkspaceId } from "./workspaces";
import { WORKSPACE_META } from "../app-support";

const LEGACY_WORKSPACE_IDS: Record<string, WorkspaceId> = {
  cockpit: "agent_chat",
  scope: "professional",
  runtime: "project_tasks",
};

export function workspaceFromLocation(pathname: string, search: string): WorkspaceId {
  const requested = new URLSearchParams(search).get("workspace");
  if (requested && WORKSPACE_META[requested as WorkspaceId]) {
    return requested as WorkspaceId;
  }
  if (requested && LEGACY_WORKSPACE_IDS[requested]) {
    return LEGACY_WORKSPACE_IDS[requested];
  }

  const normalized = pathname.replace(/\/+$/, "") || "/";
  const pathAliases: Record<string, WorkspaceId> = {
    "/": "agent_chat",
    "/agent": "agent_chat",
    "/chat": "agent_chat",
    "/professional": "professional",
    "/scope": "professional",
    "/projects": "projects",
    "/project-tasks": "project_tasks",
    "/tasks": "project_tasks",
    "/runtime": "project_tasks",
    "/task-center": "project_tasks",
    "/asset": "assets",
    "/assets": "assets",
    "/host": "project_tasks",
    "/analytics": "analytics",
    "/deeptest": "analytics",
    "/reports": "reports",
    "/report": "reports",
    "/knowledge": "knowledge",
    "/skills": "skills",
    "/settings": "settings",
    "/validation": "settings",
    "/settings/model": "settings",
    "/settings/validation": "settings",
  };
  const direct = Object.values(WORKSPACE_META).find((workspace) => workspace.path === normalized);
  return direct?.id || pathAliases[normalized] || "agent_chat";
}

export function useWorkspaceNavigation() {
  const navigate = useNavigate();
  const location = useLocation();
  const activeWorkspace = workspaceFromLocation(location.pathname, location.search);
  const activeWorkspaceItem = WORKSPACE_META[activeWorkspace] || WORKSPACE_META.agent_chat;

  const setActiveWorkspace = (workspace: WorkspaceId) => {
    const targetPath = WORKSPACE_META[workspace]?.path || "/";
    navigate(targetPath);
  };

  return {
    activeWorkspace,
    activeWorkspaceItem,
    setActiveWorkspace,
  };
}
