import { useLocation, useNavigate } from "react-router-dom";

import type { WorkspaceId } from "./workspaces";
import { WORKSPACE_META } from "../app-support";

export function workspaceFromLocation(pathname: string, search: string): WorkspaceId {
  const requested = new URLSearchParams(search).get("workspace");
  if (requested && WORKSPACE_META[requested as WorkspaceId]) {
    return requested as WorkspaceId;
  }

  const normalized = pathname.replace(/\/+$/, "") || "/";
  const pathAliases: Record<string, WorkspaceId> = {
    "/": "cockpit",
    "/agent": "cockpit",
    "/chat": "cockpit",
    "/tasks": "runtime",
    "/runtime": "runtime",
    "/task-center": "runtime",
    "/asset": "assets",
    "/assets": "assets",
    "/host": "runtime",
    "/analytics": "analytics",
    "/deeptest": "analytics",
    "/reports": "reports",
    "/report": "reports",
    "/knowledge": "knowledge",
    "/skills": "skills",
    "/settings": "settings",
    "/scope": "scope",
    "/validation": "settings",
    "/settings/model": "settings",
    "/settings/validation": "settings",
  };
  const direct = Object.values(WORKSPACE_META).find((workspace) => workspace.path === normalized);
  return direct?.id || pathAliases[normalized] || "cockpit";
}

export function useWorkspaceNavigation() {
  const navigate = useNavigate();
  const location = useLocation();
  const activeWorkspace = workspaceFromLocation(location.pathname, location.search);
  const activeWorkspaceItem = WORKSPACE_META[activeWorkspace] || WORKSPACE_META.cockpit;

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
