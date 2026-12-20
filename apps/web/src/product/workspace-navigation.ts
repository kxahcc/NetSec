import { useLocation, useNavigate } from "react-router-dom";

import { WORKSPACE_META, type WorkspaceId } from "./workspaces";

export function workspaceFromLocation(pathname: string): WorkspaceId {
  const normalized = pathname.replace(/\/+$/, "") || "/";
  if (normalized === "/") return "agent_chat";
  const direct = Object.values(WORKSPACE_META).find((workspace) => workspace.path === normalized);
  return direct?.id || "agent_chat";
}

export function useWorkspaceNavigation() {
  const navigate = useNavigate();
  const location = useLocation();
  const activeWorkspace = workspaceFromLocation(location.pathname);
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
