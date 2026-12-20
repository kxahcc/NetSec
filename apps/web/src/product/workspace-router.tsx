import type { ReactNode } from "react";
import { Navigate, Route, Routes } from "react-router-dom";

export type WorkspaceRouteElements = {
  agent_chat: ReactNode;
  professional: ReactNode;
  project_tasks: ReactNode;
  projects: ReactNode;
  assets: ReactNode;
  analytics: ReactNode;
  reports: ReactNode;
  mcp: ReactNode;
  knowledge: ReactNode;
  skills: ReactNode;
  settings: ReactNode;
};

export function WorkspaceRouter({ elements }: { elements: WorkspaceRouteElements }) {
  return (
    <Routes>
      <Route path="/" element={<Navigate to="/agent" replace />} />
      <Route path="/agent" element={elements.agent_chat} />
      <Route path="/chat" element={<Navigate to="/agent" replace />} />
      <Route path="/professional" element={elements.professional} />
      <Route path="/scope" element={<Navigate to="/professional" replace />} />
      <Route path="/projects" element={elements.projects} />
      <Route path="/project-tasks" element={elements.project_tasks} />
      <Route path="/tasks" element={<Navigate to="/project-tasks" replace />} />
      <Route path="/runtime" element={<Navigate to="/project-tasks" replace />} />
      <Route path="/task-center" element={<Navigate to="/project-tasks" replace />} />
      <Route path="/assets" element={elements.assets} />
      <Route path="/asset" element={<Navigate to="/assets" replace />} />
      <Route path="/host" element={<Navigate to="/project-tasks" replace />} />
      <Route path="/analytics" element={elements.analytics} />
      <Route path="/deeptest" element={<Navigate to="/analytics" replace />} />
      <Route path="/reports" element={elements.reports} />
      <Route path="/report" element={<Navigate to="/reports" replace />} />
      <Route path="/mcp" element={elements.mcp} />
      <Route path="/mcp-connectors" element={<Navigate to="/mcp" replace />} />
      <Route path="/knowledge" element={elements.knowledge} />
      <Route path="/skills" element={elements.skills} />
      <Route path="/settings" element={elements.settings} />
      <Route path="/settings/model" element={<Navigate to="/settings" replace />} />
      <Route path="/validation" element={<Navigate to="/settings" replace />} />
      <Route path="/settings/validation" element={<Navigate to="/settings" replace />} />
      <Route path="*" element={<Navigate to="/agent" replace />} />
    </Routes>
  );
}
