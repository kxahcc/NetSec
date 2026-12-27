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
  resources: ReactNode;
  knowledge: ReactNode;
  skills: ReactNode;
  onboarding: ReactNode;
  settings: ReactNode;
};

export function WorkspaceRouter({ elements }: { elements: WorkspaceRouteElements }) {
  return (
    <Routes>
      <Route path="/" element={<Navigate to="/agent" replace />} />
      <Route path="/agent" element={elements.agent_chat} />
      <Route path="/professional" element={elements.professional} />
      <Route path="/projects" element={elements.projects} />
      <Route path="/project-tasks" element={elements.project_tasks} />
      <Route path="/assets" element={elements.assets} />
      <Route path="/analytics" element={elements.analytics} />
      <Route path="/reports" element={elements.reports} />
      <Route path="/resources" element={elements.resources} />
      <Route path="/knowledge" element={elements.knowledge} />
      <Route path="/skills" element={elements.skills} />
      <Route path="/onboarding" element={elements.onboarding} />
      <Route path="/settings" element={elements.settings} />
      <Route path="*" element={<Navigate to="/agent" replace />} />
    </Routes>
  );
}
