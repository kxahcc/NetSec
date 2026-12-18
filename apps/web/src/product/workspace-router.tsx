import type { ReactNode } from "react";
import { Navigate, Route, Routes } from "react-router-dom";

export type WorkspaceRouteElements = {
  cockpit: ReactNode;
  runtime: ReactNode;
  assets: ReactNode;
  analytics: ReactNode;
  reports: ReactNode;
  knowledge: ReactNode;
  skills: ReactNode;
  settings: ReactNode;
  scope: ReactNode;
};

export function WorkspaceRouter({ elements }: { elements: WorkspaceRouteElements }) {
  return (
    <Routes>
      <Route path="/" element={<Navigate to="/agent" replace />} />
      <Route path="/agent" element={elements.cockpit} />
      <Route path="/chat" element={<Navigate to="/agent" replace />} />
      <Route path="/tasks" element={elements.runtime} />
      <Route path="/runtime" element={<Navigate to="/tasks" replace />} />
      <Route path="/task-center" element={<Navigate to="/tasks" replace />} />
      <Route path="/assets" element={elements.assets} />
      <Route path="/asset" element={<Navigate to="/assets" replace />} />
      <Route path="/host" element={<Navigate to="/tasks" replace />} />
      <Route path="/analytics" element={elements.analytics} />
      <Route path="/deeptest" element={<Navigate to="/analytics" replace />} />
      <Route path="/reports" element={elements.reports} />
      <Route path="/report" element={<Navigate to="/reports" replace />} />
      <Route path="/knowledge" element={elements.knowledge} />
      <Route path="/skills" element={elements.skills} />
      <Route path="/settings" element={elements.settings} />
      <Route path="/scope" element={elements.scope} />
      <Route path="/settings/model" element={<Navigate to="/settings" replace />} />
      <Route path="/validation" element={<Navigate to="/settings" replace />} />
      <Route path="/settings/validation" element={<Navigate to="/settings" replace />} />
      <Route path="*" element={<Navigate to="/agent" replace />} />
    </Routes>
  );
}
