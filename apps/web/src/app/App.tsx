import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Suspense, useEffect, useState } from "react";

import { api } from "../api";
import { AuthGate } from "../features/auth/AuthGate";
import {
  AgentChatPage,
  AssetsPage,
  KnowledgePage,
  OnboardingPage,
  ProfessionalModePage,
  ProjectManagementPage,
  ProjectTasksPage,
  ReportsPage,
  ResourceCatalogPage,
  RuntimeV3AnalyticsPage,
  SettingsPage,
  SkillsPage,
} from "./lazyWorkspacePages";
import { AppLayout } from "./layout";
import { AppWorkspaceRouter } from "./routes";
import { useI18n } from "../i18n";
import { netsecQueryKeys } from "../product/query-keys";
import { providerLabel } from "../product/model-route";
import { useProductProjects } from "../product/use-product-projects";
import { useWorkspaceNavigation } from "../product/workspace-navigation";
import type {
  HealthStatus,
  ModelProviderStatusResponse,
  RuntimeOnboardingView,
} from "../types";

const CURRENT_PROJECT_KEY = "netsec.v3.currentProjectId";

function readStoredProjectId(): string {
  if (typeof window === "undefined") return "";
  return window.localStorage.getItem(CURRENT_PROJECT_KEY) || "";
}

export default function App() {
  return (
    <AuthGate>
      <AuthenticatedApp />
    </AuthGate>
  );
}

// Protected queries mount only after AuthGate has established the session.
// Starting them outside the gate caches 401 failures before login completes.
function AuthenticatedApp() {
  const { t, L } = useI18n();
  const queryClient = useQueryClient();
  const { activeWorkspace, activeWorkspaceItem, setActiveWorkspace } = useWorkspaceNavigation();
  const projectsQuery = useProductProjects();
  const projects = projectsQuery.projects;
  const [currentProjectId, setCurrentProjectId] = useState(readStoredProjectId);
  const healthQuery = useQuery({
    queryKey: netsecQueryKeys.global.health,
    queryFn: () => api.health() as Promise<HealthStatus>,
    refetchInterval: 30_000,
  });
  const modelProviderQuery = useQuery({
    queryKey: netsecQueryKeys.global.modelProvider,
    queryFn: () => api.modelProvider() as Promise<ModelProviderStatusResponse>,
    refetchInterval: 60_000,
  });
  const onboardingQuery = useQuery({
    queryKey: ["runtime-v3", "onboarding"],
    queryFn: () => api.runtimeOnboarding() as Promise<RuntimeOnboardingView>,
    refetchInterval: 15_000,
  });
  useEffect(() => {
    if (projectsQuery.isPending || projectsQuery.isError) return;
    if (!projects.length) {
      if (currentProjectId) {
        setCurrentProjectId("");
        window.localStorage.removeItem(CURRENT_PROJECT_KEY);
      }
      return;
    }
    if (currentProjectId && projects.some((project) => project.project_id === currentProjectId)) {
      return;
    }
    const next = projects[0].project_id;
    setCurrentProjectId(next);
    window.localStorage.setItem(CURRENT_PROJECT_KEY, next);
    void queryClient.invalidateQueries({ queryKey: ["runtime-v3-runs"] });
  }, [
    currentProjectId,
    projects,
    projectsQuery.isError,
    projectsQuery.isPending,
    queryClient,
  ]);
  const selectProject = (projectId: string) => {
    setCurrentProjectId(projectId);
    if (projectId) {
      window.localStorage.setItem(CURRENT_PROJECT_KEY, projectId);
    } else {
      window.localStorage.removeItem(CURRENT_PROJECT_KEY);
    }
    void queryClient.invalidateQueries({ queryKey: ["runtime-v3-runs"] });
  };
  const model = modelProviderQuery.data?.model_provider || null;
  const modelReady = Boolean(model?.configured);
  const modelLabel = model ? `${providerLabel(model.provider)} · ${model.model}` : "";
  const loading = projectsQuery.isFetching || healthQuery.isFetching;
  useEffect(() => {
    if (onboardingQuery.data?.required && activeWorkspace !== "onboarding") {
      setActiveWorkspace("onboarding");
    }
  }, [activeWorkspace, onboardingQuery.data?.required, setActiveWorkspace]);

  const sharedProps = {
    currentProjectId,
    onSelectProject: selectProject,
    onOpenWorkspace: setActiveWorkspace,
  };

  return (
    <AppLayout
      t={t}
      health={healthQuery.data ?? null}
      modelLabel={modelLabel}
      modelReady={modelReady}
      currentProjectId={currentProjectId}
      loading={loading}
      activeWorkspace={activeWorkspace}
      activeWorkspaceItem={activeWorkspaceItem}
      onWorkspaceChange={setActiveWorkspace}
    >
      <Suspense
        fallback={(
          <section className="panel span-12 workspace-loading-panel">
            <div className="workspace-loading-card">
              <span className="loading-dot" />
              <p>{L("generated.loadingWorkspace")}</p>
            </div>
          </section>
        )}
      >
        <AppWorkspaceRouter
          elements={{
            agent_chat: <AgentChatPage {...sharedProps} />,
            professional: <ProfessionalModePage {...sharedProps} />,
            projects: <ProjectManagementPage {...sharedProps} />,
            project_tasks: <ProjectTasksPage {...sharedProps} />,
            assets: <AssetsPage {...sharedProps} />,
            analytics: <RuntimeV3AnalyticsPage {...sharedProps} />,
            reports: <ReportsPage {...sharedProps} />,
            resources: <ResourceCatalogPage onOpenWorkspace={setActiveWorkspace} />,
            knowledge: <KnowledgePage />,
            skills: <SkillsPage />,
            onboarding: <OnboardingPage />,
            settings: <SettingsPage />,
          }}
        />
      </Suspense>
    </AppLayout>
  );
}
