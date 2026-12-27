import { lazy } from "react";

export const AgentChatPage = lazy(() =>
  import("../features/agent-chat/AgentChatPage").then((module) => ({ default: module.AgentChatPage })),
);

export const ProjectManagementPage = lazy(() =>
  import("../features/projects/ProjectManagementPage").then((module) => ({ default: module.ProjectManagementPage })),
);

export const ProfessionalModePage = lazy(() =>
  import("../features/professional/ProfessionalModePage").then((module) => ({ default: module.ProfessionalModePage })),
);

export const ProjectTasksPage = lazy(() =>
  import("../features/project-tasks/ProjectTasksPage").then((module) => ({ default: module.ProjectTasksPage })),
);

export const AssetsPage = lazy(() =>
  import("../features/assets/AssetsPage").then((module) => ({ default: module.AssetsPage })),
);

export const KnowledgePage = lazy(() =>
  import("../features/knowledge/KnowledgePage").then((module) => ({ default: module.KnowledgePage })),
);

export const ReportsPage = lazy(() =>
  import("../features/reports/ReportsPage").then((module) => ({ default: module.ReportsPage })),
);

export const SettingsPage = lazy(() =>
  import("../features/settings/SettingsPage").then((module) => ({ default: module.SettingsPage })),
);

export const OnboardingPage = lazy(() =>
  import("../features/onboarding/OnboardingPage").then((module) => ({ default: module.OnboardingPage })),
);

export const SkillsPage = lazy(() =>
  import("../features/skills/SkillsPage").then((module) => ({ default: module.SkillsPage })),
);

export const ResourceCatalogPage = lazy(() =>
  import("../features/resources/ResourceCatalogPage").then((module) => ({
    default: module.ResourceCatalogPage,
  })),
);

export const RuntimeV3AnalyticsPage = lazy(() =>
  import("../features/analytics/RuntimeV3AnalyticsPage").then((module) => ({
    default: module.RuntimeV3AnalyticsPage,
  })),
);
