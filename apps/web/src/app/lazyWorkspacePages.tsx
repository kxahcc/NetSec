import { lazy } from "react";

export const AgentCockpitPage = lazy(() =>
  import("../features/cockpit/AgentCockpitPage").then((module) => ({ default: module.AgentCockpitPage })),
);

export const AssetsPage = lazy(() =>
  import("../features/assets/AssetsPage").then((module) => ({ default: module.AssetsPage })),
);

export const HostPage = lazy(() =>
  import("../features/host/HostPage").then((module) => ({ default: module.HostPage })),
);

export const KnowledgePage = lazy(() =>
  import("../features/knowledge/KnowledgePage").then((module) => ({ default: module.KnowledgePage })),
);

export const ReportsPage = lazy(() =>
  import("../features/reports/ReportsPage").then((module) => ({ default: module.ReportsPage })),
);

export const ScopePage = lazy(() =>
  import("../features/scope/ScopePage").then((module) => ({ default: module.ScopePage })),
);

export const SettingsPage = lazy(() =>
  import("../features/settings/SettingsPage").then((module) => ({ default: module.SettingsPage })),
);

export const SkillsPage = lazy(() =>
  import("../features/skills/SkillsPage").then((module) => ({ default: module.SkillsPage })),
);

export const TaskCenterPage = lazy(() =>
  import("../features/tasks/TaskCenterPage").then((module) => ({ default: module.TaskCenterPage })),
);

export const ValidationPage = lazy(() =>
  import("../features/validation/ValidationPage").then((module) => ({ default: module.ValidationPage })),
);
