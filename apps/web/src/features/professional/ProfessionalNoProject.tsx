import { Button } from "antd";

import { ProductProjectContextBar } from "../../components/product-project-context-bar";
import { ProductMessagePanel } from "../../components/product-state-panel";
import { WorkspaceOverview } from "../../components/product-workspace";
import { useI18n } from "../../i18n";
import type { WorkspaceId } from "../../product/workspaces";
import type { ProductView } from "../../types/product-v3";

export function ProfessionalNoProject({
  projects,
  onSelectProject,
  onOpenWorkspace,
}: {
  projects: ProductView[];
  onSelectProject: (projectId: string) => void;
  onOpenWorkspace?: (workspace: WorkspaceId) => void;
}) {
  const { L } = useI18n();
  return (
    <div className="span-12 r3-page r3-professional-page">
      <WorkspaceOverview
        eyebrow={L("r3.professional.eyebrow")}
        title={L("r3.professional.title")}
        description={L("r3.professional.description")}
        metrics={[
          { label: L("r3.context.currentProject"), value: L("r3.common.noProject") },
          { label: L("r3.professional.sessionsTitle"), value: L("g54p.common.selectProject") },
        ]}
      />
      <ProductProjectContextBar
        projects={projects}
        currentProjectId=""
        onSelectProject={onSelectProject}
        onOpenProjects={() => onOpenWorkspace?.("projects")}
      />
      <ProductMessagePanel
        tone="info"
        title={L("r3.professional.noProject")}
        description={L("r3.professional.noProjectHint")}
        action={<Button type="primary" onClick={() => onOpenWorkspace?.("projects")}>{L("r3.common.openProjects")}</Button>}
      />
    </div>
  );
}
