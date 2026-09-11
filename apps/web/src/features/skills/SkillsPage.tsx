import type { SkillBoardPanelProps } from "../../components/skill-board";
import { SkillBoardPanel } from "../../components/skill-board";
import { WorkspaceOverview } from "../../components/product-workspace";

export function SkillsPage({
  L,
  pluginCount,
  experienceCount,
  draftCount,
  selectedCount,
  skillBoardProps,
}: {
  L: (key: string, params?: Record<string, string | number | boolean>) => string;
  pluginCount: number;
  experienceCount: number;
  draftCount: number;
  selectedCount: number;
  skillBoardProps: SkillBoardPanelProps;
}) {
  return (
    <>
      <WorkspaceOverview
        eyebrow={L("skills.eyebrow")}
        title={L("skills.page.title")}
        description={L("skills.page.description")}
        metrics={[
          { label: L("skills.kind.plugin"), value: String(pluginCount) },
          { label: L("skills.kind.experience"), value: String(experienceCount) },
          { label: L("skills.tab.drafts"), value: String(draftCount) },
          { label: L("skills.metric.currentMission"), value: String(selectedCount) },
        ]}
      />
      <SkillBoardPanel {...skillBoardProps} />
    </>
  );
}
