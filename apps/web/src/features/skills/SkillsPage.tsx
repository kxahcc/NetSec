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
          // The header counts the curated catalogue the panel opens with, not the whole
          // library (the panel's own line says "全库共 7670 个技能；默认展示精选目录").  Two
          // readings of "how many skills" 139 and 7670 apart need to say which set they
          // count, or the reader has to reconcile them.
          { label: L("skills.metric.curatedPlugins"), value: String(pluginCount) },
          { label: L("skills.kind.experience"), value: String(experienceCount) },
          { label: L("skills.tab.drafts"), value: String(draftCount) },
          { label: L("skills.metric.currentMission"), value: String(selectedCount) },
        ]}
      />
      <SkillBoardPanel {...skillBoardProps} />
    </>
  );
}
