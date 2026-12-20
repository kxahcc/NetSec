import { useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api";
import { ProjectResourceBindingPanel } from "../../components/project-resource-binding-panel";
import { SkillBoardPanel } from "../../components/skill-board";
import { WorkspaceOverview } from "../../components/product-workspace";
import { useI18n } from "../../i18n";
import { useActionFeedback } from "../../product/feedback";
import { netsecQueryKeys } from "../../product/query-keys";
import type { SkillSummary } from "../../types";

type SkillListResponse = { skills: SkillSummary[]; total_skills: number };

export function SkillsPage() {
  const { L } = useI18n();
  const feedback = useActionFeedback();
  const queryClient = useQueryClient();
  const skillsQuery = useQuery({
    queryKey: netsecQueryKeys.global.skills,
    queryFn: () => api.skills() as Promise<SkillListResponse>,
    staleTime: 30_000,
  });
  const skills = skillsQuery.data?.skills || [];

  const refresh = async () => {
    await skillsQuery.refetch();
  };

  const runAction = (
    action: () => Promise<unknown> | unknown,
    label?: string,
  ) => {
    void (async () => {
      const release = feedback.loading();
      try {
        await action();
      } catch (error) {
        feedback.error(
          error instanceof Error ? error.message : label || L("generated.actionFailed"),
        );
      } finally {
        release();
      }
    })();
  };

  return (
    <>
      <WorkspaceOverview
        eyebrow={L("skills.eyebrow")}
        title={L("skills.page.title")}
        description={L("skills.page.description")}
        metrics={[
          {
            label: L("skills.metric.curatedPlugins"),
            value: String(skills.filter((skill) => skill.kind === "plugin").length),
          },
          {
            label: L("skills.kind.experience"),
            value: String(skills.filter((skill) => skill.kind === "experience").length),
          },
          { label: L("skills.tab.library"), value: String(skillsQuery.data?.total_skills || 0) },
        ]}
      />
      <SkillBoardPanel
        runAction={runAction}
        skillNotice=""
        skills={skills}
        createSkillPlugin={async (input) => {
          await api.createSkill(input);
          await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.skills });
          await refresh();
        }}
        setSkillEnabled={async (skillName, enabled) => {
          await api.updateSkillAvailability(skillName, {
            enabled,
            actor_id: "operator",
          });
          await refresh();
        }}
        loadSkillDetail={(skillName) => api.skillDetail(skillName)}
        loadSkillResource={(skillName, resourcePath) => api.skillResource(skillName, resourcePath)}
        refresh={refresh}
        searchSkills={async (query, limit = 50) => {
          const payload = (await api.searchSkills(query, limit)) as { skills?: SkillSummary[] };
          return payload.skills || [];
        }}
        skillLibraryTotal={skillsQuery.data?.total_skills || 0}
      />
      <ProjectResourceBindingPanel
        category="skills"
        resourceIds={skills.map((skill) => skill.name)}
      />
    </>
  );
}
