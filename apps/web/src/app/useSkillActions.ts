import type { Dispatch, SetStateAction } from "react";

import { api } from "../api";
import { buildSkillRecommendationContext } from "./requestBuilders";
import { csv } from "../app-support";
import type {
  Asset,
  SkillDiffResponse,
  SkillDraftSummary,
  SkillEvaluationListResponse,
  SkillEvaluationRecord,
  SkillEvaluationResponse,
  SkillExportResponse,
  SkillLifecycleMutationResponse,
  SkillRecommendation,
  SkillSummary,
  SkillVersionListResponse,
  SkillVersionRecord,
  WebAssessmentResponse,
} from "../types";

type Localized = (zh: string, en: string) => string;

type AssetForm = {
  assetType: string;
  value: string;
  riskFlag: string;
};

type EngagementForm = {
  engagementId: string;
  rootDomains: string;
  cidrs: string;
  asns: string;
  riskMode: string;
};

type SkillForm = {
  draftName: string;
  draftTitle: string;
  successLevel: string;
};

type SkillLifecycleForm = {
  selectedSkill: string;
  status: string;
  importMarkdown: string;
  evalTechnologies: string;
  evalServices: string;
  evalFamilies: string;
  evalEvidenceRefs: string;
};

type SkillVersionState = {
  skillName: string;
  versions: SkillVersionRecord[];
  diff?: SkillDiffResponse | null;
};

export function useSkillActions({
  L,
  currentEngagementId,
  selectedAssets,
  assetForm,
  engagementForm,
  webAssessment,
  skillForm,
  skillLifecycleForm,
  setSkillLifecycleForm,
  approvedSkills,
  skillDrafts,
  setSkillRecommendations,
  setSkillDrafts,
  setSkillEvaluations,
  setLastSkillExport,
  setSkillVersionState,
  setSkillNotice,
  refreshGlobal,
}: {
  L: Localized;
  currentEngagementId: string;
  selectedAssets: Asset[];
  assetForm: AssetForm;
  engagementForm: EngagementForm;
  webAssessment: WebAssessmentResponse | null;
  skillForm: SkillForm;
  skillLifecycleForm: SkillLifecycleForm;
  setSkillLifecycleForm: Dispatch<SetStateAction<SkillLifecycleForm>>;
  approvedSkills: SkillSummary[];
  skillDrafts: SkillDraftSummary[];
  setSkillRecommendations: Dispatch<SetStateAction<SkillRecommendation[]>>;
  setSkillDrafts: Dispatch<SetStateAction<SkillDraftSummary[]>>;
  setSkillEvaluations: Dispatch<SetStateAction<SkillEvaluationRecord[]>>;
  setLastSkillExport: Dispatch<SetStateAction<SkillExportResponse | null>>;
  setSkillVersionState: Dispatch<SetStateAction<SkillVersionState>>;
  setSkillNotice: Dispatch<SetStateAction<string>>;
  refreshGlobal: () => Promise<void>;
}) {
  async function recommendSkills() {
    const payload = (await api.recommendSkills({
      context: buildSkillRecommendationContext({
        selectedAssets,
        assetForm,
        engagementForm,
        webAssessment,
      }),
    })) as { recommendations: SkillRecommendation[] };
    setSkillRecommendations(payload.recommendations || []);
    setSkillNotice(
      L(
        `已推荐 ${payload.recommendations?.length || 0} 个已发布 Skill。`,
        `Recommended ${payload.recommendations?.length || 0} approved Skill(s).`,
      ),
    );
  }

  async function refreshSkillDrafts() {
    const payload = (await api.skillDrafts()) as { drafts: SkillDraftSummary[] };
    setSkillDrafts(payload.drafts || []);
  }

  async function refreshSkillEvaluations(skillName = skillLifecycleForm.selectedSkill) {
    const payload = (await api.skillEvaluations(skillName || undefined)) as SkillEvaluationListResponse;
    setSkillEvaluations(payload.evaluations || []);
    setSkillNotice(
      L(
        `已加载 ${payload.evaluations?.length || 0} 条 Skill 评测记录。`,
        `Loaded ${payload.evaluations?.length || 0} Skill evaluation record(s).`,
      ),
    );
  }

  async function generateSkillDraft() {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const payload = (await api.distillSkillDraft(currentEngagementId, {
      actor_id: "operator",
      name: skillForm.draftName || null,
      title: skillForm.draftTitle || null,
      source_run_id: currentEngagementId,
      success_level: skillForm.successLevel,
      include_host_runs: true,
    })) as { result?: { ready_for_review?: boolean; checks?: Array<{ passed?: boolean; detail?: string }> } };
    await refreshGlobal();
    await refreshSkillDrafts();
    if (!payload.result?.ready_for_review) {
      const reason = payload.result?.checks?.find((check) => check.passed === false)?.detail;
      setSkillNotice(
        L(
          `Skill 草稿未生成：${reason || "当前路径尚未通过证据、脱敏或重复检查。"}`,
          `Skill draft was not generated: ${reason || "the path did not pass evidence, sanitization or duplicate checks."}`,
        ),
      );
      return;
    }
    setSkillNotice(
      L(
        `Skill 草稿已生成：${skillForm.draftName || "draft"}。`,
        `Skill draft generated: ${skillForm.draftName || "draft"}.`,
      ),
    );
  }

  async function approveSkillDraft(skillName: string) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    await api.approveSkillDraft(currentEngagementId, skillName, {
      actor_id: "operator",
      notes: "Approved from Operator Console review.",
    });
    await refreshGlobal();
    await refreshSkillDrafts();
    setSkillNotice(L(`Skill 草稿已批准：${skillName}。`, `Approved Skill draft ${skillName}.`));
  }

  async function importSkillMarkdown() {
    const payload = (await api.importSkill({
      actor_id: "operator",
      markdown: skillLifecycleForm.importMarkdown,
      replace_existing: true,
      notes: "Imported from Operator Console Skill lifecycle manager.",
    })) as SkillLifecycleMutationResponse;
    setSkillLifecycleForm((current) => ({ ...current, selectedSkill: payload.skill.name }));
    await refreshGlobal();
    setSkillNotice(L(`已导入 Skill：${payload.skill.name}。`, `Imported Skill ${payload.skill.name} to ${payload.path}.`));
  }

  async function exportSelectedSkill(skillName = skillLifecycleForm.selectedSkill) {
    if (!skillName) throw new Error("Select or type a Skill name first.");
    const payload = (await api.exportSkill(skillName)) as SkillExportResponse;
    setLastSkillExport(payload);
    setSkillLifecycleForm((current) => ({
      ...current,
      selectedSkill: payload.skill.name,
      importMarkdown: payload.markdown,
    }));
    setSkillNotice(
      L(
        `已导出 Skill：${payload.skill.name}。`,
        `Exported ${payload.skill.name}; sha256 ${payload.markdown_sha256.slice(0, 12)}...`,
      ),
    );
  }

  async function loadSkillVersions(skillName = skillLifecycleForm.selectedSkill) {
    if (!skillName) throw new Error("Select or type a Skill name first.");
    const payload = (await api.skillVersions(skillName)) as SkillVersionListResponse;
    setSkillVersionState({ skillName: payload.skill_name, versions: payload.versions || [], diff: null });
    setSkillNotice(
      L(
        `已加载 ${payload.skill_name} 的 ${payload.versions?.length || 0} 个版本。`,
        `Loaded ${payload.versions?.length || 0} version(s) for ${payload.skill_name}.`,
      ),
    );
  }

  async function diffSkillAgainstCurrent(skillName: string, versionId: string) {
    const payload = (await api.diffSkillVersions(skillName, {
      left_version_id: versionId,
      right_version_id: "current",
      context_lines: 3,
    })) as SkillDiffResponse;
    setSkillVersionState((current) => ({
      skillName,
      versions: current.skillName === skillName ? current.versions : [],
      diff: payload,
    }));
    setSkillNotice(
      payload.changed
        ? L(`已加载 ${skillName} 的 Skill 差异。`, `Skill diff loaded for ${skillName}.`)
        : L("未发现 Skill 差异。", "No Skill diff found."),
    );
  }

  async function rollbackSelectedSkill(skillName: string, versionId: string) {
    const payload = (await api.rollbackSkill(skillName, {
      actor_id: "operator",
      version_id: versionId,
      reason: "Operator rolled back Skill after Web UI review.",
    })) as SkillLifecycleMutationResponse;
    await refreshGlobal();
    await loadSkillVersions(skillName);
    setSkillNotice(L(`已将 Skill ${payload.skill.name} 回滚到 ${versionId}。`, `Rolled back Skill ${payload.skill.name} from ${versionId}.`));
  }

  async function updateSelectedSkillStatus(skillName = skillLifecycleForm.selectedSkill, status = skillLifecycleForm.status) {
    if (!skillName) throw new Error("Select or type a Skill name first.");
    const payload = (await api.updateSkillStatus(skillName, {
      actor_id: "operator",
      status,
      notes: "Operator updated Skill lifecycle status from Web UI.",
    })) as SkillLifecycleMutationResponse;
    await refreshGlobal();
    setSkillNotice(L(`已将 Skill ${payload.skill.name} 更新为 ${payload.skill.status}。`, `Updated Skill ${payload.skill.name} to ${payload.skill.status}.`));
  }

  async function evaluateSelectedSkill(skillName = skillLifecycleForm.selectedSkill) {
    const targetSkill = skillName || approvedSkills[0]?.name || skillDrafts[0]?.name;
    if (!targetSkill) throw new Error("Select or import a Skill before evaluation.");
    const payload = (await api.evaluateSkill(targetSkill, {
      actor_id: "operator",
      persist: true,
      notes: "Operator requested offline Skill evaluation from Web UI.",
      scenarios: [
        {
          scenario_id: "current-web-context",
          technologies: csv(skillLifecycleForm.evalTechnologies),
          services: csv(skillLifecycleForm.evalServices),
          vulnerability_families: csv(skillLifecycleForm.evalFamilies),
          asset_type: selectedAssets[0]?.asset_type || assetForm.assetType || "subdomain",
          risk_mode: engagementForm.riskMode,
          evidence_refs: csv(skillLifecycleForm.evalEvidenceRefs),
          expected_stage: "web_asset",
        },
      ],
    })) as SkillEvaluationResponse;
    setSkillLifecycleForm((current) => ({ ...current, selectedSkill: payload.skill.name }));
    await refreshSkillEvaluations(payload.skill.name);
    setSkillNotice(
      L(
        `已评测 ${payload.skill.name}：${payload.evaluation.status}（${payload.evaluation.score}）。`,
        `Evaluated ${payload.skill.name}: ${payload.evaluation.status} (${payload.evaluation.score}).`,
      ),
    );
  }

  return {
    recommendSkills,
    refreshSkillDrafts,
    refreshSkillEvaluations,
    generateSkillDraft,
    approveSkillDraft,
    importSkillMarkdown,
    exportSelectedSkill,
    loadSkillVersions,
    diffSkillAgainstCurrent,
    rollbackSelectedSkill,
    updateSelectedSkillStatus,
    evaluateSelectedSkill,
  };
}
