import type { Dispatch, SetStateAction } from "react";
import type { QueryClient } from "@tanstack/react-query";

import { api } from "../api";
import { netsecQueryKeys } from "../product/query-keys";
import { buildSkillRecommendationContext } from "./requestBuilders";
import type {
  Asset,
  SkillDraftSummary,
  SkillRecommendationEntry,
  SkillSummary,
  WebAssessmentResponse,
} from "../types";

type Localized = (key: string, params?: Record<string, string | number | boolean>) => string;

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

export function useSkillActions({
  L,
  queryClient,
  currentEngagementId,
  selectedAssets,
  assetForm,
  engagementForm,
  webAssessment,
  skillForm,
  setSkillRecommendations,
  setSkillDrafts,
  setSkillNotice,
}: {
  L: Localized;
  queryClient: QueryClient;
  currentEngagementId: string;
  selectedAssets: Asset[];
  assetForm: AssetForm;
  engagementForm: EngagementForm;
  webAssessment: WebAssessmentResponse | null;
  skillForm: SkillForm;
  setSkillRecommendations: Dispatch<SetStateAction<SkillRecommendationEntry[]>>;
  setSkillDrafts: Dispatch<SetStateAction<SkillDraftSummary[]>>;
  setSkillNotice: Dispatch<SetStateAction<string>>;
}) {
  async function recommendSkills(query: string) {
    const payload = (await api.recommendSkills(
      buildSkillRecommendationContext({
        query,
        selectedAssets,
        assetForm,
        engagementForm,
        webAssessment,
      }),
    )) as {
      recommendations?: SkillRecommendationEntry[];
      warnings?: string[];
    };
    const entries = payload.recommendations || [];
    setSkillRecommendations(entries);
    if (entries.length) {
      setSkillNotice(L("skills.notice.recommended", { count: entries.length }));
    } else {
      setSkillNotice((payload.warnings || ["No recommendations returned."])[0]);
    }
  }

  async function searchSkills(query: string, limit = 50) {
    const payload = (await api.searchSkills(query, limit)) as { skills?: SkillSummary[] };
    return payload.skills || [];
  }

  async function refreshSkillDrafts() {
    const payload = (await api.skillDrafts()) as { drafts: SkillDraftSummary[] };
    setSkillDrafts(payload.drafts || []);
    queryClient.setQueryData(netsecQueryKeys.global.skillDrafts, payload);
  }

  async function refreshSkillCatalog() {
    await Promise.all([
      queryClient.refetchQueries({ queryKey: netsecQueryKeys.global.skills, exact: true, type: "active" }),
      queryClient.refetchQueries({ queryKey: netsecQueryKeys.global.skillDrafts, exact: true, type: "active" }),
    ]);
  }

  async function createSkillPlugin(input: {
    name: string;
    description: string;
    body: string;
  }) {
    const payload = (await api.createSkill({
      name: input.name,
      description: input.description,
      body: input.body,
      replace_existing: false,
    })) as { skill: SkillSummary };
    await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.skills });
    setSkillNotice(L("skills.notice.created", { name: payload.skill.name }));
    return payload;
  }

  async function setSkillEnabled(skillName: string, enabled: boolean) {
    await api.updateSkillAvailability(skillName, { enabled, actor_id: "operator" });
    await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.skills, exact: true });
    setSkillNotice(L(enabled ? "skills.notice.enabled" : "skills.notice.disabled", { name: skillName }));
  }

  async function loadSkillDetail(skillName: string) {
    return api.skillDetail(skillName);
  }

  async function loadSkillResource(skillName: string, resourcePath: string) {
    return api.skillResource(skillName, resourcePath);
  }

  async function reviewSkillDraft(skillName: string, decision: "approve" | "reject") {
    await api.reviewSkillDraft(skillName, {
      decision,
      actor_id: "operator",
      notes:
        decision === "approve"
          ? "Operator approved the experience Skill from Skill management."
          : "Operator rejected the experience Skill from Skill management.",
    });
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.skills, exact: true }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.skillDrafts, exact: true }),
    ]);
    setSkillNotice(L(decision === "approve" ? "skills.notice.approved" : "skills.notice.rejected", { name: skillName }));
  }

  async function generateSkillDraft() {
    if (!currentEngagementId) throw new Error(L("skills.error.selectTask"));
    const payload = (await api.distillSkillDraft(currentEngagementId, {
      actor_id: "operator",
      name: skillForm.draftName || null,
      title: skillForm.draftTitle || null,
      source_run_id: currentEngagementId,
      success_level: skillForm.successLevel,
      include_host_runs: true,
    })) as {
      result?: { ready_for_review?: boolean; checks?: Array<{ passed?: boolean; detail?: string }> };
      event?: { payload?: { qualification?: { reasons?: string[] } } };
    };
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.skills, exact: true }),
      refreshSkillDrafts(),
    ]);
    if (!payload.result?.ready_for_review) {
      const reason =
        payload.event?.payload?.qualification?.reasons?.[0]
        || payload.result?.checks?.find((check) => check.passed === false)?.detail;
      setSkillNotice(
        L("skills.notice.draftStageCandidate", {
          reason: reason || L("skills.value.draftChecksFailed"),
        }),
      );
      return;
    }
    setSkillNotice(L("skills.notice.draftCreated"));
  }

  return {
    createSkillPlugin,
    setSkillEnabled,
    loadSkillDetail,
    loadSkillResource,
    reviewSkillDraft,
    recommendSkills,
    searchSkills,
    refreshSkillDrafts,
    refreshSkillCatalog,
    generateSkillDraft,
  };
}
