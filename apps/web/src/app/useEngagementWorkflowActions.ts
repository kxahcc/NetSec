import type { QueryClient } from "@tanstack/react-query";

import { api, setApiBase as persistApiBase } from "../api";
import { defaultIntakeMessage, type Locale } from "../i18n";
import { netsecQueryKeys } from "../product/query-keys";
import {
  DEFAULT_QUOTA_REASON_EN,
  DEFAULT_QUOTA_REASON_ZH,
  csv,
  quotaFormFrom,
  quotaPayloadFrom,
} from "../app-support";
import { buildOperatorIntakeRequest } from "./requestBuilders";
import type { useConsoleLocalState } from "./useConsoleLocalState";
import type { useConsoleRemoteState } from "./useConsoleRemoteState";
import type { useRunAction } from "./useRunAction";
import type {
  AgentConversationSummary,
  ActionRequest,
  ActionRequestDecision,
  ActionRequestDecisionResponse,
  ConversationArchiveResponse,
  Mission,
  EngagementResponse,
  OperatorIntakeCommitResponse,
  OperatorIntakePlan,
  QuotaAdjustmentResponse,
} from "../types";

type Localized = (zh: string, en: string) => string;

export function useEngagementWorkflowActions({
  L,
  locale,
  responseLanguage,
  t,
  queryClient,
  localState,
  remoteState,
  runAction,
  intakeStartPhaseLabel,
  refreshGlobal,
  refreshMission,
  refreshEngagement,
  loadHostRunRecovery,
  setActiveWorkspace,
}: {
  L: Localized;
  locale: Locale;
  responseLanguage: string;
  t: (key: string, params?: Record<string, string | number | boolean>) => string;
  queryClient: QueryClient;
  localState: ReturnType<typeof useConsoleLocalState>;
  remoteState: ReturnType<typeof useConsoleRemoteState>;
  runAction: ReturnType<typeof useRunAction>;
  intakeStartPhaseLabel: (phase?: string | null) => string;
  refreshGlobal: (options?: { attemptApiFallback?: boolean }) => Promise<void>;
  refreshMission: (missionId?: string, conversationId?: string) => Promise<void>;
  refreshEngagement: (engagementId?: string, options?: { silent?: boolean; includeEvents?: boolean }) => Promise<void>;
  loadHostRunRecovery: (engagementId?: string, runId?: string) => Promise<void>;
  setActiveWorkspace: (workspace: "cockpit" | "assets" | "host" | "reports" | "knowledge" | "skills" | "settings" | "scope" | "validation" | "runtime") => void;
}) {
  const {
    apiBaseDraft,
    setApiBaseState,
    setNotice,
    setOperatorIntakeNotice,
    intakeForm,
    setIntakeForm,
    engagementForm,
    setEngagementForm,
    quotaForm,
    setQuotaForm,
    setAssetForm,
    currentEngagementId,
    setCurrentEngagementId,
    selectedHostRunId,
    setSelectedHostRunId,
    setHandoffPreview,
    setRecoveryNotice,
    setSelectedRuntimeSessionId,
    setSelectedRuntimeTaskId,
    setSelectedHostEvidenceSyncId,
    setEventCursor,
    setEventFeedStatus,
    setPreferredConversationSessionId,
    setSelectedMissionId,
    setSelectedConversationId,
  } = localState;
  const {
    engagements,
    selectedSkillRefs,
    operatorIntakePlan,
    setOperatorIntakePlan,
    setOperatorIntakeHistory,
    setSelectedAssetIds,
    setSelectedSkillRefs,
    setQuotaState,
    setHostRunRecovery,
    resetEngagementWorkspace,
    setAgentRuntime,
  } = remoteState;

  function startNewConversation() {
    resetEngagementWorkspace();
    setCurrentEngagementId("");
    setSelectedMissionId("");
    setSelectedConversationId("");
    setSelectedRuntimeSessionId("");
    setPreferredConversationSessionId("");
    setSelectedRuntimeTaskId("");
    setSelectedHostRunId("");
    setSelectedHostEvidenceSyncId("");
    setEventCursor("");
    setEventFeedStatus({
      lastPollAt: "",
      lastNewEventCount: 0,
      totalEventCount: 0,
      hasMore: false,
      cursorFound: true,
      error: "",
    });
    setIntakeForm((current) => ({ ...current, message: "" }));
    setOperatorIntakeNotice(
      L("新会话已就绪，请描述授权目标和期望结果。", "New conversation ready. Describe the authorized target and desired outcome."),
    );
    setNotice(L("已新建空白 Agent 会话。", "Created a new blank Agent conversation."));
    setActiveWorkspace("cockpit");
  }

  async function selectConversation(conversation: AgentConversationSummary) {
    setSelectedMissionId(conversation.mission_id);
    setSelectedConversationId(conversation.conversation_id);
    setPreferredConversationSessionId(conversation.session_id);
    await selectExistingEngagement(conversation.engagement_id);
    setSelectedRuntimeSessionId(conversation.session_id);
    setSelectedRuntimeTaskId(conversation.root_task_id);
    setSelectedHostRunId(conversation.host_run_id || "");
    await refreshMission(conversation.mission_id, conversation.conversation_id);
    setActiveWorkspace("cockpit");
    setNotice(
      conversation.is_branch
        ? L(`已切换到分支会话「${conversation.title}」。`, `Switched to branch conversation "${conversation.title}".`)
        : L(`已切换到会话「${conversation.title}」。`, `Switched to conversation "${conversation.title}".`),
    );
  }

  async function selectMission(mission: Mission, conversationId = mission.primary_conversation_id) {
    setSelectedMissionId(mission.mission_id);
    setSelectedConversationId(conversationId);
    setPreferredConversationSessionId(conversationId);
    await selectExistingEngagement(mission.engagement_id);
    await refreshMission(mission.mission_id, conversationId);
    setActiveWorkspace("cockpit");
    setNotice(L(`已打开任务「${mission.title}」。`, `Opened mission "${mission.title}".`));
  }

  async function decideActionRequest(
    actionRequest: ActionRequest,
    decision: ActionRequestDecision,
    reason = "",
    resumePayload: Record<string, unknown> = {},
  ) {
    const payload = (await api.decideActionRequest(actionRequest.action_request_id, {
      decision,
      actor_id: "operator",
      reason: reason || `Operator selected ${decision} in the Agent Cockpit.`,
      resume_payload: resumePayload,
    })) as ActionRequestDecisionResponse;
    await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.mission.root(actionRequest.mission_id) });
    await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.conversation.root(actionRequest.conversation_id) });
    await refreshEngagement(actionRequest.engagement_id, { includeEvents: true });
    await refreshMission(actionRequest.mission_id, actionRequest.conversation_id);
    setNotice(
      payload.execution_error
        ? L(
            `决定已记录，但 Agent 恢复失败：${payload.execution_error}。你可以在人工确认卡中重试。`,
            `The decision was recorded, but Agent resume failed: ${payload.execution_error}. Retry from the Human review card.`,
          )
        : decision === "approve"
        ? L("已批准操作，Agent 已从对应检查点继续。", "Action approved; the Agent resumed from its checkpoint.")
        : decision === "reject"
          ? L("已拒绝操作，Agent 将保留当前证据并重新规划。", "Action rejected; the Agent will retain evidence and replan.")
          : L("已取消本次操作请求。", "Action request cancelled."),
    );
    return payload;
  }

  async function archiveConversation(conversation: AgentConversationSummary) {
    const payload = (await api.archiveConversation(
      conversation.conversation_id,
      "operator",
      "archive conversation from Web UI",
    )) as ConversationArchiveResponse;
    await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.conversations });
    await refreshGlobal();
    if (payload.conversation_id === localState.selectedConversationId) {
      startNewConversation();
    }
    setNotice(L("会话已归档；授权项目、任务与审计记录仍保留。", "Conversation archived; the engagement, missions and audit history remain available."));
  }

  function saveApiBase() {
    const nextBase = persistApiBase(apiBaseDraft);
    setApiBaseState(nextBase);
    setNotice(
      nextBase
        ? L(`控制面 API 已切换到 ${nextBase}`, `Control Plane API set to ${nextBase}`)
        : L("控制面 API 已切回同源模式", "Control Plane API reset to same-origin mode"),
    );
    void runAction(refreshGlobal, L("刷新控制面状态失败", "Refresh control-plane status failed"));
  }

  async function afterMutation(message: string) {
    setNotice(message);
    await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.root });
    await refreshGlobal();
    if (currentEngagementId) {
      await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.engagement.root(currentEngagementId) });
      await refreshEngagement(currentEngagementId);
      if (selectedHostRunId) {
        await loadHostRunRecovery(currentEngagementId, selectedHostRunId);
      }
    }
  }

  function applyIntakePlanToManualForm(plan: OperatorIntakePlan) {
    const request = plan.engagement_request as Record<string, unknown>;
    setEngagementForm((current) => ({
      ...current,
      engagementId: String(request.engagement_id || current.engagementId || ""),
      rootDomains: Array.isArray(request.root_domains) ? request.root_domains.join(", ") : current.rootDomains,
      cidrs: Array.isArray(request.cidrs) ? request.cidrs.join(", ") : current.cidrs,
      asns: Array.isArray(request.asns) ? request.asns.join(", ") : current.asns,
      riskMode: String(request.risk_mode || current.riskMode),
    }));
    const firstUrl = plan.initial_discoveries.find((item) => item.asset_type === "url");
    const firstService = plan.initial_discoveries.find((item) => item.asset_type === "service");
    const firstIp = plan.initial_discoveries.find((item) => item.asset_type === "ip");
    const firstManual = firstUrl || firstService || firstIp || plan.initial_discoveries[0];
    if (firstManual) {
      setAssetForm((current) => ({
        ...current,
        assetType: String(firstManual.asset_type || current.assetType),
        value: String(firstManual.value || current.value),
        riskFlag: Array.isArray(firstManual.risk_flags) ? firstManual.risk_flags.join(",") : current.riskFlag,
      }));
    }
  }

  async function planOperatorIntake() {
    const payload = (await api.planOperatorIntake(
      buildOperatorIntakeRequest({
        form: intakeForm,
        responseLanguage,
      }),
    )) as OperatorIntakePlan;
    setOperatorIntakePlan(payload);
    applyIntakePlanToManualForm(payload);
    setOperatorIntakeNotice(
      t("cockpit.planned", {
        phase: intakeStartPhaseLabel(payload.start_phase),
        targets: payload.targets.length,
        seeds: payload.initial_discoveries.length,
      }),
    );
  }

  async function commitOperatorIntake() {
    const switchToExistingEngagement = async (engagementId: string) => {
      setCurrentEngagementId(engagementId);
      setOperatorIntakeNotice(
        locale === "zh-CN"
          ? `该任务已存在，已切换到 ${engagementId}。`
          : `The engagement already exists. Switched to ${engagementId}.`,
      );
      setNotice(
        locale === "zh-CN"
          ? `已切换到已有任务 ${engagementId}。`
          : `Switched to existing engagement ${engagementId}.`,
      );
      await refreshGlobal();
      await refreshEngagement(engagementId);
    };
    const plannedEngagementId = String(operatorIntakePlan?.engagement_request?.engagement_id || "");
    if (plannedEngagementId && engagements.some((engagement) => engagement.engagement_id === plannedEngagementId)) {
      await switchToExistingEngagement(plannedEngagementId);
      return;
    }
    let payload: OperatorIntakeCommitResponse;
    try {
      payload = (await api.commitOperatorIntake({
        ...buildOperatorIntakeRequest({
          form: intakeForm,
          responseLanguage,
        }),
        // Commit the exact identity returned by planning. It doubles as the
        // idempotency key when the confirmation button is clicked twice.
        engagement_id: plannedEngagementId || null,
        seed_candidate_assets: intakeForm.seedCandidateAssets,
        // A confirmed product task starts the authoritative LangGraph flow.
        // The backend also persists the Mission/Conversation root and worker
        // policy, so the Web client does not hand-assemble an execution plan.
        run_initial_discovery: true,
      })) as OperatorIntakeCommitResponse;
    } catch (error) {
      const message = (error as Error).message || "";
      const existingEngagementId = /engagement\s+([A-Za-z0-9_.:-]+)\s+already exists/i.exec(message)?.[1];
      if (!existingEngagementId) {
        throw error;
      }
      await switchToExistingEngagement(existingEngagementId);
      return;
    }
    setOperatorIntakePlan(payload.plan);
    setCurrentEngagementId(payload.engagement.engagement_id);
    setIntakeForm((current) => ({ ...current, message: "" }));
    setSelectedAssetIds(payload.ingestion?.assets?.map((asset) => asset.asset_id) || []);
    setOperatorIntakeHistory({
      engagement_id: payload.engagement.engagement_id,
      latest_plan: payload.plan,
      conversation_tail: [
        {
          turn_id: payload.event.event_id,
          role: "operator",
          event_type: payload.event.event_type,
          actor: payload.event.actor,
          summary: t("cockpit.committed", { goal: payload.plan.normalized_goal }),
          plan_id: payload.plan.plan_id,
          run_id: payload.event.run_id,
          payload_ref: `event:${payload.event.event_id}`,
          created_at: payload.event.created_at,
        },
      ],
      context_cache: {
        cache_key:
          String(payload.plan.runtime_config.cache_policy.context_cache_key || "") ||
          `intake:${payload.engagement.engagement_id}:${payload.plan.plan_id}`,
        enabled: payload.plan.runtime_config.use_context_cache,
        source_plan_id: payload.plan.plan_id,
        source_event_id: payload.event.event_id,
        source_message_hash: payload.plan.message_hash,
        start_phase_hint: String(payload.plan.agent_context_defaults.start_phase_hint || payload.plan.start_phase),
        token_policy: payload.plan.runtime_config.token_policy,
        cache_policy: payload.plan.runtime_config.cache_policy,
        reusable_summaries: [
          `Goal: ${payload.plan.normalized_goal}`,
          `Start phase: ${payload.plan.start_phase}; intent: ${payload.plan.inferred_intent}.`,
        ],
        invalidation_signals: ["No post-intake state changes detected; intake cache can be reused directly."],
      },
    });
    applyIntakePlanToManualForm(payload.plan);
    setOperatorIntakeNotice(
      payload.graph_start_error
        ? locale === "zh-CN"
          ? `任务已创建，但 Agent 启动失败：${payload.graph_start_error}`
          : `Task created, but the Agent could not start: ${payload.graph_start_error}`
        : locale === "zh-CN"
          ? `已创建 ${payload.engagement.engagement_id}，Agent 已从 ${intakeStartPhaseLabel(payload.plan.start_phase)} 开始执行。`
          : `Created ${payload.engagement.engagement_id}; the Agent started at ${intakeStartPhaseLabel(payload.plan.start_phase)}.`,
    );
    setNotice(
      payload.graph_start_error
        ? locale === "zh-CN"
          ? `任务 ${payload.engagement.engagement_id} 已保存，请在会话中查看启动错误并重试。`
          : `Task ${payload.engagement.engagement_id} was saved. Review the start error in the conversation and retry.`
        : locale === "zh-CN"
          ? `任务 ${payload.engagement.engagement_id} 已创建并交给 Agent。`
          : `Task ${payload.engagement.engagement_id} was created and handed to the Agent.`,
    );
    await refreshGlobal();
    await refreshEngagement(payload.engagement.engagement_id);
    return payload;
  }

  async function createEngagement() {
    const payload = (await api.createEngagement({
      engagement_id: engagementForm.engagementId || undefined,
      root_domains: csv(engagementForm.rootDomains),
      cidrs: csv(engagementForm.cidrs),
      asns: csv(engagementForm.asns),
      risk_mode: engagementForm.riskMode,
    })) as EngagementResponse;
    setCurrentEngagementId(payload.engagement_id);
    setNotice(L(`已创建授权项目 ${payload.engagement_id}。`, `Created engagement ${payload.engagement_id}.`));
    await refreshGlobal();
    await refreshEngagement(payload.engagement_id);
  }

  async function selectExistingEngagement(engagementId: string) {
    if (!engagementId) {
      return;
    }
    const selected = engagements.find((engagement) => engagement.engagement_id === engagementId);
    setCurrentEngagementId(engagementId);
    setEngagementForm((current) => ({
      ...current,
      engagementId,
      rootDomains: selected
        ? selected.scope_snapshot.allowed_roots.filter((root) => !root.includes("/") && !root.toUpperCase().startsWith("AS")).join(", ")
        : current.rootDomains,
      cidrs: selected ? selected.scope_snapshot.allowed_roots.filter((root) => root.includes("/")).join(", ") : current.cidrs,
      asns: selected
        ? selected.scope_snapshot.allowed_roots.filter((root) => root.toUpperCase().startsWith("AS")).join(", ")
        : current.asns,
      riskMode: selected?.scope_snapshot?.risk_mode || current.riskMode,
    }));
    setHandoffPreview(t("notice.handoff"));
    setSelectedHostRunId("");
    setHostRunRecovery(null);
    setRecoveryNotice(L("正在加载 Host run 恢复状态……", "Loading Host run recovery state..."));
    await refreshEngagement(engagementId);
  }

  async function adjustEngagementQuotas() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const payload = (await api.adjustQuotas(currentEngagementId, {
      actor_id: "operator",
      reason: quotaForm.reason.trim() || "Operator adjusted active runtime quotas.",
      quotas: quotaPayloadFrom(quotaForm.quotas),
    })) as QuotaAdjustmentResponse;
    setQuotaState(payload);
    setQuotaForm((current) => ({ ...current, quotas: quotaFormFrom(payload.active_quotas) }));
    setNotice(L(`已调整 ${currentEngagementId} 的运行配额。`, `Adjusted active quotas for ${currentEngagementId}.`));
    await refreshEngagement(currentEngagementId);
  }

  function toggleAsset(assetId: string) {
    setSelectedAssetIds((current) =>
      current.includes(assetId) ? current.filter((item) => item !== assetId) : [...current, assetId],
    );
  }

  async function toggleSkill(skillName: string) {
    if (!currentEngagementId) {
      throw new Error(L("请先创建或选择一个授权项目。", "Create or select an engagement first."));
    }
    const nextSelection = selectedSkillRefs.includes(skillName)
      ? selectedSkillRefs.filter((item) => item !== skillName)
      : [...selectedSkillRefs, skillName];
    const missionId = localState.selectedMissionId;
    const payload = (await (missionId
      ? api.updateMissionSkillSelection(missionId, {
          skill_refs: nextSelection,
          conversation_id: localState.selectedConversationId,
          actor_id: "operator",
          reason: "Operator updated the current Mission Skill selection from Web UI.",
        })
      : api.updateEngagementSkillSelection(currentEngagementId, {
      skill_refs: nextSelection,
      actor_id: "operator",
      reason: "Operator updated the current task Skill selection from Web UI.",
        }))) as { skill_refs?: string[] };
    setSelectedSkillRefs(payload.skill_refs || nextSelection);
    await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.engagement.root(currentEngagementId) });
    setNotice(
      nextSelection.includes(skillName)
        ? L(`已将 Skill「${skillName}」加载到当前任务。`, `Loaded Skill "${skillName}" into the current test.`)
        : L(`已从当前任务移除 Skill「${skillName}」。`, `Removed Skill "${skillName}" from the current test.`),
    );
  }

  function refreshLocalizedDefaults() {
    setNotice(t("notice.ready"));
    localState.setKnowledgeNotice(t("notice.knowledge"));
    localState.setSkillNotice(t("notice.skill"));
    setHandoffPreview(t("notice.handoff"));
    localState.setAgentContextNotice(t("notice.guidance"));
    localState.setMemoryNotice(t("notice.memory"));
    setQuotaForm((current) => ({
      ...current,
      reason: [DEFAULT_QUOTA_REASON_ZH, DEFAULT_QUOTA_REASON_EN, ""].includes(current.reason)
        ? t("quota.reason")
        : current.reason,
    }));
    setIntakeForm((current) => {
      const knownDefaults = [defaultIntakeMessage("zh-CN"), defaultIntakeMessage("en-US")];
      return knownDefaults.includes(current.message) ? { ...current, message: "" } : current;
    });
    if (!operatorIntakePlan) {
      setOperatorIntakeNotice(t("notice.intake"));
    }
  }

  return {
    startNewConversation,
    selectConversation,
    selectMission,
    decideActionRequest,
    archiveConversation,
    saveApiBase,
    afterMutation,
    planOperatorIntake,
    commitOperatorIntake,
    createEngagement,
    selectExistingEngagement,
    adjustEngagementQuotas,
    toggleAsset,
    toggleSkill,
    refreshLocalizedDefaults,
  };
}
