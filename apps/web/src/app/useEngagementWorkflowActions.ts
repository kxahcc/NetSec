import type { QueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";

import { api, setApiBase as persistApiBase } from "../api";
import { netsecQueryKeys } from "../product/query-keys";
import { mergeConversationTimelineEvents } from "../product/conversation-timeline-cache";
import type { WorkspaceId } from "../product/workspaces";
import {
  DEFAULT_QUOTA_REASON_EN,
  DEFAULT_QUOTA_REASON_ZH,
  csv,
  quotaFormFrom,
  quotaPayloadFrom,
  writeStoredBlankConversationIntent,
} from "../app-support";
import { buildOperatorIntakeRequest } from "./requestBuilders";
import type { useConsoleLocalState } from "./useConsoleLocalState";
import type { useConsoleRemoteState } from "./useConsoleRemoteState";
import type { useRunAction } from "./useRunAction";
import type {
  AgentConversationSummary,
  AgentConversationListResponse,
  ActionRequest,
  ActionRequestDecision,
  ActionRequestDecisionResponse,
  ActionRequestListResponse,
  ConversationArchiveResponse,
  ConversationTimelineResponse,
  Mission,
  MissionDetailResponse,
  EngagementResponse,
  EngagementSummary,
  OperatorIntakeCommitResponse,
  OperatorIntakePlan,
  QuotaAdjustmentResponse,
} from "../types";

type Localized = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

export function useEngagementWorkflowActions({
  L,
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
  setActiveWorkspace: (workspace: WorkspaceId) => void;
}) {
  const [planningStream, setPlanningStream] = useState<{ active: boolean; text: string }>({
    active: false,
    text: "",
  });
  const planningStreamRef = useRef({ active: false, text: "" });
  const planningTimerRef = useRef<number | null>(null);
  const planningStreamIdRef = useRef("");

  function stopPlanningStream() {
    if (planningTimerRef.current !== null) {
      window.clearInterval(planningTimerRef.current);
      planningTimerRef.current = null;
    }
    planningStreamIdRef.current = "";
    planningStreamRef.current = { active: false, text: "" };
    setPlanningStream({ active: false, text: "" });
  }

  async function pollIntakePlanStream(streamId: string) {
    planningStreamIdRef.current = streamId;
    planningStreamRef.current = { active: true, text: "" };
    setPlanningStream({ active: true, text: "" });
    let after = 0;
    const tick = async () => {
      try {
        const tail = await api.operatorIntakePlanStream(streamId, after);
        if (planningStreamIdRef.current !== streamId) return;
        if (tail.seq > after) {
          after = tail.seq;
          if (tail.text) {
            planningStreamRef.current = {
              active: true,
              text: planningStreamRef.current.text + tail.text,
            };
            setPlanningStream(planningStreamRef.current);
          }
        }
      } catch {
        // Transient stream fetch failures are non-fatal; keep polling.
      }
    };
    await tick();
    if (planningStreamIdRef.current !== streamId) return;
    planningTimerRef.current = window.setInterval(() => void tick(), 350);
  }

  useEffect(() => () => stopPlanningStream(), []);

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
    setBlankConversationIntent,
    advanceSelectionGeneration,
    pendingSkillRefs,
    setPendingSkillRefs,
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

  function setBlankConversationIntentImmediately(value: boolean) {
    setBlankConversationIntent(value);
    // The user can refresh immediately after clicking the sidebar action. Keep
    // the durable intent ahead of React's next effect so initialization cannot
    // resurrect the previous engagement during that small window.
    writeStoredBlankConversationIntent(value);
  }

  function cacheNewEngagement(
    engagement: EngagementResponse,
    phase: string,
    readyForHandoff: boolean,
    metrics: Record<string, string | number | boolean> = {},
  ) {
    const summary: EngagementSummary = {
      ...engagement,
      current_phase: phase,
      ready_for_handoff: readyForHandoff,
      metrics,
    };
    queryClient.setQueryData<{ engagements: EngagementSummary[] }>(
      netsecQueryKeys.global.engagements,
      (current) => {
        const existing = current?.engagements || [];
        return {
          engagements: [
            ...existing.filter((item) => item.engagement_id !== summary.engagement_id),
            summary,
          ],
        };
      },
    );
  }

  function startNewConversation() {
    advanceSelectionGeneration();
    resetEngagementWorkspace();
    setBlankConversationIntentImmediately(true);
    setCurrentEngagementId("");
    setSelectedMissionId("");
    setSelectedConversationId("");
    setSelectedRuntimeSessionId("");
    setPreferredConversationSessionId("");
    setSelectedRuntimeTaskId("");
    setSelectedHostRunId("");
    setSelectedHostEvidenceSyncId("");
    setPendingSkillRefs([]);
    setEventCursor("");
    setEventFeedStatus({
      lastPollAt: "",
      lastNewEventCount: 0,
      totalEventCount: 0,
      hasMore: false,
      cursorFound: true,
      error: "",
    });
    setOperatorIntakePlan(null);
    setIntakeForm((current) => ({ ...current, message: "", engagementId: "", explicitTargets: [] }));
    setOperatorIntakeNotice(
      L("generated.newConversationReadyDescribeTheAuthorizedTargetAndDesiredOutcome"),
    );
    setNotice(L("generated.createdANewBlankAgentConversation"));
    setActiveWorkspace("agent_chat");
  }

  function startAdjustedConversation(targets: string[], goal: string) {
    advanceSelectionGeneration();
    resetEngagementWorkspace();
    setBlankConversationIntentImmediately(true);
    setCurrentEngagementId("");
    setSelectedMissionId("");
    setSelectedConversationId("");
    setSelectedRuntimeSessionId("");
    setPreferredConversationSessionId("");
    setSelectedRuntimeTaskId("");
    setSelectedHostRunId("");
    setSelectedHostEvidenceSyncId("");
    setPendingSkillRefs([]);
    setEventCursor("");
    setEventFeedStatus({
      lastPollAt: "",
      lastNewEventCount: 0,
      totalEventCount: 0,
      hasMore: false,
      cursorFound: true,
      error: "",
    });
    setOperatorIntakePlan(null);
    setIntakeForm((current) => ({
      ...current,
      message: goal || current.message,
      explicitTargets: targets,
      engagementId: "",
    }));
    setOperatorIntakeNotice(L("cockpit.plan.adjustNotice"));
    setNotice(L("cockpit.plan.adjustNotice"));
    setActiveWorkspace("agent_chat");
  }

  async function selectConversation(conversation: AgentConversationSummary) {
    advanceSelectionGeneration();
    setBlankConversationIntentImmediately(false);
    setPendingSkillRefs([]);
    setSelectedMissionId(conversation.mission_id);
    setSelectedConversationId(conversation.conversation_id);
    setPreferredConversationSessionId(conversation.session_id);
    setCurrentEngagementId(conversation.engagement_id);
    setSelectedRuntimeSessionId(conversation.session_id);
    setSelectedRuntimeTaskId(conversation.root_task_id);
    setSelectedHostRunId(conversation.host_run_id || "");
    setActiveWorkspace("agent_chat");
    setNotice(
      conversation.is_branch
        ? L("generated.switchedToBranchConversation", { value1: conversation.title })
        : L("generated.switchedToConversation", { value1: conversation.title }),
    );
    void Promise.all([
      queryClient.invalidateQueries({
        queryKey: netsecQueryKeys.mission.detail(conversation.mission_id),
        exact: true,
        refetchType: "active",
      }),
      queryClient.invalidateQueries({
        queryKey: netsecQueryKeys.conversation.timeline(conversation.conversation_id),
        exact: true,
        refetchType: "active",
      }),
    ]).catch(() => undefined);
  }

  async function selectEngagementInPlace(engagementId: string) {
    advanceSelectionGeneration();
    setBlankConversationIntentImmediately(false);
    setCurrentEngagementId(engagementId);
    localState.setReportScope("engagement");
    // Selecting a project is a container-level switch: clear the previously
    // selected task so pages (reports, assets, host, deep-test) render the
    // project-level view instead of a stale ASM/Host mission.  The runtime
    // session/task/host-run ids must be cleared too: leaving them behind let
    // the engagement refresh infer a mission from a *previous* mission's
    // session and silently jump the page back to ASM/Host.
    setSelectedMissionId("");
    setSelectedConversationId("");
    setPreferredConversationSessionId("");
    setSelectedRuntimeSessionId("");
    setSelectedRuntimeTaskId("");
    setSelectedHostRunId("");
    setNotice(L("generated.activeEngagement") + ": " + engagementId);
    void refreshEngagement(engagementId).catch(() => undefined);
  }

  async function selectMissionInPlace(mission: Mission, conversationId = mission.primary_conversation_id) {
    advanceSelectionGeneration();
    setBlankConversationIntentImmediately(false);
    setPendingSkillRefs([]);
    localState.setReportScope("mission");
    setSelectedMissionId(mission.mission_id);
    setSelectedConversationId(conversationId);
    setPreferredConversationSessionId(conversationId);
    setCurrentEngagementId(mission.engagement_id);
    setNotice(L("generated.openedMission", { value1: mission.title }));
    void refreshMission(mission.mission_id, conversationId).catch(() => undefined);
  }

  async function selectMission(mission: Mission, conversationId = mission.primary_conversation_id) {
    advanceSelectionGeneration();
    setBlankConversationIntentImmediately(false);
    setPendingSkillRefs([]);
    localState.setReportScope("mission");
    setSelectedMissionId(mission.mission_id);
    setSelectedConversationId(conversationId);
    setPreferredConversationSessionId(conversationId);
    setCurrentEngagementId(mission.engagement_id);
    setActiveWorkspace("agent_chat");
    setNotice(L("generated.openedMission", { value1: mission.title }));
    void refreshMission(mission.mission_id, conversationId).catch(() => undefined);
  }

  async function decideActionRequest(
    actionRequest: ActionRequest,
    decision: ActionRequestDecision,
    reason = "",
    resumePayload: Record<string, unknown> = {},
  ) {
    if (actionRequest.gate_type !== "skill_publication" || decision === "cancel") {
      throw new Error(L("generated.humanReviewFailed"));
    }
    const skillName = String(actionRequest.resume_payload.skill_name || "").trim();
    if (!skillName) throw new Error(L("generated.humanReviewFailed"));
    const payload = (await api.reviewSkillDraft(skillName, {
      decision,
      actor_id: "operator",
      notes: reason || `Operator selected ${decision} in the Agent Cockpit.`,
    })) as ActionRequestDecisionResponse;

    // A decision has already been durably accepted by the control plane at
    // this point. Do not keep the Human Gate button in a loading state while
    // an unrelated, broad engagement refresh is waiting on slow telemetry or
    // context queries. Update the affected product projections immediately,
    // then let the normal query/event refresh path reconcile the complete run.
    applyActionRequestDecisionToCache(queryClient, payload.action_request);
    mergeConversationTimelineEvents(queryClient, {
      engagementId: actionRequest.engagement_id,
      missionId: actionRequest.mission_id,
      conversationId: actionRequest.conversation_id,
      events: [payload.decision_event, payload.execution_started_event].filter(
        (event): event is NonNullable<typeof event> => Boolean(event?.event_id),
      ),
    });
    scheduleActionRequestRevalidation(queryClient, actionRequest);

    setNotice(
      payload.execution_error
        ? L("generated.theDecisionWasRecordedButAgentResumeFailedRetryFromTheHuman", { value1: payload.execution_error })
        : decision === "approve"
          ? L("run.skillDraft.approved")
          : L("run.skillDraft.rejected"),
    );
    return payload;
  }

  async function openPreparedHostConversation(actionRequest: ActionRequest) {
    try {
      const conversations = (await api.engagementAgentConversations(
        actionRequest.engagement_id,
      )) as AgentConversationListResponse;
      const hostConversation = conversations.conversations
        .filter(
          (item) =>
            item.mission_type === "host_pentest" &&
            item.parent_mission_id === actionRequest.mission_id &&
            !item.archived,
        )
        .sort((left, right) => right.created_at.localeCompare(left.created_at))[0];
      if (!hostConversation) return;

      advanceSelectionGeneration();
      setSelectedMissionId(hostConversation.mission_id);
      setSelectedConversationId(hostConversation.conversation_id);
      setPreferredConversationSessionId(hostConversation.session_id);
      setSelectedRuntimeSessionId(hostConversation.session_id);
      setSelectedRuntimeTaskId(hostConversation.root_task_id);
      setSelectedHostRunId(hostConversation.host_run_id || "");
      setActiveWorkspace("agent_chat");
      await refreshMission(hostConversation.mission_id, hostConversation.conversation_id);
    } catch {
      // The approval is durable. A later event refresh or the Task Center can
      // still open the Host conversation if its catalog fetch is delayed.
    }
  }

  async function archiveConversation(conversation: AgentConversationSummary) {
    const payload = (await api.archiveConversation(
      conversation.conversation_id,
      "operator",
      "archive conversation from Web UI",
    )) as ConversationArchiveResponse;
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.conversations, exact: true }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.missions, exact: true }),
      queryClient.invalidateQueries({
        queryKey: netsecQueryKeys.engagement.conversations(conversation.engagement_id),
        exact: true,
      }),
      queryClient.invalidateQueries({
        queryKey: netsecQueryKeys.engagement.missions(conversation.engagement_id),
        exact: true,
      }),
    ]);
    if (payload.conversation_id === localState.selectedConversationId) {
      startNewConversation();
    }
    setNotice(L("generated.conversationArchivedTheEngagementMissionsAndAuditHistoryRemainAvailable"));
  }

  async function deleteConversation(conversation: AgentConversationSummary) {
    await api.deleteEngagement(conversation.engagement_id, "operator", "delete engagement from Web UI");
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.conversations, exact: true }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.missions, exact: true }),
      queryClient.invalidateQueries({
        queryKey: netsecQueryKeys.engagement.conversations(conversation.engagement_id),
        exact: true,
      }),
      queryClient.invalidateQueries({
        queryKey: netsecQueryKeys.engagement.missions(conversation.engagement_id),
        exact: true,
      }),
      queryClient.invalidateQueries({
        queryKey: netsecQueryKeys.engagement.runtime(conversation.engagement_id),
        exact: true,
      }),
    ]);
    if (localState.selectedConversationId === conversation.conversation_id) {
      await startNewConversation();
    }
    setNotice(L("generated.conversationDeleted"));
  }

  async function restoreConversation(conversation: AgentConversationSummary) {
    await api.restoreConversation(conversation.conversation_id, "operator", "restore conversation from Web UI");
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.conversations, exact: true }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.missions, exact: true }),
      queryClient.invalidateQueries({
        queryKey: netsecQueryKeys.engagement.conversations(conversation.engagement_id),
        exact: true,
      }),
      queryClient.invalidateQueries({
        queryKey: netsecQueryKeys.engagement.missions(conversation.engagement_id),
        exact: true,
      }),
    ]);
    setNotice(L("generated.conversationRestored"));
  }

  function saveApiBase() {
    const nextBase = persistApiBase(apiBaseDraft);
    setApiBaseState(nextBase);
    setNotice(
      nextBase
        ? L("generated.controlPlaneApiSetTo", { value1: nextBase })
        : L("generated.controlPlaneApiResetToSameOriginMode"),
    );
    void runAction(refreshGlobal, L("generated.refreshControlPlaneStatusFailed"));
  }

  async function afterMutation(message: string) {
    setNotice(message);
    if (currentEngagementId) {
      // The mutation response is already durable. Keep the button responsive
      // and reconcile the wider task projection without holding the action in
      // a loading state behind unrelated telemetry requests.
      void (async () => {
        await refreshEngagement(currentEngagementId, { silent: true });
        if (selectedHostRunId) {
          await loadHostRunRecovery(currentEngagementId, selectedHostRunId);
        }
      })().catch((error) => {
        setNotice(
          `${L("generated.refreshEngagementFailed")}: ${error instanceof Error ? error.message : String(error)}`,
        );
      });
      return;
    }
    await refreshGlobal();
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
    const streamId =
      typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `intake-${Date.now()}-${Math.random().toString(36).slice(2)}`;
    const payloadPromise = api.planOperatorIntake(
      buildOperatorIntakeRequest({
        form: intakeForm,
        responseLanguage,
        streamId,
      }),
    ) as Promise<OperatorIntakePlan>;
    void pollIntakePlanStream(streamId);
    const payload = await payloadPromise;
    stopPlanningStream();
    setOperatorIntakePlan(payload);
    setIntakeForm((current) => ({
      ...current,
      // The planner is the canonicalizer for target forms (URL trailing
      // slashes, redundant root domains, host:port normalization, etc.).
      // Reconcile the editable tags with its response so a successful
      // revalidation cannot remain permanently "dirty" and block commit.
      explicitTargets: payload.targets.map((target) => target.value),
    }));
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
      advanceSelectionGeneration();
      setBlankConversationIntentImmediately(false);
      setCurrentEngagementId(engagementId);
      const switchedNotice = t("cockpit.existingTaskSwitched", { engagementId });
      setOperatorIntakeNotice(switchedNotice);
      setNotice(switchedNotice);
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
        // The backend persists the Mission/Conversation root and starts the
        // authoritative graph; the embedded/external Agent Worker owns execution.
        run_initial_discovery: true,
        // Do not hold the composer open while the graph makes model/tool
        // calls. The queued lifecycle is shown in the conversation timeline.
        wait_for_graph: false,
        plan_id: operatorIntakePlan?.plan_id || null,
        skill_refs: pendingSkillRefs,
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
    cacheNewEngagement(
      payload.engagement,
      payload.flow_state.current_phase,
      payload.flow_state.ready_for_handoff,
      payload.flow_state.metrics,
    );
    advanceSelectionGeneration();
    setBlankConversationIntentImmediately(false);
    setCurrentEngagementId(payload.engagement.engagement_id);
    setSelectedMissionId(payload.mission_id);
    setSelectedConversationId(payload.conversation_id);
    setPreferredConversationSessionId(payload.conversation_id);
    setSelectedRuntimeSessionId(payload.conversation_id);
    if (payload.runtime_v3_task_id) {
      setSelectedRuntimeTaskId(payload.runtime_v3_task_id);
    }
    setPendingSkillRefs([]);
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
        ? t("cockpit.taskCreatedStartFailed", { error: payload.graph_start_error })
        : t("cockpit.taskCreatedStarted", {
            engagementId: payload.engagement.engagement_id,
            phase: intakeStartPhaseLabel(payload.plan.start_phase),
          }),
    );
    setNotice(
      payload.graph_start_error
        ? t("cockpit.taskSavedStartError", { engagementId: payload.engagement.engagement_id })
        : t("cockpit.taskCreatedHandedOff", { engagementId: payload.engagement.engagement_id }),
    );
    // Creation is complete once the control plane returns the authoritative
    // Engagement/Mission/Conversation identities above. Do not keep the
    // confirmation UI blocked while every read projection hydrates; the
    // event stream and bounded refresh coordinator converge them in order.
    void (async () => {
      await refreshGlobal();
      await refreshEngagement(payload.engagement.engagement_id, { silent: true });
      await refreshMission(payload.mission_id, payload.conversation_id);
      if (payload.runtime_v3_task_id) {
        setSelectedRuntimeTaskId(payload.runtime_v3_task_id);
      }
    })().catch(() => {
      // The durable task was created successfully. A later SSE event or the
      // explicit refresh action will retry projection hydration.
    });
    return payload;
  }

  async function createEngagement(customBody?: unknown) {
    const payload = (await api.createEngagement(
      customBody ?? {
        engagement_id: engagementForm.engagementId || undefined,
        root_domains: csv(engagementForm.rootDomains),
        cidrs: csv(engagementForm.cidrs),
        asns: csv(engagementForm.asns),
        risk_mode: engagementForm.riskMode,
      },
    )) as EngagementResponse;
    advanceSelectionGeneration();
    // The current-project selector must see the durable project before the
    // engagement id changes. Otherwise the lifecycle reconciler observes a
    // current id missing from its stale catalog and immediately restores the
    // previous project, which strands the Professional Mode composer on the
    // wrong authorization scope until a full reload.
    cacheNewEngagement(payload, "scope_confirmation", false);
    setBlankConversationIntentImmediately(false);
    setCurrentEngagementId(payload.engagement_id);
    setNotice(L("generated.createdEngagement", { value1: payload.engagement_id }));
    await refreshGlobal();
    await refreshEngagement(payload.engagement_id);
    return payload;
  }

  async function createDemoEngagement() {
    const payload = (await api.createEngagement({
      root_domains: ["example.test"],
      risk_mode: "safe_mode",
      demo_mode: true,
    })) as EngagementResponse;
    advanceSelectionGeneration();
    cacheNewEngagement(payload, "scope_confirmation", false);
    setBlankConversationIntentImmediately(false);
    setCurrentEngagementId(payload.engagement_id);
    setNotice(L("ui.demoProjectCreated"));
    await refreshGlobal();
    await refreshEngagement(payload.engagement_id);
  }

  async function selectExistingEngagement(engagementId: string) {
    if (!engagementId) {
      return;
    }
    const selected = engagements.find((engagement) => engagement.engagement_id === engagementId);
    advanceSelectionGeneration();
    setBlankConversationIntentImmediately(false);
    setCurrentEngagementId(engagementId);
    setSelectedMissionId("");
    setSelectedConversationId("");
    setPreferredConversationSessionId("");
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
    setRecoveryNotice(L("generated.loadingHostRunRecoveryState"));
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
    setNotice(L("generated.adjustedActiveQuotasFor", { value1: currentEngagementId }));
    await refreshEngagement(currentEngagementId);
  }

  function toggleAsset(assetId: string) {
    setSelectedAssetIds((current) =>
      current.includes(assetId) ? current.filter((item) => item !== assetId) : [...current, assetId],
    );
  }

  function selectAssets(assetIds: string[]) {
    setSelectedAssetIds(assetIds);
  }

  async function toggleSkill(skillName: string) {
    if (!currentEngagementId) {
      const nextSelection = pendingSkillRefs.includes(skillName)
        ? pendingSkillRefs.filter((item) => item !== skillName)
        : [...pendingSkillRefs, skillName];
      setPendingSkillRefs(nextSelection);
      setNotice(
        nextSelection.includes(skillName)
          ? L("skills.notice.staged", { name: skillName })
          : L("skills.notice.unstaged", { name: skillName }),
      );
      return;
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
    const resolvedSkillRefs = payload.skill_refs || nextSelection;
    if (missionId) {
      queryClient.setQueryData(netsecQueryKeys.mission.skillSelection(missionId, localState.selectedConversationId), {
        skill_refs: resolvedSkillRefs,
      });
      await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.mission.root(missionId) });
    } else {
      queryClient.setQueryData(netsecQueryKeys.engagement.skillSelection(currentEngagementId), {
        skill_refs: resolvedSkillRefs,
      });
    }
    await queryClient.invalidateQueries({ queryKey: netsecQueryKeys.engagement.root(currentEngagementId) });
    setNotice(
      nextSelection.includes(skillName)
        ? L("generated.loadedSkillIntoTheCurrentTest", { value1: skillName })
        : L("generated.removedSkillFromTheCurrentTest", { value1: skillName }),
    );
  }

  function refreshLocalizedDefaults() {
    setNotice(t("notice.ready"));
    localState.setKnowledgeNotice(t("notice.knowledge"));
    localState.setSkillNotice("");
    setHandoffPreview(t("notice.handoff"));
    localState.setAgentContextNotice(t("notice.guidance"));
    localState.setMemoryNotice(t("notice.memory"));
    setQuotaForm((current) => ({
      ...current,
      reason: [DEFAULT_QUOTA_REASON_ZH, DEFAULT_QUOTA_REASON_EN, ""].includes(current.reason)
        ? t("quota.reason")
        : current.reason,
    }));
    if (!operatorIntakePlan) {
      setOperatorIntakeNotice(t("notice.intake"));
    }
  }

  return {
    startNewConversation,
    startAdjustedConversation,
    selectConversation,
    selectMission,
    selectMissionInPlace,
    selectEngagementInPlace,
    decideActionRequest,
    archiveConversation,
    deleteConversation,
    restoreConversation,
    planningStream,
    saveApiBase,
    afterMutation,
    planOperatorIntake,
    commitOperatorIntake,
    createEngagement,
    createDemoEngagement,
    selectExistingEngagement,
    adjustEngagementQuotas,
    toggleAsset,
    selectAssets,
    toggleSkill,
    refreshLocalizedDefaults,
  };
}

function applyActionRequestDecisionToCache(queryClient: QueryClient, updated: ActionRequest) {
  const replace = (requests: ActionRequest[]) =>
    requests.map((request) => (request.action_request_id === updated.action_request_id ? updated : request));

  queryClient.setQueryData<ActionRequestListResponse>(
    netsecQueryKeys.conversation.actionRequests(updated.conversation_id),
    (current) => (current ? { ...current, action_requests: replace(current.action_requests) } : current),
  );
  queryClient.setQueryData<ConversationTimelineResponse>(
    netsecQueryKeys.conversation.timeline(updated.conversation_id),
    (current) => (current ? { ...current, action_requests: replace(current.action_requests) } : current),
  );
  queryClient.setQueryData<MissionDetailResponse>(
    netsecQueryKeys.mission.detail(updated.mission_id),
    (current) => (current ? { ...current, action_requests: replace(current.action_requests) } : current),
  );
}

function scheduleActionRequestRevalidation(queryClient: QueryClient, actionRequest: ActionRequest) {
  const targets = [
    netsecQueryKeys.conversation.actionRequests(actionRequest.conversation_id),
    netsecQueryKeys.conversation.timeline(actionRequest.conversation_id),
    netsecQueryKeys.mission.detail(actionRequest.mission_id),
    netsecQueryKeys.engagement.runtime(actionRequest.engagement_id),
    netsecQueryKeys.engagement.frameworkState(actionRequest.engagement_id),
    netsecQueryKeys.engagement.missions(actionRequest.engagement_id),
    netsecQueryKeys.engagement.conversations(actionRequest.engagement_id),
  ];
  queueMicrotask(() => {
    for (const queryKey of targets) {
      void queryClient.invalidateQueries({ queryKey, exact: true, refetchType: "active" });
    }
  });
}
