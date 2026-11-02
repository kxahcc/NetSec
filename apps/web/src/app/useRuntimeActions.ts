import type { Dispatch, SetStateAction } from "react";
import { useQueryClient, type QueryKey } from "@tanstack/react-query";

import { api } from "../api";
import { optionalInt, runtimeTaskSummary } from "../app-support";
import { mergeConversationTimelineEvents } from "../product/conversation-timeline-cache";
import { netsecQueryKeys } from "../product/query-keys";
import type {
  AgentRuntimeDispatchLoopResponse,
  AgentRuntimeDispatchResponse,
  AgentRuntimeLeaseSweepRequest,
  AgentRuntimeLeaseSweepResponse,
  AgentRuntimeMutationResponse,
  AgentRuntimePlanResponse,
  AgentRuntimeSchedulerTickResponse,
  AgentRuntimeSession,
  AgentRuntimeSessionCockpitResponse,
  AgentRuntimeSessionMutationResponse,
  AgentRuntimeSnapshot,
  AgentRuntimeTask,
  AgentRuntimeTaskCancelRequest,
  AgentRuntimeTaskClaimResponse,
  AgentRuntimeTaskExecutionEnvelopeResponse,
  AgentRuntimeTaskHeartbeatRequest,
  AgentRuntimeTaskLeaseRequest,
  AgentRuntimeTaskReleaseRequest,
  AgentRuntimeTaskRetryRequest,
  AgentRuntimeWorkerPoolStatusResponse,
  AgentRuntimeWorkerPoolTickResponse,
  AgentRuntimeWorkerPoolUpdateResponse,
  AgentRuntimeWorkerReportResponse,
  AgentToolLoopHistoryResponse,
  WorkerPoolServicePreflightSummary,
} from "../types";
import { compact } from "../ui-format";
import {
  buildRuntimeClaimRequest,
  buildRuntimeDispatchLoopRequest,
  buildRuntimeDispatchRequest,
  buildRuntimePlanRequest,
  buildRuntimeSchedulerTickRequest,
  buildRuntimeSessionControlRequest,
  buildRuntimeTaskCreateRequest,
  buildRuntimeTaskUpdateRequest,
  buildRuntimeWorkerPoolUpdateRequest,
  buildRuntimeWorkerReportRequest,
  buildWorkerPoolServicePreflightRequest,
  type RuntimeClaimForm,
  type RuntimeDispatchForm,
  type RuntimePlanForm,
  type RuntimeSchedulerForm,
  type RuntimeSessionForm,
  type RuntimeTaskDraftForm,
  type RuntimeTaskUpdateForm,
  type RuntimeWorkerPoolForm,
  type RuntimeWorkerReportForm,
  type WorkerPoolPreflightForm,
} from "./requestBuilders";
import {
  runtimeLeaseFormForFocus,
  runtimeTaskDraftForCurrentSelection,
  runtimeTaskDraftForFocus,
  runtimeTaskUpdateForFocus,
  type RuntimeLeaseEditorForm,
} from "./runtimeStateMappers";

type StateSetter<T> = Dispatch<SetStateAction<T>>;

export interface RuntimeWorkerPoolEditorForm extends RuntimeWorkerPoolForm {
  forceTick: boolean;
}

export interface UseRuntimeActionsInput {
  currentEngagementId: string;
  selectedAssetIds: string[];
  selectedHostRunId: string;
  selectedRuntimeTaskId: string;
  selectedConversationId: string;
  selectedRuntimeTask: AgentRuntimeTask | null;
  selectedRuntimeSessionId: string;
  selectedRuntimeSession: AgentRuntimeSession | null;
  selectedRuntimeSessionTaskId: string;
  flowCurrentPhase?: string | null;
  runtimeCurrentPhase?: string | null;
  runtimeTaskDraft: RuntimeTaskDraftForm;
  runtimeTaskUpdate: RuntimeTaskUpdateForm;
  runtimeLeaseForm: RuntimeLeaseEditorForm;
  runtimeWorkerReportForm: RuntimeWorkerReportForm;
  runtimePlanForm: RuntimePlanForm;
  runtimeClaimForm: RuntimeClaimForm;
  runtimeSchedulerForm: RuntimeSchedulerForm;
  runtimeDispatchForm: RuntimeDispatchForm;
  runtimeWorkerPoolForm: RuntimeWorkerPoolEditorForm;
  workerPoolPreflightForm: WorkerPoolPreflightForm;
  runtimeSessionForm: RuntimeSessionForm;
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  setNotice: (message: string) => void;
  setRuntimeNotice: (message: string) => void;
  setRecoveryNotice: (message: string) => void;
  setAgentRuntime: (snapshot: AgentRuntimeSnapshot | null) => void;
  setSelectedRuntimeTaskId: (taskId: string) => void;
  setSelectedConversationId: (conversationId: string) => void;
  setSelectedRuntimeSessionId: (sessionId: string) => void;
  setRuntimeTaskDraft: StateSetter<RuntimeTaskDraftForm>;
  setRuntimeTaskUpdate: StateSetter<RuntimeTaskUpdateForm>;
  setRuntimeLeaseForm: StateSetter<RuntimeLeaseEditorForm>;
  setRuntimeWorkerPool: (payload: AgentRuntimeWorkerPoolStatusResponse | null) => void;
  setLastRuntimeDispatch: (payload: AgentRuntimeDispatchResponse | null) => void;
  setLastRuntimeDispatchLoop: (payload: AgentRuntimeDispatchLoopResponse | null) => void;
  setLastRuntimeWorkerPoolTick: (payload: AgentRuntimeWorkerPoolTickResponse | null) => void;
  setWorkerPoolServicePreflight: (payload: WorkerPoolServicePreflightSummary | null) => void;
  setLastRuntimeTaskExecutionEnvelope: (payload: AgentRuntimeTaskExecutionEnvelopeResponse | null) => void;
  setLastRuntimeTaskToolLoop: (payload: AgentToolLoopHistoryResponse | null) => void;
  refreshEngagement: (
    engagementId?: string,
    options?: { silent?: boolean; includeEvents?: boolean },
  ) => Promise<void>;
}

export function useRuntimeActions({
  currentEngagementId,
  selectedAssetIds,
  selectedHostRunId,
  selectedRuntimeTaskId,
  selectedConversationId,
  selectedRuntimeTask,
  selectedRuntimeSessionId,
  selectedRuntimeSession,
  selectedRuntimeSessionTaskId,
  flowCurrentPhase,
  runtimeCurrentPhase,
  runtimeTaskDraft,
  runtimeTaskUpdate,
  runtimeLeaseForm,
  runtimeWorkerReportForm,
  runtimePlanForm,
  runtimeClaimForm,
  runtimeSchedulerForm,
  runtimeDispatchForm,
  runtimeWorkerPoolForm,
  workerPoolPreflightForm,
  runtimeSessionForm,
  L,
  setNotice,
  setRuntimeNotice,
  setRecoveryNotice,
  setAgentRuntime,
  setSelectedRuntimeTaskId,
  setSelectedConversationId,
  setSelectedRuntimeSessionId,
  setRuntimeTaskDraft,
  setRuntimeTaskUpdate,
  setRuntimeLeaseForm,
  setRuntimeWorkerPool,
  setLastRuntimeDispatch,
  setLastRuntimeDispatchLoop,
  setLastRuntimeWorkerPoolTick,
  setWorkerPoolServicePreflight,
  setLastRuntimeTaskExecutionEnvelope,
  setLastRuntimeTaskToolLoop,
  refreshEngagement,
}: UseRuntimeActionsInput) {
  const queryClient = useQueryClient();

  function requireEngagement() {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    return currentEngagementId;
  }

  function requireSelectedRuntimeTask(): AgentRuntimeTask {
    if (!selectedRuntimeTask) {
      throw new Error("Select a runtime task first.");
    }
    return selectedRuntimeTask;
  }

  function requireSelectedRuntimeSession() {
    if (!selectedRuntimeSession) {
      throw new Error("Select a runtime session first.");
    }
    return selectedRuntimeSession;
  }

  function focusRuntimeTask(task: AgentRuntimeTask) {
    setSelectedRuntimeTaskId(task.task_id);
    setRuntimeTaskDraft((current) => runtimeTaskDraftForFocus(task, current));
    setRuntimeTaskUpdate(runtimeTaskUpdateForFocus(task));
    setRuntimeLeaseForm((current) => runtimeLeaseFormForFocus(task, current));
    setRuntimeNotice(L("generated.selectedTask", { value1: compact(task.title || task.objective, 72) }));
  }

  function resetRuntimeTaskDraft() {
    setRuntimeTaskDraft(
      runtimeTaskDraftForCurrentSelection({
        selectedRuntimeTask,
        selectedAssetIds,
        selectedHostRunId,
      }),
    );
    setRuntimeNotice(L("generated.taskDraftResetFromTheCurrentSelection"));
  }

  async function materializeAgentRuntimePlan(engagementIdOverride = "") {
    const engagementId = engagementIdOverride || requireEngagement();
    const payload = (await api.materializeAgentRuntimePlan(
      engagementId,
      buildRuntimePlanRequest(runtimePlanForm),
    )) as AgentRuntimePlanResponse;
    setAgentRuntime(payload.snapshot ?? null);
    setRuntimeNotice(
      L("generated.materializedTaskSFromTheRuntimePlanSkipped", { value1: payload.created_task_ids.length, value2: payload.skipped_task_ids.length }),
    );
    if (payload.created_task_ids.length) {
      setSelectedRuntimeTaskId(payload.created_task_ids[0]);
    }
    setNotice(L("generated.agentRuntimeTasksAreReady"));
    await refreshEngagement(engagementId);
  }

  async function tickAgentRuntimeScheduler() {
    const engagementId = requireEngagement();
    const payload = (await api.tickAgentRuntimeScheduler(
      engagementId,
      buildRuntimeSchedulerTickRequest({
        form: runtimeSchedulerForm,
        selectedAssetIds,
        selectedHostRunId,
      }),
    )) as AgentRuntimeSchedulerTickResponse;
    setAgentRuntime(payload.snapshot ?? null);
    if (payload.assignments.length) {
      setSelectedRuntimeTaskId(payload.assignments[0].task_id);
    }
    setRuntimeNotice(
      L("generated.schedulerAssignedTaskSMaterialized", { value1: payload.assignments.length, value2: payload.materialized_task_ids.length }),
    );
    setNotice(L("generated.runtimeSchedulerAssignedTaskS", { value1: payload.assignments.length }));
    await refreshEngagement(engagementId);
  }

  async function dispatchAgentRuntimeTasks() {
    const engagementId = requireEngagement();
    const payload = (await api.dispatchAgentRuntimeTasks(
      engagementId,
      buildRuntimeDispatchRequest({
        form: runtimeDispatchForm,
        selectedAssetIds,
        selectedHostRunId,
      }),
    )) as AgentRuntimeDispatchResponse;
    setAgentRuntime(payload.snapshot);
    setLastRuntimeDispatch(payload);
    if (payload.task_results.length) {
      setSelectedRuntimeTaskId(payload.task_results[0].task_id);
    }
    const maintenanceWorkerKindsRequired = payload.decision.stop_reason_hint === "maintenance_worker_kinds_required";
    setRuntimeNotice(
      maintenanceWorkerKindsRequired
        ? L("generated.noMaintenanceWorkerWasSelectedSoDiagnosticsDidNotExecuteNormalTask")
        : L("generated.maintenanceDispatchCompletedClaimedTaskS", { value1: payload.executed_task_ids.length, value2: payload.claimed_task_ids.length }),
    );
    setNotice(
      maintenanceWorkerKindsRequired
        ? L("generated.noMaintenanceWorkerSelectedDiagnosticsDidNotRun")
        : L("generated.maintenanceDispatchCompletedTaskS", { value1: payload.executed_task_ids.length }),
    );
    await refreshEngagement(engagementId);
  }

  async function dispatchAgentRuntimeLoop() {
    const engagementId = requireEngagement();
    const payload = (await api.dispatchAgentRuntimeLoop(
      engagementId,
      buildRuntimeDispatchLoopRequest({
        form: runtimeDispatchForm,
        dispatch: buildRuntimeDispatchRequest({
          form: runtimeDispatchForm,
          selectedAssetIds,
          selectedHostRunId,
        }),
      }),
    )) as AgentRuntimeDispatchLoopResponse;
    setAgentRuntime(payload.snapshot);
    setLastRuntimeDispatchLoop(payload);
    const firstResult = payload.dispatches.find((dispatch) => dispatch.task_results.length)?.task_results[0];
    if (firstResult) {
      setSelectedRuntimeTaskId(firstResult.task_id);
    }
    setRuntimeNotice(
      L("generated.maintenanceLoopStoppedAtRoundsExecutedTaskS", { value1: payload.stop_reason, value2: payload.dispatches.length, value3: String(payload.metrics.executed_task_count || 0) }),
    );
    setNotice(L("generated.maintenanceLoopStoppedAt", { value1: payload.stop_reason }));
    await refreshEngagement(engagementId);
  }

  async function updateRuntimeWorkerPool() {
    const engagementId = requireEngagement();
    const payload = (await api.updateAgentRuntimeWorkerPool(
      engagementId,
      buildRuntimeWorkerPoolUpdateRequest({
        form: runtimeWorkerPoolForm,
        dispatchForm: runtimeDispatchForm,
        dispatch: buildRuntimeDispatchRequest({
          form: runtimeDispatchForm,
          selectedAssetIds,
          selectedHostRunId,
        }),
      }),
    )) as AgentRuntimeWorkerPoolUpdateResponse;
    setRuntimeWorkerPool(payload);
    setAgentRuntime(payload.snapshot ?? null);
    setRuntimeNotice(L("generated.advancedMaintenancePolicySavedAs", { value1: payload.desired_state }));
    setNotice(L("generated.advancedMaintenanceExecutionIs", { value1: payload.desired_state }));
    await refreshEngagement(engagementId);
  }

  async function tickRuntimeWorkerPool() {
    const engagementId = requireEngagement();
    const payload = (await api.tickAgentRuntimeWorkerPool(engagementId, {
      actor_id: "worker_pool",
      force: runtimeWorkerPoolForm.forceTick,
      sweep_expired_leases: runtimeWorkerPoolForm.autoReapExpiredLeases,
      reason: runtimeWorkerPoolForm.forceTick ? "forced manual maintenance dispatch tick" : "manual maintenance dispatch tick",
    })) as AgentRuntimeWorkerPoolTickResponse;
    setLastRuntimeWorkerPoolTick(payload);
    setRuntimeWorkerPool(payload.status);
    setAgentRuntime(payload.status.snapshot ?? null);
    if (payload.loop) {
      setLastRuntimeDispatchLoop(payload.loop);
    }
    setRuntimeNotice(
      payload.executed
        ? L("generated.advancedMaintenanceExecutionAdvancedAndStoppedAtReapedExpiredTaskS", { value1: payload.loop?.stop_reason || "completed", value2: payload.expired_task_ids.length })
        : L("generated.advancedMaintenanceExecutionSkipped", { value1: payload.skipped_reason }),
    );
    setNotice(payload.executed ? L("generated.advancedMaintenanceExecutionAdvanced") : L("generated.advancedMaintenanceExecutionSkipped", { value1: payload.skipped_reason }));
    await refreshEngagement(engagementId);
  }

  async function runWorkerPoolServicePreflight() {
    const engagementId = requireEngagement();
    const payload = (await api.workerPoolServicePreflight(
      engagementId,
      buildWorkerPoolServicePreflightRequest(workerPoolPreflightForm),
    )) as WorkerPoolServicePreflightSummary;
    setWorkerPoolServicePreflight(payload);
    setRuntimeNotice(
      L("generated.maintenanceServicePreflightIsServiceStartMaintenance", { value1: payload.overall_status, value2: String(payload.ready_for_service_start), value3: String(payload.ready_for_background_execution) }),
    );
    setNotice(L("generated.maintenanceServicePreflight", { value1: payload.overall_status }));
  }

  async function claimNextAgentRuntimeTask() {
    const engagementId = requireEngagement();
    const payload = (await api.claimNextAgentRuntimeTask(
      engagementId,
      buildRuntimeClaimRequest({
        form: runtimeClaimForm,
        selectedAssetIds,
        selectedHostRunId,
      }),
    )) as AgentRuntimeTaskClaimResponse;
    setAgentRuntime(payload.snapshot);
    if (payload.claimed && payload.task) {
      setSelectedRuntimeTaskId(payload.task.task_id);
      setRuntimeNotice(L("generated.claimedABackgroundTaskFor", { value1: payload.task.agent_role }));
      setNotice(L("generated.backgroundTaskClaimed"));
    } else {
      setRuntimeNotice(L("generated.noTaskClaimedSkipped", { value1: payload.reason, value2: payload.skipped_task_ids.length }));
      setNotice(L("generated.noMatchingRuntimeTaskWasReadyToClaim"));
    }
    await refreshEngagement(engagementId);
  }

  async function createAgentRuntimeTask() {
    const engagementId = requireEngagement();
    const payload = (await api.createAgentRuntimeTask(
      engagementId,
      buildRuntimeTaskCreateRequest({
        draft: runtimeTaskDraft,
        currentPhase: flowCurrentPhase || runtimeCurrentPhase || null,
        selectedAssetIds,
        selectedHostRunId,
        selectedRuntimeTask,
      }),
    )) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    setRuntimeTaskUpdate({
      status: payload.task.status,
      summary: runtimeTaskSummary(payload.task),
      nextAction: payload.task.next_action,
      blockers: payload.task.blockers.join(", "),
      evidenceRefs: payload.task.evidence_refs.join(", "),
      contextFingerprint: payload.task.context_fingerprint,
    });
    setRuntimeNotice(L("generated.createdTask", { value1: payload.task.agent_role, value2: compact(payload.task.title || payload.task.objective, 72) }));
    setNotice(L("generated.agentTaskCreated"));
    await refreshEngagement(engagementId);
  }

  async function updateAgentRuntimeTask(taskId = selectedRuntimeTaskId, statusOverride?: string | null) {
    const engagementId = requireEngagement();
    if (!taskId) {
      throw new Error("Select a runtime task first.");
    }
    const payload = (await api.updateAgentRuntimeTask(
      engagementId,
      taskId,
      buildRuntimeTaskUpdateRequest({
        form: runtimeTaskUpdate,
        statusOverride,
      }),
    )) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    setRuntimeTaskUpdate({
      status: payload.task.status,
      summary: runtimeTaskSummary(payload.task),
      nextAction: payload.task.next_action,
      blockers: payload.task.blockers.join(", "),
      evidenceRefs: payload.task.evidence_refs.join(", "),
      contextFingerprint: payload.task.context_fingerprint,
    });
    setRuntimeNotice(L("generated.taskStatusUpdatedTo", { value1: payload.task.status }));
    setNotice(L("generated.taskUpdated"));
    await refreshEngagement(engagementId);
  }

  async function updateSelectedRuntimeTaskStatus(status: string) {
    await updateAgentRuntimeTask(selectedRuntimeTaskId, status);
  }

  async function leaseSelectedRuntimeTask() {
    const engagementId = requireEngagement();
    const task = requireSelectedRuntimeTask();
    const body: AgentRuntimeTaskLeaseRequest = {
      holder_id: runtimeLeaseForm.holderId.trim() || "operator",
      worker_id: runtimeLeaseForm.workerId.trim() || task.worker_kind,
      ttl_seconds: optionalInt(runtimeLeaseForm.ttlSeconds) ?? 1800,
      actor_id: "operator",
      note: runtimeLeaseForm.note.trim(),
    };
    const payload = (await api.leaseAgentRuntimeTask(engagementId, task.task_id, body)) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    setRuntimeNotice(L("generated.runtimeTaskLeaseAcquired"));
    setNotice(L("generated.runtimeTaskLeaseAcquired"));
    await refreshEngagement(engagementId);
  }

  async function heartbeatSelectedRuntimeTask() {
    const engagementId = requireEngagement();
    const task = requireSelectedRuntimeTask();
    if (!task.lease?.lease_id) {
      throw new Error("Selected task has no active lease.");
    }
    const body: AgentRuntimeTaskHeartbeatRequest = {
      lease_id: task.lease.lease_id,
      holder_id: runtimeLeaseForm.holderId.trim() || task.lease.holder_id,
      ttl_seconds: optionalInt(runtimeLeaseForm.ttlSeconds) ?? 1800,
      actor_id: "operator",
      message: runtimeLeaseForm.heartbeatMessage.trim(),
    };
    const payload = (await api.heartbeatAgentRuntimeTask(engagementId, task.task_id, body)) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setRuntimeNotice(L("generated.runtimeTaskHeartbeatAccepted"));
    setNotice(L("generated.runtimeTaskHeartbeatRecorded"));
    await refreshEngagement(engagementId);
  }

  async function releaseSelectedRuntimeTask() {
    const engagementId = requireEngagement();
    const task = requireSelectedRuntimeTask();
    const body: AgentRuntimeTaskReleaseRequest = {
      lease_id: task.lease?.lease_id || "",
      status: runtimeLeaseForm.releaseStatus,
      actor_id: "operator",
      reason: runtimeLeaseForm.releaseReason.trim(),
      metadata: { released_from_web: true },
    };
    const payload = (await api.releaseAgentRuntimeTask(engagementId, task.task_id, body)) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setRuntimeNotice(L("generated.runtimeTaskLeaseReleasedAs", { value1: payload.task.status }));
    setNotice(L("generated.runtimeTaskLeaseReleased"));
    await refreshEngagement(engagementId);
  }

  async function cancelSelectedRuntimeTask() {
    const engagementId = requireEngagement();
    const task = requireSelectedRuntimeTask();
    const body: AgentRuntimeTaskCancelRequest = {
      actor_id: "operator",
      reason:
        runtimeLeaseForm.releaseReason.trim() ||
        runtimeLeaseForm.branchReason.trim() ||
        "operator cancelled runtime task from Web console",
      metadata: { cancelled_from_web: true },
    };
    const payload = (await api.cancelAgentRuntimeTask(engagementId, task.task_id, body)) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    setRuntimeNotice(L("generated.taskCancelledAndAnyActiveRuntimeLeaseReleased"));
    setNotice(L("generated.runtimeTaskCancelled"));
    await refreshEngagement(engagementId);
  }

  async function reportSelectedRuntimeWorkerResult() {
    const engagementId = requireEngagement();
    const task = requireSelectedRuntimeTask();
    const payload = (await api.reportAgentRuntimeWorkerResult(
      engagementId,
      task.task_id,
      buildRuntimeWorkerReportRequest({
        task,
        leaseForm: runtimeLeaseForm,
        reportForm: runtimeWorkerReportForm,
      }),
    )) as AgentRuntimeWorkerReportResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    setRuntimeNotice(L("generated.executionResultSavedTaskIs", { value1: payload.task.status }));
    setNotice(L("generated.runtimeWorkerReportSaved"));
    await refreshEngagement(engagementId);
  }

  async function branchSelectedRuntimeTask() {
    const engagementId = requireEngagement();
    const task = requireSelectedRuntimeTask();
    const body: AgentRuntimeTaskRetryRequest = {
      branch_mode: runtimeLeaseForm.branchMode as AgentRuntimeTaskRetryRequest["branch_mode"],
      status: "ready",
      title: runtimeLeaseForm.branchTitle.trim(),
      reason: runtimeLeaseForm.branchReason.trim() || runtimeLeaseForm.releaseReason.trim(),
      actor_id: "operator",
      metadata: { created_from_web: true },
    };
    const payload = (await api.retryAgentRuntimeTask(engagementId, task.task_id, body)) as AgentRuntimeMutationResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    setSelectedRuntimeSessionId(payload.task.session_id);
    focusRuntimeTask(payload.task);
    setRuntimeNotice(L("generated.createdBranchTask", { value1: body.branch_mode || "retry" }));
    setNotice(L("generated.runtimeBranchTaskCreated"));
    await refreshEngagement(engagementId);
  }

  async function controlSelectedRuntimeSession(
    action: "pause" | "continue" | "fork",
    sourceTaskIdOverride = "",
    operatorMessage = "",
    sessionIdOverride = "",
  ) {
    const engagementId = requireEngagement();
    // A caller that knows which session it means (a mission card pauses *its* session, not
    // whichever one happens to be selected) passes the id; the rest keep the old behaviour.
    const session = sessionIdOverride
      ? { ...requireSelectedRuntimeSession(), session_id: sessionIdOverride }
      : requireSelectedRuntimeSession();
    const body = buildRuntimeSessionControlRequest({
      action,
      sourceTaskIdOverride,
      operatorMessage,
      form: runtimeSessionForm,
      selectedRuntimeTask,
      selectedRuntimeSession,
    });
    const payload = (await (
      action === "pause"
        ? api.pauseAgentRuntimeSession(engagementId, session.session_id, body)
        : action === "continue"
          ? api.continueAgentRuntimeSession(engagementId, session.session_id, body)
          : api.forkConversation(selectedConversationId || session.conversation_id || session.session_id, body)
    )) as AgentRuntimeSessionMutationResponse;
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeSessionId(payload.session.session_id);
    setSelectedConversationId(payload.session.conversation_id || payload.session.session_id);
    const continuedTaskId = action === "continue"
      ? payload.affected_task_ids.at(-1) || payload.session.root_task_id
      : payload.session.root_task_id;
    setSelectedRuntimeTaskId(continuedTaskId);
    if (payload.worker_pool_status) {
      setRuntimeWorkerPool(payload.worker_pool_status);
    }
    const actionLabel = action === "pause" ? L("generated.paused") : action === "continue" ? L("generated.continued") : L("generated.forked");
    setRuntimeNotice(L("generated.sessionAffectedTaskS", { value1: actionLabel, value2: payload.affected_task_ids.length }));
    setNotice(L("generated.runtimeSessionCompleted", { value1: actionLabel, value2: action }));
    const conversationId = payload.session.conversation_id || payload.session.session_id;
    mergeConversationTimelineEvents(queryClient, {
      engagementId,
      missionId: payload.session.mission_id,
      conversationId,
      events: payload.events,
    });
    const projectionKeys: QueryKey[] = [
      netsecQueryKeys.global.engagements,
      netsecQueryKeys.global.missions,
      netsecQueryKeys.global.conversations,
      netsecQueryKeys.engagement.missions(engagementId),
      netsecQueryKeys.engagement.conversations(engagementId),
      netsecQueryKeys.conversation.root(conversationId),
    ];
    if (selectedConversationId && selectedConversationId !== conversationId) {
      projectionKeys.push(netsecQueryKeys.conversation.root(selectedConversationId));
    }
    if (payload.session.mission_id) {
      projectionKeys.push(netsecQueryKeys.mission.root(payload.session.mission_id));
    }
    const cockpitKey = netsecQueryKeys.engagement.runtimeSessionCockpit(
      engagementId,
      payload.session.session_id,
      payload.session.root_task_id,
    );
    // The session mutation above is authoritative and already returned the
    // updated snapshot. Projection hydration must not keep the composer
    // blocked after the Agent accepted the operator message; SSE and Query
    // invalidation converge these read models in the background.
    void (api.agentRuntimeSessionCockpit(
      engagementId,
      payload.session.session_id,
      payload.session.root_task_id,
    ) as Promise<AgentRuntimeSessionCockpitResponse>)
      .then((refreshedCockpit) => queryClient.setQueryData(cockpitKey, refreshedCockpit))
      .catch(() => queryClient.removeQueries({ queryKey: cockpitKey, exact: true }));
    projectionKeys.forEach((queryKey) => {
      void queryClient.invalidateQueries({ queryKey, refetchType: "active" });
    });
    setSelectedRuntimeSessionId(payload.session.session_id);
    setSelectedConversationId(payload.session.conversation_id || payload.session.session_id);
    setSelectedRuntimeTaskId(continuedTaskId);
    if (action === "fork") {
      setRuntimeNotice(
        L("generated.createdANewBranchTheOriginalRemainsInTheSidebarAndThe"),
      );
      setNotice(L("generated.newBranchCreatedAndSelected"));
    }
  }

  async function reapExpiredRuntimeLeases() {
    const engagementId = requireEngagement();
    const body: AgentRuntimeLeaseSweepRequest = {
      actor_id: "operator",
      reason: runtimeLeaseForm.reapReason.trim() || "lease expired without heartbeat",
    };
    const payload = (await api.reapExpiredAgentRuntimeLeases(engagementId, body)) as AgentRuntimeLeaseSweepResponse;
    setAgentRuntime(payload.snapshot);
    setRuntimeNotice(L("generated.reapedExpiredRuntimeLeaseS", { value1: payload.expired_task_ids.length }));
    setNotice(L("generated.expiredRuntimeLeasesReaped"));
    await refreshEngagement(engagementId);
  }

  async function loadRuntimeTaskExecutionEnvelope(taskId: string) {
    const engagementId = requireEngagement();
    const [payload, toolLoop] = (await Promise.all([
      api.agentRuntimeTaskExecutionEnvelope(engagementId, taskId, "web_console"),
      api.agentRuntimeTaskToolLoop(engagementId, taskId, 50),
    ])) as [AgentRuntimeTaskExecutionEnvelopeResponse, AgentToolLoopHistoryResponse];
    setLastRuntimeTaskExecutionEnvelope(payload);
    setLastRuntimeTaskToolLoop(toolLoop);
    setRecoveryNotice(
      L("generated.loadedTaskExecutionSummaryToolObservationSAvailable", { value1: toolLoop.turns.length }),
    );
  }

  async function loadSelectedRuntimeSessionCockpit(sessionId = selectedRuntimeSessionId, taskId = selectedRuntimeSessionTaskId) {
    const engagementId = requireEngagement();
    if (!sessionId) {
      throw new Error("Select a runtime session first.");
    }
    const safeTaskId = taskId.endsWith(":0") ? "" : taskId;
    const payload = (await api.agentRuntimeSessionCockpit(engagementId, sessionId, safeTaskId)) as AgentRuntimeSessionCockpitResponse;
    queryClient.setQueryData(
      netsecQueryKeys.engagement.runtimeSessionCockpit(
        engagementId,
        payload.session.session_id,
        payload.focus_task.task.task_id,
      ),
      payload,
    );
    setSelectedRuntimeSessionId(payload.session.session_id);
    setSelectedRuntimeTaskId(payload.focus_task.task.task_id);
    setRuntimeNotice(
      L("generated.loadedTaskSessionCurrentFocus", { value1: payload.focus_task.task.title || L("ui.mainTask"), value2: payload.focus_task.task.title || L("ui.mainTask") }),
    );
  }

  return {
    focusRuntimeTask,
    resetRuntimeTaskDraft,
    materializeAgentRuntimePlan,
    tickAgentRuntimeScheduler,
    dispatchAgentRuntimeTasks,
    dispatchAgentRuntimeLoop,
    updateRuntimeWorkerPool,
    tickRuntimeWorkerPool,
    runWorkerPoolServicePreflight,
    claimNextAgentRuntimeTask,
    createAgentRuntimeTask,
    updateAgentRuntimeTask,
    updateSelectedRuntimeTaskStatus,
    leaseSelectedRuntimeTask,
    heartbeatSelectedRuntimeTask,
    releaseSelectedRuntimeTask,
    cancelSelectedRuntimeTask,
    reportSelectedRuntimeWorkerResult,
    branchSelectedRuntimeTask,
    controlSelectedRuntimeSession,
    reapExpiredRuntimeLeases,
    loadRuntimeTaskExecutionEnvelope,
    loadSelectedRuntimeSessionCockpit,
  };
}
