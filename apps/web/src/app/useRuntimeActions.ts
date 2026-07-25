import type { Dispatch, SetStateAction } from "react";

import { api } from "../api";
import { optionalInt, runtimeTaskSummary } from "../app-support";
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
  L: (zh: string, en: string) => string;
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
  setRuntimeSessionCockpit: (payload: AgentRuntimeSessionCockpitResponse | null) => void;
  setLastRuntimeTaskExecutionEnvelope: (payload: AgentRuntimeTaskExecutionEnvelopeResponse | null) => void;
  setLastRuntimeTaskToolLoop: (payload: AgentToolLoopHistoryResponse | null) => void;
  refreshEngagement: (
    engagementId?: string,
    options?: { silent?: boolean; includeEvents?: boolean },
  ) => Promise<void>;
  refreshMission: (missionId?: string, conversationId?: string) => Promise<void>;
  refreshGlobal: (options?: { attemptApiFallback?: boolean }) => Promise<void>;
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
  setRuntimeSessionCockpit,
  setLastRuntimeTaskExecutionEnvelope,
  setLastRuntimeTaskToolLoop,
  refreshEngagement,
  refreshMission,
  refreshGlobal,
}: UseRuntimeActionsInput) {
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
    setRuntimeNotice(L(`已选择任务：${compact(task.title || task.objective, 72)}。`, `Selected task: ${compact(task.title || task.objective, 72)}.`));
  }

  function resetRuntimeTaskDraft() {
    setRuntimeTaskDraft(
      runtimeTaskDraftForCurrentSelection({
        selectedRuntimeTask,
        selectedAssetIds,
        selectedHostRunId,
      }),
    );
    setRuntimeNotice(L("任务草稿已根据当前选择重置。", "Task draft reset from the current selection."));
  }

  async function materializeAgentRuntimePlan(engagementIdOverride = "") {
    const engagementId = engagementIdOverride || requireEngagement();
    const payload = (await api.materializeAgentRuntimePlan(
      engagementId,
      buildRuntimePlanRequest(runtimePlanForm),
    )) as AgentRuntimePlanResponse;
    setAgentRuntime(payload.snapshot);
    setRuntimeNotice(
      L(
        `已从运行计划生成 ${payload.created_task_ids.length} 个任务，跳过 ${payload.skipped_task_ids.length} 个。`,
        `Materialized ${payload.created_task_ids.length} task(s) from the runtime plan; skipped ${payload.skipped_task_ids.length}.`,
      ),
    );
    if (payload.created_task_ids.length) {
      setSelectedRuntimeTaskId(payload.created_task_ids[0]);
    }
    setNotice(L("已准备 Agent 运行任务。", "Agent runtime tasks are ready."));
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
    setAgentRuntime(payload.snapshot);
    if (payload.assignments.length) {
      setSelectedRuntimeTaskId(payload.assignments[0].task_id);
    }
    setRuntimeNotice(
      L(
        `调度器分配 ${payload.assignments.length} 个任务，并生成 ${payload.materialized_task_ids.length} 个新任务。`,
        `Scheduler assigned ${payload.assignments.length} task(s), materialized ${payload.materialized_task_ids.length}.`,
      ),
    );
    setNotice(L(`调度器已分配 ${payload.assignments.length} 个任务。`, `Runtime scheduler assigned ${payload.assignments.length} task(s).`));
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
    setRuntimeNotice(
      L(
        `后台执行完成 ${payload.executed_task_ids.length}/${payload.claimed_task_ids.length} 个已领取任务。`,
        `Background execution completed ${payload.executed_task_ids.length}/${payload.claimed_task_ids.length} claimed task(s).`,
      ),
    );
    setNotice(L(`后台执行已完成 ${payload.executed_task_ids.length} 个任务。`, `Background execution completed ${payload.executed_task_ids.length} task(s).`));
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
      L(
        `自动推进在 ${payload.stop_reason} 停止；共 ${payload.dispatches.length} 轮，执行 ${String(payload.metrics.executed_task_count || 0)} 个任务。`,
        `Auto loop stopped at ${payload.stop_reason}; rounds ${payload.dispatches.length}, executed ${String(payload.metrics.executed_task_count || 0)} task(s).`,
      ),
    );
    setNotice(L(`自动推进已在 ${payload.stop_reason} 停止。`, `Runtime loop stopped at ${payload.stop_reason}.`));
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
    setAgentRuntime(payload.snapshot);
    setRuntimeNotice(L(`后台执行策略已保存为 ${payload.desired_state}。`, `Background execution policy saved as ${payload.desired_state}.`));
    setNotice(L(`后台执行当前为 ${payload.desired_state}。`, `Background execution is ${payload.desired_state}.`));
    await refreshEngagement(engagementId);
  }

  async function tickRuntimeWorkerPool() {
    const engagementId = requireEngagement();
    const payload = (await api.tickAgentRuntimeWorkerPool(engagementId, {
      actor_id: "worker_pool",
      force: runtimeWorkerPoolForm.forceTick,
      sweep_expired_leases: runtimeWorkerPoolForm.autoReapExpiredLeases,
      reason: runtimeWorkerPoolForm.forceTick ? "forced manual background execution tick" : "manual background execution tick",
    })) as AgentRuntimeWorkerPoolTickResponse;
    setLastRuntimeWorkerPoolTick(payload);
    setRuntimeWorkerPool(payload.status);
    setAgentRuntime(payload.status.snapshot);
    if (payload.loop) {
      setLastRuntimeDispatchLoop(payload.loop);
    }
    setRuntimeNotice(
      payload.executed
        ? L(
            `后台执行已推进，并在 ${payload.loop?.stop_reason || "completed"} 停止；恢复 ${payload.expired_task_ids.length} 个过期任务。`,
            `Background execution advanced and stopped at ${payload.loop?.stop_reason || "completed"}; reaped ${payload.expired_task_ids.length} expired task(s).`,
          )
        : L(`后台执行跳过：${payload.skipped_reason}。`, `Background execution skipped: ${payload.skipped_reason}.`),
    );
    setNotice(payload.executed ? L("后台执行已推进。", "Background execution advanced.") : L(`后台执行跳过：${payload.skipped_reason}。`, `Background execution skipped: ${payload.skipped_reason}.`));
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
      L(
        `后台服务预检：${payload.overall_status}；服务启动 ${String(payload.ready_for_service_start)}，后台执行 ${String(payload.ready_for_background_execution)}。`,
        `Background service preflight is ${payload.overall_status}; service start=${String(payload.ready_for_service_start)}, background=${String(payload.ready_for_background_execution)}.`,
      ),
    );
    setNotice(L(`后台服务预检：${payload.overall_status}。`, `Background service preflight: ${payload.overall_status}.`));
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
      setRuntimeNotice(L(`已领取一个后台任务，执行角色：${payload.task.agent_role}。`, `Claimed a background task for ${payload.task.agent_role}.`));
      setNotice(L("已领取后台任务。", "Background task claimed."));
    } else {
      setRuntimeNotice(L(`暂无可领取任务：${payload.reason}；跳过 ${payload.skipped_task_ids.length} 个。`, `No task claimed: ${payload.reason}; skipped ${payload.skipped_task_ids.length}.`));
      setNotice(L("暂无可领取的后台任务。", "No matching runtime task was ready to claim."));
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
    setRuntimeNotice(L(`已创建 ${payload.task.agent_role} 任务：${compact(payload.task.title || payload.task.objective, 72)}。`, `Created ${payload.task.agent_role} task: ${compact(payload.task.title || payload.task.objective, 72)}.`));
    setNotice(L("已创建 Agent 任务。", "Agent task created."));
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
    setRuntimeNotice(L(`任务状态已更新为 ${payload.task.status}。`, `Task status updated to ${payload.task.status}.`));
    setNotice(L("任务状态已更新。", "Task updated."));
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
    setRuntimeNotice(L("后台执行权已获取。", "Background execution lease acquired."));
    setNotice(L("后台执行权已获取。", "Runtime task lease acquired."));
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
    setRuntimeNotice(L("后台执行心跳已记录。", "Background execution heartbeat accepted."));
    setNotice(L("后台执行心跳已记录。", "Runtime task heartbeat recorded."));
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
    setRuntimeNotice(L(`后台执行已释放，任务状态为 ${payload.task.status}。`, `Background execution released as ${payload.task.status}.`));
    setNotice(L("后台执行权已释放。", "Runtime task lease released."));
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
    setRuntimeNotice(L("任务已取消，并释放正在进行的后台执行。", "Task cancelled and any active background execution released."));
    setNotice(L("任务已取消。", "Runtime task cancelled."));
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
    setRuntimeNotice(L(`执行结果已保存，任务状态为 ${payload.task.status}。`, `Execution result saved; task is ${payload.task.status}.`));
    setNotice(L("执行结果已保存。", "Runtime worker report saved."));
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
    setRuntimeNotice(L(`已创建 ${body.branch_mode} 分支任务。`, `Created ${body.branch_mode} branch task.`));
    setNotice(L("已创建分支任务。", "Runtime branch task created."));
    await refreshEngagement(engagementId);
  }

  async function controlSelectedRuntimeSession(
    action: "pause" | "continue" | "fork",
    sourceTaskIdOverride = "",
    operatorMessage = "",
  ) {
    const engagementId = requireEngagement();
    const session = requireSelectedRuntimeSession();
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
    setSelectedRuntimeTaskId(payload.session.root_task_id);
    if (payload.worker_pool_status) {
      setRuntimeWorkerPool(payload.worker_pool_status);
    }
    const actionLabel = action === "pause" ? L("暂停", "paused") : action === "continue" ? L("继续", "continued") : L("分叉", "forked");
    setRuntimeNotice(L(`会话已${actionLabel}；影响 ${payload.affected_task_ids.length} 个任务。`, `Session ${actionLabel}; affected ${payload.affected_task_ids.length} task(s).`));
    setNotice(L(`会话已${actionLabel}。`, `Runtime session ${action} completed.`));
    await refreshEngagement(engagementId);
    await refreshGlobal();
    await refreshMission(
      payload.session.mission_id,
      payload.session.conversation_id || payload.session.session_id,
    );
    try {
      const refreshedCockpit = (await api.agentRuntimeSessionCockpit(
        engagementId,
        payload.session.session_id,
        payload.session.root_task_id,
      )) as AgentRuntimeSessionCockpitResponse;
      setRuntimeSessionCockpit(refreshedCockpit);
      setAgentRuntime(refreshedCockpit.snapshot);
    } catch {
      // Session control has already succeeded. Discard the stale cockpit so
      // product controls fall back to the returned session state until the
      // next background refresh instead of reporting a false action failure.
      setRuntimeSessionCockpit(null);
    }
    setSelectedRuntimeSessionId(payload.session.session_id);
    setSelectedConversationId(payload.session.conversation_id || payload.session.session_id);
    setSelectedRuntimeTaskId(payload.session.root_task_id);
    if (action === "fork") {
      setRuntimeNotice(
        L(
          "已创建新分支；原会话仍保留在左侧会话列表中，当前已切换到新分支。",
          "Created a new branch. The original remains in the sidebar and the new branch is now selected.",
        ),
      );
      setNotice(L("新分支已创建并选中。", "New branch created and selected."));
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
    setRuntimeNotice(L(`已清理 ${payload.expired_task_ids.length} 个过期后台执行。`, `Reaped ${payload.expired_task_ids.length} expired background execution lease(s).`));
    setNotice(L("过期后台执行已清理。", "Expired runtime leases reaped."));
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
      L(
        `已加载任务执行摘要；当前有 ${toolLoop.turns.length} 条工具观察记录。`,
        `Loaded task execution summary; ${toolLoop.turns.length} tool observation(s) available.`,
      ),
    );
  }

  async function loadSelectedRuntimeSessionCockpit(sessionId = selectedRuntimeSessionId, taskId = selectedRuntimeSessionTaskId) {
    const engagementId = requireEngagement();
    if (!sessionId) {
      throw new Error("Select a runtime session first.");
    }
    const payload = (await api.agentRuntimeSessionCockpit(engagementId, sessionId, taskId)) as AgentRuntimeSessionCockpitResponse;
    setRuntimeSessionCockpit(payload);
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeSessionId(payload.session.session_id);
    setSelectedRuntimeTaskId(payload.focus_task.task.task_id);
    setRuntimeNotice(
      L(
        `已载入任务会话，当前焦点：${payload.focus_task.task.title || "主任务"}。`,
        `Loaded task session; current focus: ${payload.focus_task.task.title || "main task"}.`,
      ),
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
