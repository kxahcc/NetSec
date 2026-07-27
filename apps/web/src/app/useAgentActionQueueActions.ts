import type { Dispatch, SetStateAction } from "react";

import { api } from "../api";
import { compact } from "../ui-format";
import { hostActionCheckpoint, runtimeActionTaskId } from "../app-support";
import type {
  AgentActionCandidate,
  AgentActionRetryPreviewResponse,
  AgentActionRetryResponse,
  AgentRuntimeMutationResponse,
  AgentRuntimeSessionMutationResponse,
  AgentRuntimeSnapshot,
  AgentRuntimeTask,
  HostRunEvidenceSyncResponse,
  HostRunRecoveryResponse,
  HostRunRecord,
  HostRunResumeResponse,
  WebSurfaceProbeResponse,
} from "../types";

type Localized = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

export type AgentActionDecision = "approve" | "reject" | "complete";

export function useAgentActionQueueActions({
  L,
  currentEngagementId,
  setNotice,
  setLastWebProbe,
  setAgentActionRetryPreview,
  setSelectedHostRunId,
  setRecoveryCheckpointInput,
  setHostRuns,
  setHostRunRecovery,
  setSelectedHostEvidenceSyncDetail,
  setSelectedHostEvidenceSyncId,
  setAgentRuntime,
  setSelectedRuntimeTaskId,
  focusRuntimeTask,
  loadHostRunRecovery,
  afterMutation,
}: {
  L: Localized;
  currentEngagementId: string;
  setNotice: Dispatch<SetStateAction<string>>;
  setLastWebProbe: Dispatch<SetStateAction<WebSurfaceProbeResponse | null>>;
  setAgentActionRetryPreview: Dispatch<SetStateAction<AgentActionRetryPreviewResponse | null>>;
  setSelectedHostRunId: Dispatch<SetStateAction<string>>;
  setRecoveryCheckpointInput: Dispatch<SetStateAction<string>>;
  setHostRuns: Dispatch<SetStateAction<HostRunRecord[]>>;
  setHostRunRecovery: Dispatch<SetStateAction<HostRunRecoveryResponse | null>>;
  setSelectedHostEvidenceSyncDetail: Dispatch<SetStateAction<HostRunEvidenceSyncResponse | null>>;
  setSelectedHostEvidenceSyncId: Dispatch<SetStateAction<string>>;
  setAgentRuntime: Dispatch<SetStateAction<AgentRuntimeSnapshot | null>>;
  setSelectedRuntimeTaskId: Dispatch<SetStateAction<string>>;
  focusRuntimeTask: (task: AgentRuntimeTask) => void;
  loadHostRunRecovery: (engagementId?: string, runId?: string) => Promise<void>;
  afterMutation: (message: string) => Promise<void>;
}) {
  async function decideAgentAction(action: AgentActionCandidate, decision: AgentActionDecision) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const body = {
      actor_id: "operator",
      reason:
        decision === "approve"
          ? "Approved from Operator Console; no automatic retry is triggered by this decision."
          : decision === "reject"
            ? "Rejected from Operator Console."
            : "Marked completed from Operator Console after operator-side action.",
    };
    if (decision === "approve") {
      await api.approveAgentAction(currentEngagementId, action.action_id, body);
    } else if (decision === "reject") {
      await api.rejectAgentAction(currentEngagementId, action.action_id, body);
    } else {
      await api.completeAgentAction(currentEngagementId, action.action_id, body);
    }
    const decisionLabel =
      decision === "approve"
        ? L("generated.approved")
        : decision === "reject"
          ? L("generated.rejected")
          : L("generated.markedDone");
    await afterMutation(
      L("generated.operatorDecisionFor", { value1: decisionLabel, value2: compact(action.title, 72) }),
    );
  }

  async function previewAgentActionRetry(action: AgentActionCandidate) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const payload = (await api.previewAgentActionRetry(
      currentEngagementId,
      action.action_id,
    )) as AgentActionRetryPreviewResponse;
    setAgentActionRetryPreview(payload);
    setNotice(
      payload.ready
        ? L("generated.retryPreviewReadyFor", { value1: compact(action.title, 72) })
        : L("generated.retryPreviewHasBlockersFor", { value1: compact(action.title, 72) }),
    );
  }

  async function runAgentActionRetry(action: AgentActionCandidate) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const payload = (await api.retryAgentAction(currentEngagementId, action.action_id, {
      actor_id: "operator",
      reason: "Explicit safe retry requested from Operator Console after preview/user approval.",
    })) as AgentActionRetryResponse;
    setLastWebProbe({
      engagement_id: payload.engagement_id,
      run: payload.run,
      web_surface: payload.web_surface,
      relations: payload.relations,
      event: payload.assessment_event,
    });
    setAgentActionRetryPreview(null);
    await afterMutation(
      L("generated.safeRetryExecutedForWithFailureS", { value1: compact(action.title, 72), value2: payload.run.command_failures.length }),
    );
  }

  async function focusHostAgentAction(action: AgentActionCandidate) {
    if (!currentEngagementId || !action.source_run_id) {
      throw new Error("Host action is not bound to a Host run.");
    }
    setSelectedHostRunId(action.source_run_id);
    await loadHostRunRecovery(currentEngagementId, action.source_run_id);
    setNotice(
      L("generated.focusedHostRunFor", { value1: action.source_run_id, value2: compact(action.title, 72) }),
    );
  }

  async function prepareResumeFromHostAction(action: AgentActionCandidate) {
    if (!currentEngagementId || !action.source_run_id) {
      throw new Error("Host resume action is not bound to a Host run.");
    }
    const checkpoint = hostActionCheckpoint(action);
    const checkpointArg = checkpoint && checkpoint !== "latest" ? checkpoint : null;
    const payload = (await api.prepareResumeHostRun(currentEngagementId, action.source_run_id, {
      actor_id: "operator",
      checkpoint: checkpointArg,
    })) as HostRunResumeResponse;
    setSelectedHostRunId(action.source_run_id);
    setRecoveryCheckpointInput(checkpoint || "latest");
    setHostRuns((current) => current.map((run) => (run.run_id === payload.host_run.run_id ? payload.host_run : run)));
    setHostRunRecovery(payload.recovery);
    await api.completeAgentAction(currentEngagementId, action.action_id, {
      actor_id: "operator",
      reason: `Prepared Host resume from ${checkpointArg || "latest"} via Agent Action queue.`,
    });
    await afterMutation(
      checkpointArg
        ? L("generated.preparedHostResumeForFrom", { value1: checkpointArg, value2: payload.host_run.run_id })
        : L("generated.preparedHostResumeForFromLatest", { value1: payload.host_run.run_id }),
    );
  }

  async function syncHostEvidenceFromAction(action: AgentActionCandidate) {
    if (!currentEngagementId || !action.source_run_id) {
      throw new Error("Host evidence action is not bound to a Host run.");
    }
    const payload = (await api.syncHostRunEvidence(currentEngagementId, action.source_run_id, {
      actor_id: "operator",
    })) as HostRunEvidenceSyncResponse;
    setSelectedHostRunId(action.source_run_id);
    setHostRunRecovery(payload.recovery);
    setSelectedHostEvidenceSyncDetail(payload);
    setSelectedHostEvidenceSyncId(payload.sync.sync_id);
    await api.completeAgentAction(currentEngagementId, action.action_id, {
      actor_id: "operator",
      reason: `Synced ${payload.sync.evidence_ref_count} Host evidence reference(s) via Agent Action queue.`,
    });
    await afterMutation(L("generated.syncedHostEvidenceFor", { value1: payload.host_run.run_id }));
  }

  async function retryRuntimeTaskFromAction(action: AgentActionCandidate) {
    if (!currentEngagementId) {
      throw new Error("Create or select an engagement first.");
    }
    const taskId = runtimeActionTaskId(action);
    if (!taskId) {
      throw new Error("Runtime action is not bound to a runtime task.");
    }
    const payload = (await api.retryAgentRuntimeTask(currentEngagementId, taskId, {
      branch_mode: "retry",
      status: "ready",
      title: `Retry after ${action.action_type}`,
      objective: action.agent_instruction,
      next_action: action.operator_action,
      reason: `Retry requested from Agent Action ${action.action_id}.`,
      actor_id: "operator",
      metadata: {
        created_from_agent_action: true,
        source_action_id: action.action_id,
        source_task_id: taskId,
      },
    })) as AgentRuntimeMutationResponse;
    const continued = (await api.continueAgentRuntimeSession(
      currentEngagementId,
      payload.task.session_id,
      {
        actor_id: "operator",
        reason: `Continue runtime session after Agent Action ${action.action_id} created retry task ${payload.task.task_id}.`,
        operator_message: "",
        include_child_tasks: true,
        worker_pool_control: "unchanged",
        metadata: {
          controlled_from_web: true,
          control_action: "continue_after_agent_action_retry",
          source_action_id: action.action_id,
          retry_task_id: payload.task.task_id,
        },
      },
    )) as AgentRuntimeSessionMutationResponse;
    setAgentRuntime(continued.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    focusRuntimeTask(payload.task);
    await api.completeAgentAction(currentEngagementId, action.action_id, {
      actor_id: "operator",
      reason: `Created runtime retry task ${payload.task.task_id} from Agent Action queue.`,
    });
    await afterMutation(L("agent.action.retry.continued", { taskId: payload.task.task_id }));
  }

  return {
    decideAgentAction,
    previewAgentActionRetry,
    runAgentActionRetry,
    focusHostAgentAction,
    prepareResumeFromHostAction,
    syncHostEvidenceFromAction,
    retryRuntimeTaskFromAction,
  };
}
