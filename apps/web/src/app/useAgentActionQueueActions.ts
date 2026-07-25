import type { Dispatch, SetStateAction } from "react";

import { api } from "../api";
import { compact } from "../ui-format";
import { hostActionCheckpoint, runtimeActionTaskId } from "../app-support";
import type {
  AgentActionCandidate,
  AgentActionRetryPreviewResponse,
  AgentActionRetryResponse,
  AgentRuntimeMutationResponse,
  AgentRuntimeSnapshot,
  AgentRuntimeTask,
  HostRunEvidenceSyncResponse,
  HostRunRecoveryResponse,
  HostRunRecord,
  HostRunResumeResponse,
  WebSurfaceProbeResponse,
} from "../types";

type Localized = (zh: string, en: string) => string;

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
        ? L("已批准", "approved")
        : decision === "reject"
          ? L("已拒绝", "rejected")
          : L("已标记完成", "marked done");
    await afterMutation(
      L(
        `人工确认已处理：${decisionLabel}「${compact(action.title, 72)}」。`,
        `Operator decision ${decisionLabel} for "${compact(action.title, 72)}".`,
      ),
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
        ? L(`重试预览已准备：${compact(action.title, 72)}。`, `Retry preview ready for ${compact(action.title, 72)}.`)
        : L(`重试预览仍有阻塞：${compact(action.title, 72)}。`, `Retry preview has blockers for ${compact(action.title, 72)}.`),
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
      L(
        `已执行重试：${compact(action.title, 72)}；记录 ${payload.run.command_failures.length} 个失败项。`,
        `Safe retry executed for ${compact(action.title, 72)} with ${payload.run.command_failures.length} failure(s).`,
      ),
    );
  }

  async function focusHostAgentAction(action: AgentActionCandidate) {
    if (!currentEngagementId || !action.source_run_id) {
      throw new Error("Host action is not bound to a Host run.");
    }
    setSelectedHostRunId(action.source_run_id);
    await loadHostRunRecovery(currentEngagementId, action.source_run_id);
    setNotice(
      L(
        `已切换到 Host run ${action.source_run_id}：${compact(action.title, 72)}。`,
        `Focused Host run ${action.source_run_id} for ${compact(action.title, 72)}.`,
      ),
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
        ? L(`已准备从 ${checkpointArg} 恢复 ${payload.host_run.run_id}。`, `Prepared Host resume for ${payload.host_run.run_id} from ${checkpointArg}.`)
        : L(`已准备从最新 checkpoint 恢复 ${payload.host_run.run_id}。`, `Prepared Host resume for ${payload.host_run.run_id} from latest.`),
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
    await afterMutation(L(`已同步 ${payload.host_run.run_id} 的 Host 证据。`, `Synced Host evidence for ${payload.host_run.run_id}.`));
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
    setAgentRuntime(payload.snapshot);
    setSelectedRuntimeTaskId(payload.task.task_id);
    focusRuntimeTask(payload.task);
    await api.completeAgentAction(currentEngagementId, action.action_id, {
      actor_id: "operator",
      reason: `Created runtime retry task ${payload.task.task_id} from Agent Action queue.`,
    });
    await afterMutation(L(`已创建运行时重试任务 ${payload.task.task_id}。`, `Created runtime retry task ${payload.task.task_id}.`));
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
