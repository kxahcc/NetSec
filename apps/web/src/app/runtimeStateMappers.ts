import { runtimeTaskSummary } from "../app-support";
import type { AgentRuntimeTask } from "../types";
import type { RuntimeLeaseForm, RuntimeTaskDraftForm, RuntimeTaskUpdateForm } from "./requestBuilders";

export interface RuntimeLeaseEditorForm extends RuntimeLeaseForm {
  ttlSeconds: string;
  note: string;
  heartbeatMessage: string;
  releaseStatus: string;
  releaseReason: string;
  reapReason: string;
  branchMode: string;
  branchTitle: string;
  branchReason: string;
}

export function runtimeTaskDraftForFocus(task: AgentRuntimeTask, current: RuntimeTaskDraftForm): RuntimeTaskDraftForm {
  return {
    ...current,
    agentRole: task.agent_role,
    workerKind: task.worker_kind,
    priority: String(task.priority),
    parentTaskId: task.task_id,
    dependsOnTaskIds: task.depends_on_task_ids.join(", "),
    targetAssetIds: task.target_asset_ids.join(", "),
    hostRunId: task.host_run_id || current.hostRunId,
    contextFingerprint: task.context_fingerprint,
  };
}

export function runtimeTaskUpdateForFocus(task: AgentRuntimeTask): RuntimeTaskUpdateForm {
  return {
    status: task.status,
    summary: runtimeTaskSummary(task),
    nextAction: task.next_action,
    blockers: task.blockers.join(", "),
    evidenceRefs: task.evidence_refs.join(", "),
    contextFingerprint: task.context_fingerprint,
  };
}

export function runtimeLeaseFormForFocus(task: AgentRuntimeTask, current: RuntimeLeaseEditorForm): RuntimeLeaseEditorForm {
  return {
    ...current,
    holderId: task.lease?.holder_id || current.holderId,
    workerId: task.lease?.worker_id || task.worker_kind,
    ttlSeconds: task.lease ? String(activeLeaseTtlSeconds(task) || 1800) : current.ttlSeconds,
    note: task.lease?.release_reason || current.note,
    releaseStatus: task.status,
    reapReason: task.lease?.release_reason || current.reapReason,
    branchTitle: `Retry: ${task.title}`,
    branchReason: task.next_action || current.branchReason,
  };
}

export function runtimeTaskDraftForCurrentSelection({
  selectedRuntimeTask,
  selectedAssetIds,
  selectedHostRunId,
}: {
  selectedRuntimeTask?: AgentRuntimeTask | null;
  selectedAssetIds: string[];
  selectedHostRunId: string;
}): RuntimeTaskDraftForm {
  return {
    agentRole: selectedRuntimeTask?.agent_role || "web_asset_intelligence",
    title: "Review current Web surface",
    objective: "Turn the latest Web surface into a bounded next step.",
    workerKind: selectedRuntimeTask?.worker_kind || "",
    priority: String(selectedRuntimeTask?.priority || 70),
    parentTaskId: selectedRuntimeTask?.task_id || "",
    dependsOnTaskIds: "",
    targetAssetIds: selectedAssetIds.join(", "),
    hostRunId: selectedHostRunId || "",
    contextFingerprint: selectedRuntimeTask?.context_fingerprint || "",
  };
}

function activeLeaseTtlSeconds(task: AgentRuntimeTask): number {
  if (!task.lease) {
    return 0;
  }
  const expiresAt = new Date(task.lease.expires_at).getTime();
  const heartbeatAt = new Date(task.lease.heartbeat_at).getTime();
  const ttl = Math.round((expiresAt - heartbeatAt) / 1000);
  return Number.isFinite(ttl) ? Math.max(30, ttl) : 0;
}
