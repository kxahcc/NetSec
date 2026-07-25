import type { Dispatch, SetStateAction } from "react";

import { api } from "../api";
import { safe } from "../app-support";
import type {
  AgentRuntimeSnapshot,
  AgentEvent,
  EvidenceReference,
  HostRunEvidenceSyncListResponse,
  HostRunEvidenceSyncResponse,
  HostRunRecoveryResponse,
  HostRunRecord,
  HostRunResumeResponse,
  HostStageFrameworkStateResponse,
  HostStageRunResponse,
} from "../types";

type Localized = (zh: string, en: string) => string;

export function useHostRecoveryActions({
  L,
  currentEngagementId,
  selectedHostRunId,
  selectedHostEvidenceSyncId,
  recoveryCheckpointInput,
  setNotice,
  setRecoveryNotice,
  setHostRunRecovery,
  setHostStageState,
  setLastHostStageRun,
  setSelectedHostEvidenceSyncDetail,
  setSelectedHostEvidenceSyncId,
  setHostEvidenceSyncs,
  setEvents,
  setEvidenceRefs,
  setRecoveryCheckpointInput,
  setHostRuns,
  refreshGlobal,
  refreshEngagement,
}: {
  L: Localized;
  currentEngagementId: string;
  selectedHostRunId: string;
  selectedHostEvidenceSyncId: string;
  recoveryCheckpointInput: string;
  setNotice: Dispatch<SetStateAction<string>>;
  setRecoveryNotice: Dispatch<SetStateAction<string>>;
  setHostRunRecovery: Dispatch<SetStateAction<HostRunRecoveryResponse | null>>;
  setHostStageState: Dispatch<SetStateAction<HostStageFrameworkStateResponse | null>>;
  setLastHostStageRun: Dispatch<SetStateAction<HostStageRunResponse | null>>;
  setSelectedHostEvidenceSyncDetail: Dispatch<SetStateAction<HostRunEvidenceSyncResponse | null>>;
  setSelectedHostEvidenceSyncId: Dispatch<SetStateAction<string>>;
  setHostEvidenceSyncs: Dispatch<SetStateAction<HostRunEvidenceSyncListResponse["syncs"]>>;
  setEvents: Dispatch<SetStateAction<AgentEvent[]>>;
  setEvidenceRefs: Dispatch<SetStateAction<EvidenceReference[]>>;
  setRecoveryCheckpointInput: Dispatch<SetStateAction<string>>;
  setHostRuns: Dispatch<SetStateAction<HostRunRecord[]>>;
  refreshGlobal: () => Promise<void>;
  refreshEngagement: (engagementId?: string, options?: { silent?: boolean; includeEvents?: boolean }) => Promise<void>;
}) {
  async function loadHostRunRecovery(engagementId = currentEngagementId, runId = selectedHostRunId) {
    if (!engagementId || !runId) {
      setHostRunRecovery(null);
      setHostStageState(null);
      setLastHostStageRun(null);
      setRecoveryNotice(L("选择一个 Host run 后查看恢复状态。", "Select a Host run to inspect recovery state."));
      return;
    }
    setHostRunRecovery(null);
    setHostStageState(null);
    setLastHostStageRun(null);
    setRecoveryNotice(L(`正在加载 ${runId} 的恢复状态……`, `Loading recovery state for ${runId}...`));
    const [payload, stagePayload] = await Promise.all([
      safe(api.hostRunRecovery(engagementId, runId) as Promise<{ recovery: HostRunRecoveryResponse }>),
      safe(api.hostStageFrameworkState(engagementId, runId) as Promise<HostStageFrameworkStateResponse>),
    ]);
    if (!payload?.recovery) {
      setHostRunRecovery(null);
      setRecoveryNotice(L(`${runId} 暂无可用恢复状态。`, `Recovery state is not available for ${runId}.`));
      return;
    }
    setHostRunRecovery(payload.recovery);
    if (stagePayload) {
      setHostStageState(stagePayload);
    }
    setRecoveryNotice(
      payload.recovery.session_available
        ? L(`${runId} 的恢复状态已加载。`, `Recovery loaded for ${runId}.`)
        : L(
            `${runId} 暂未发现 SessionStore artifact；当前 Host 阶段状态仍来自 handoff 和 runtime 事件。`,
            `No SessionStore artifacts found yet for ${runId}; Host stage state is still derived from handoff/runtime events.`,
          ),
    );
  }

  async function loadHostEvidenceSyncDetail(engagementId = currentEngagementId, syncId = selectedHostEvidenceSyncId) {
    if (!engagementId || !syncId) {
      setSelectedHostEvidenceSyncDetail(null);
      return;
    }
    const payload = await safe(api.hostEvidenceSyncDetail(engagementId, syncId) as Promise<HostRunEvidenceSyncResponse>);
    setSelectedHostEvidenceSyncDetail(payload);
  }

  async function syncHostRunEvidence() {
    if (!currentEngagementId || !selectedHostRunId) {
      throw new Error("Select a Host run first.");
    }
    const payload = (await api.syncHostRunEvidence(currentEngagementId, selectedHostRunId, {
      actor_id: "operator",
    })) as HostRunEvidenceSyncResponse;
    setHostRunRecovery(payload.recovery);
    setSelectedHostEvidenceSyncDetail(payload);
    setSelectedHostEvidenceSyncId(payload.sync.sync_id);
    setHostEvidenceSyncs((current) => {
      const merged = [payload.sync, ...current];
      const seen = new Set<string>();
      return merged.filter((sync) => {
        if (seen.has(sync.sync_id)) {
          return false;
        }
        seen.add(sync.sync_id);
        return true;
      });
    });
    setEvents((current) => {
      if (current.some((event) => event.event_id === payload.event.event_id)) {
        return current;
      }
      return [...current, payload.event];
    });
    setEvidenceRefs((current) => {
      const merged = [...payload.sync.evidence_refs, ...current];
      const seen = new Set<string>();
      return merged.filter((ref) => {
        if (seen.has(ref.evidence_id)) {
          return false;
        }
        seen.add(ref.evidence_id);
        return true;
      });
    });
    setRecoveryCheckpointInput("latest");
    setNotice(
      L(
        `已同步 ${payload.sync.evidence_ref_count} 条证据引用：${payload.host_run.run_id}。`,
        `Synced ${payload.sync.evidence_ref_count} evidence ref(s) for ${payload.host_run.run_id}.`,
      ),
    );
    setRecoveryNotice(
      payload.sync.evidence_ref_count
        ? L(`已同步 ${payload.host_run.run_id} 的 Host 证据。`, `Synced Host evidence for ${payload.host_run.run_id}.`)
        : L(`${payload.host_run.run_id} 暂未发现可同步证据。`, `No syncable evidence discovered for ${payload.host_run.run_id}.`),
    );
    await refreshGlobal();
    await refreshEngagement(currentEngagementId);
    await loadHostRunRecovery(currentEngagementId, selectedHostRunId);
  }

  async function prepareResumeHostRun() {
    if (!currentEngagementId || !selectedHostRunId) {
      throw new Error("Select a Host run first.");
    }
    const checkpoint = recoveryCheckpointInput.trim();
    const checkpointArg = checkpoint && checkpoint !== "latest" ? checkpoint : null;
    const payload = (await api.prepareResumeHostRun(currentEngagementId, selectedHostRunId, {
      actor_id: "operator",
      checkpoint: checkpointArg,
    })) as HostRunResumeResponse;
    setHostRuns((current) => current.map((run) => (run.run_id === payload.host_run.run_id ? payload.host_run : run)));
    setHostRunRecovery(payload.recovery);
    setRecoveryNotice(
      checkpointArg
        ? L(`已准备从 ${checkpointArg} 恢复 ${payload.host_run.run_id}。`, `Prepared resume for ${payload.host_run.run_id} from ${checkpointArg}.`)
        : L(`已准备从最新 checkpoint 恢复 ${payload.host_run.run_id}。`, `Prepared resume for ${payload.host_run.run_id} from latest checkpoint.`),
    );
    setNotice(L(`已准备恢复 ${payload.host_run.run_id}。`, `Prepared resume for ${payload.host_run.run_id}.`));
    await refreshGlobal();
    await refreshEngagement(currentEngagementId);
  }

  return {
    loadHostRunRecovery,
    loadHostEvidenceSyncDetail,
    syncHostRunEvidence,
    prepareResumeHostRun,
  };
}
