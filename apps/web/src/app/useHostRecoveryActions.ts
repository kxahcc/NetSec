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
  HostTargetLoopStateResponse,
} from "../types";

type Localized = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

export function useHostRecoveryActions({
  L,
  currentEngagementId,
  selectedHostRunId,
  selectedHostEvidenceSyncId,
  recoveryCheckpointInput,
  setNotice,
  setRecoveryNotice,
  setHostRunRecovery,
  setHostTargetLoopState,
  setSelectedHostEvidenceSyncDetail,
  setSelectedHostEvidenceSyncId,
  setHostEvidenceSyncs,
  setEvents,
  setEvidenceRefs,
  setRecoveryCheckpointInput,
  setHostRuns,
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
  setHostTargetLoopState: Dispatch<SetStateAction<HostTargetLoopStateResponse | null>>;
  setSelectedHostEvidenceSyncDetail: Dispatch<SetStateAction<HostRunEvidenceSyncResponse | null>>;
  setSelectedHostEvidenceSyncId: Dispatch<SetStateAction<string>>;
  setHostEvidenceSyncs: Dispatch<SetStateAction<HostRunEvidenceSyncListResponse["syncs"]>>;
  setEvents: Dispatch<SetStateAction<AgentEvent[]>>;
  setEvidenceRefs: Dispatch<SetStateAction<EvidenceReference[]>>;
  setRecoveryCheckpointInput: Dispatch<SetStateAction<string>>;
  setHostRuns: Dispatch<SetStateAction<HostRunRecord[]>>;
  refreshEngagement: (engagementId?: string, options?: { silent?: boolean; includeEvents?: boolean }) => Promise<void>;
}) {
  async function loadHostRunRecovery(engagementId = currentEngagementId, runId = selectedHostRunId) {
    if (!engagementId || !runId) {
      setHostRunRecovery(null);
      setHostTargetLoopState(null);
      setRecoveryNotice(L("generated.selectAHostRunToInspectRecoveryState"));
      return;
    }
    setHostRunRecovery(null);
    // A failed target-loop request must not leave the previous snapshot for
    // this run looking current.  Until the canonical response arrives, the
    // coverage surface is explicitly unavailable rather than empty/clean.
    setHostTargetLoopState(null);
    setRecoveryNotice(L("generated.loadingRecoveryStateFor", { value1: runId }));
    const [payload, targetLoopPayload] = await Promise.all([
      safe(api.hostRunRecovery(engagementId, runId) as Promise<{ recovery: HostRunRecoveryResponse }>),
      safe(api.hostTargetLoopState(engagementId, runId) as Promise<HostTargetLoopStateResponse>),
    ]);
    if (targetLoopPayload) {
      // Recovery details and the canonical target-loop state are independent
      // projections. A slow/broken recovery endpoint must not erase coverage
      // facts that were fetched successfully.
      setHostTargetLoopState(targetLoopPayload);
    }
    if (!payload?.recovery) {
      setHostRunRecovery(null);
      setRecoveryNotice(L("generated.recoveryStateIsNotAvailableFor", { value1: runId }));
      return;
    }
    setHostRunRecovery(payload.recovery);
    setRecoveryNotice(
      payload.recovery.session_available
        ? L("generated.recoveryLoadedFor", { value1: runId })
        : L("generated.noSessionstoreArtifactsFoundYetForHostStageStateIsStillDerived", { value1: runId }),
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
      L("generated.syncedEvidenceRefSFor", { value1: payload.sync.evidence_ref_count, value2: payload.host_run.run_id }),
    );
    setRecoveryNotice(
      payload.sync.evidence_ref_count
        ? L("generated.syncedHostEvidenceFor", { value1: payload.host_run.run_id })
        : L("generated.noSyncableEvidenceDiscoveredFor", { value1: payload.host_run.run_id }),
    );
    await refreshEngagement(currentEngagementId);
    await loadHostRunRecovery(currentEngagementId, selectedHostRunId);
  }

  async function prepareResumeHostRun() {
    if (!currentEngagementId || !selectedHostRunId) {
      throw new Error(L("generated.selectAHostMissionFirst"));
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
        ? L("generated.resumedFrom", { value1: checkpointArg, value2: payload.host_run.run_id })
        : L("generated.resumedFromTheLatestCheckpoint", { value1: payload.host_run.run_id }),
    );
    setNotice(L("generated.resumed", { value1: payload.host_run.run_id }));
    await refreshEngagement(currentEngagementId);
  }

  return {
    loadHostRunRecovery,
    loadHostEvidenceSyncDetail,
    syncHostRunEvidence,
    prepareResumeHostRun,
  };
}
