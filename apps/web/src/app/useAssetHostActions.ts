import type { Dispatch, SetStateAction } from "react";

import { api } from "../api";
import { csv, summarizeHandoffPackage } from "../app-support";
import type {
  ActionRequest,
  ActionRequestDecision,
  ActionRequestDecisionResponse,
  HandoffPreviewResponse,
  HostRunCancelResponse,
  HostRunRecoveryResponse,
  HostRunRecord,
  HostStageFrameworkStateResponse,
  HostStageRunResponse,
  WebSurfaceProbeResponse,
} from "../types";

type Localized = (zh: string, en: string) => string;
type WorkspaceSetter = (workspace: "cockpit" | "assets" | "host" | "reports" | "knowledge" | "skills" | "settings" | "scope" | "validation" | "runtime") => void;

type AssetForm = {
  assetType: string;
  value: string;
  riskFlag: string;
};

type PassiveForm = {
  connectorNames: string;
  dryRun: boolean;
  includeScopeSeeds: boolean;
  ingestCandidates: boolean;
};

type ProbeForm = {
  dryRun: boolean;
  maxAssets: string;
  includeTlsx: boolean;
  includeWafw00f: boolean;
  includeCdncheck: boolean;
  includeKatana: boolean;
  includeNucleiSafe: boolean;
  includeNaabu: boolean;
  includeNmap: boolean;
};

export function useAssetHostActions({
  L,
  currentEngagementId,
  selectedAssetIds,
  selectedSkillRefs,
  selectedHostRunId,
  actionRequests,
  decideActionRequest,
  assetForm,
  passiveForm,
  probeForm,
  setLastWebProbe,
  setHandoffPreview,
  setSelectedHostRunId,
  setHostRuns,
  setHostRunRecovery,
  setHostStageState,
  setLastHostStageRun,
  setRecoveryNotice,
  setActiveWorkspace,
  refreshEngagement,
  afterMutation,
  notifySuccess,
}: {
  L: Localized;
  currentEngagementId: string;
  selectedAssetIds: string[];
  selectedSkillRefs: string[];
  selectedHostRunId: string;
  actionRequests: ActionRequest[];
  decideActionRequest: (
    actionRequest: ActionRequest,
    decision: ActionRequestDecision,
    reason?: string,
    resumePayload?: Record<string, unknown>,
  ) => Promise<ActionRequestDecisionResponse>;
  assetForm: AssetForm;
  passiveForm: PassiveForm;
  probeForm: ProbeForm;
  setLastWebProbe: Dispatch<SetStateAction<WebSurfaceProbeResponse | null>>;
  setHandoffPreview: Dispatch<SetStateAction<string>>;
  setSelectedHostRunId: Dispatch<SetStateAction<string>>;
  setHostRuns: Dispatch<SetStateAction<HostRunRecord[]>>;
  setHostRunRecovery: Dispatch<SetStateAction<HostRunRecoveryResponse | null>>;
  setHostStageState: Dispatch<SetStateAction<HostStageFrameworkStateResponse | null>>;
  setLastHostStageRun: Dispatch<SetStateAction<HostStageRunResponse | null>>;
  setRecoveryNotice: Dispatch<SetStateAction<string>>;
  setActiveWorkspace: WorkspaceSetter;
  refreshEngagement: (engagementId?: string, options?: { silent?: boolean }) => Promise<void>;
  afterMutation: (message: string) => Promise<void>;
  notifySuccess: (message: string) => void;
}) {
  function pendingActionRequest(gateType: string) {
    return actionRequests.find(
      (item) => item.gate_type === gateType && ["proposed", "waiting_user", "failed"].includes(item.status),
    );
  }

  async function ingestCandidateAsset() {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    await api.ingestAssets(currentEngagementId, {
      discoveries: [
        {
          asset_type: assetForm.assetType,
          value: assetForm.value,
          source_id: "operator-console-manual",
          source_type: "operator_manual",
          risk_flags: assetForm.riskFlag ? [assetForm.riskFlag] : [],
        },
      ],
    });
    await afterMutation(L(`已添加候选资产：${assetForm.value}。`, `Ingested candidate asset ${assetForm.value}.`));
  }

  async function approveSelectedAssets() {
    if (!currentEngagementId || !selectedAssetIds.length) throw new Error("Select assets first.");
    const actionRequest = pendingActionRequest("asset_approval");
    if (actionRequest) {
      await decideActionRequest(
        actionRequest,
        "approve",
        "Operator approved the selected assets from the Stage 1 workspace.",
        { asset_ids: selectedAssetIds },
      );
      return;
    }
    await api.approveAssets(currentEngagementId, {
      asset_ids: selectedAssetIds,
      actor_id: "operator",
      reason: "Operator approved selected assets from Web UI.",
    });
    await afterMutation(L(`已批准 ${selectedAssetIds.length} 个资产。`, `Approved ${selectedAssetIds.length} asset(s).`));
  }

  async function rejectSelectedAssets() {
    if (!currentEngagementId || !selectedAssetIds.length) throw new Error("Select assets first.");
    const actionRequest = pendingActionRequest("asset_approval");
    if (actionRequest) {
      await decideActionRequest(
        actionRequest,
        "reject",
        "Operator rejected the selected assets from the Stage 1 workspace.",
        { asset_ids: selectedAssetIds },
      );
      return;
    }
    await api.rejectAssets(currentEngagementId, {
      asset_ids: selectedAssetIds,
      actor_id: "operator",
      reason: "Operator rejected selected assets from Web UI.",
    });
    await afterMutation(L(`已拒绝 ${selectedAssetIds.length} 个资产。`, `Rejected ${selectedAssetIds.length} asset(s).`));
  }

  async function runPassiveDiscovery() {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const payload = (await api.passiveDiscovery(currentEngagementId, {
      actor_id: "web_asset_agent",
      ingest_candidates: passiveForm.ingestCandidates,
      profile: {
        connector_names: csv(passiveForm.connectorNames),
        dry_run: passiveForm.dryRun,
        include_scope_seeds: passiveForm.includeScopeSeeds,
      },
    })) as { run?: { discoveries?: unknown[]; relations?: unknown[] }; ingestion?: { assets?: unknown[] } | null };
    await afterMutation(
      L(
        `被动发现完成：${payload.run?.discoveries?.length || 0} 个候选，${payload.run?.relations?.length || 0} 条关系，已导入 ${payload.ingestion?.assets?.length || 0} 个资产。`,
        `Passive discovery completed: ${payload.run?.discoveries?.length || 0} candidate(s), ${
          payload.run?.relations?.length || 0
        } relation(s), ${payload.ingestion?.assets?.length || 0} ingested asset(s).`,
      ),
    );
  }

  async function runWebSurfaceProbe() {
    if (!currentEngagementId || !selectedAssetIds.length) throw new Error("Select approved assets first.");
    const payload = (await api.probeWebSurface(currentEngagementId, {
      actor_id: "web_asset_agent",
      asset_ids: selectedAssetIds,
      profile: {
        dry_run: probeForm.dryRun,
        max_assets: probeForm.maxAssets ? Number(probeForm.maxAssets) : null,
        include_tlsx: probeForm.includeTlsx,
        include_wafw00f: probeForm.includeWafw00f,
        include_cdncheck: probeForm.includeCdncheck,
        include_katana: probeForm.includeKatana,
        include_nuclei_safe: probeForm.includeNucleiSafe,
        include_naabu: probeForm.includeNaabu,
        include_nmap: probeForm.includeNmap,
      },
    })) as WebSurfaceProbeResponse;
    setLastWebProbe(payload);
    await afterMutation(
      L(
        "Web 探测完成，资产图和 Web surface 摘要已刷新。",
        "Web surface probe completed and the surface summary was refreshed.",
      ),
    );
  }

  async function previewHandoff() {
    if (!currentEngagementId || !selectedAssetIds.length) throw new Error("Select handoff-ready assets first.");
    const payload = (await api.previewHandoff(currentEngagementId, {
      asset_ids: selectedAssetIds,
      actor_id: "operator",
      reason: "Operator requested Host handoff preview from Web UI.",
      skill_refs: selectedSkillRefs,
      max_steps: null,
    })) as HandoffPreviewResponse;
    setHandoffPreview(summarizeHandoffPackage(payload, L));
    await refreshEngagement(currentEngagementId);
    notifySuccess(L("Handoff 预览已生成。", "Handoff preview prepared."));
  }

  async function prepareHostRuns() {
    if (!currentEngagementId || !selectedAssetIds.length) throw new Error("Select handoff-ready assets first.");
    const actionRequest = pendingActionRequest("target_selection");
    if (actionRequest) {
      const decision = await decideActionRequest(
        actionRequest,
        "approve",
        "Operator selected the approved assets for isolated Host missions from the Stage 1 workspace.",
        { asset_ids: selectedAssetIds },
      );
      if (decision.execution_error) {
        throw new Error(decision.execution_error);
      }
      setActiveWorkspace("cockpit");
      return;
    }
    const payload = (await api.prepareHostRuns(currentEngagementId, {
      asset_ids: selectedAssetIds,
      actor_id: "operator",
      reason: "Operator prepared isolated Host Pentest run from Web UI.",
      skill_refs: selectedSkillRefs,
      max_steps: null,
    })) as { host_runs?: HostRunRecord[] };
    setHandoffPreview(summarizeHandoffPackage(payload, L));
    const firstRun = payload.host_runs?.[0];
    if (firstRun?.run_id) {
      setSelectedHostRunId(firstRun.run_id);
    }
    await afterMutation(L(`已创建 ${payload.host_runs?.length || 0} 个 Host 深测任务。`, `Prepared ${payload.host_runs?.length || 0} Host Agent run(s).`));
    setActiveWorkspace("host");
  }

  async function cancelHostRun(runId: string, terminateProcess = true) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const payload = (await api.cancelHostRun(currentEngagementId, runId, {
      actor_id: "operator",
      reason: "operator cancelled Host run from Web console",
      terminate_process: terminateProcess,
    })) as HostRunCancelResponse;
    setHostRuns((current) => current.map((run) => (run.run_id === payload.host_run.run_id ? payload.host_run : run)));
    if (selectedHostRunId === payload.host_run.run_id) {
      setHostRunRecovery(null);
      setHostStageState(null);
      setLastHostStageRun(null);
      setRecoveryNotice(
        L(
          `已取消 Host run ${payload.host_run.run_id}。证据同步完成后可刷新恢复视图。`,
          `Cancelled Host run ${payload.host_run.run_id}. Refresh recovery once evidence sync settles.`,
        ),
      );
    }
    await afterMutation(L(`已取消 Host run ${runId}。`, `Cancelled Host run ${runId}.`));
  }

  return {
    ingestCandidateAsset,
    approveSelectedAssets,
    rejectSelectedAssets,
    runPassiveDiscovery,
    runWebSurfaceProbe,
    previewHandoff,
    prepareHostRuns,
    cancelHostRun,
  };
}
