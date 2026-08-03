import type { Dispatch, SetStateAction } from "react";

import { api } from "../api";
import { csv, summarizeHandoffPackage } from "../app-support";
import type { WorkspaceId } from "../product/workspaces";
import type {
  ActionRequest,
  ActionRequestDecision,
  ActionRequestDecisionResponse,
  ActionRequestProposalResponse,
  HandoffPreviewResponse,
  HostRunCancelResponse,
  HostRunRecoveryResponse,
  HostRunRecord,
  HostStageFrameworkStateResponse,
  HostStageRunResponse,
  WebSurfaceProbeResponse,
} from "../types";

type Localized = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
type WorkspaceSetter = (workspace: WorkspaceId) => void;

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
    await afterMutation(L("generated.ingestedCandidateAsset", { value1: assetForm.value }));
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
      return true;
    }
    const proposal = (await api.proposeActionRequest(currentEngagementId, {
      gate_type: "asset_approval",
      asset_ids: selectedAssetIds,
      actor_id: "operator",
      reason: "Operator requested candidate asset approval from Web UI.",
      title: "Approve candidate assets",
      proposed_action: `Review and approve ${selectedAssetIds.length} selected candidate asset(s).`,
    })) as ActionRequestProposalResponse;
    setActiveWorkspace("cockpit");
    await afterMutation(
      proposal.existing
        ? L("generated.openedTheExistingAssetReviewCardUseTheHumanReviewPanelTo")
        : L("generated.createdAnAssetReviewCardApproveOrRejectItInTheHuman"),
    );
    return false;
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
    const proposal = (await api.proposeActionRequest(currentEngagementId, {
      gate_type: "asset_approval",
      asset_ids: selectedAssetIds,
      actor_id: "operator",
      reason: "Operator requested candidate asset review from Web UI.",
      title: "Review candidate assets",
      proposed_action: `Review ${selectedAssetIds.length} selected candidate asset(s) and approve or reject them from the Human review panel.`,
    })) as ActionRequestProposalResponse;
    setActiveWorkspace("cockpit");
    await afterMutation(
      proposal.existing
        ? L("generated.openedTheExistingAssetReviewCardUseTheHumanReviewPanelTo")
        : L("generated.createdAnAssetReviewCardApproveOrRejectItInTheHuman"),
    );
    return;
  }

  async function approveAsset(assetId: string) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    await api.approveAssets(currentEngagementId, {
      asset_ids: [assetId],
      actor_id: "operator",
      reason: "Operator approved this asset directly from the Stage 1 asset list.",
    });
    await afterMutation(L("generated.assetApprovedFromList"));
    await refreshEngagement(currentEngagementId, { silent: true });
  }

  async function rejectAsset(assetId: string) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    await api.rejectAssets(currentEngagementId, {
      asset_ids: [assetId],
      actor_id: "operator",
      reason: "Operator rejected this asset directly from the Stage 1 asset list.",
    });
    await afterMutation(L("generated.assetRejectedFromList"));
    await refreshEngagement(currentEngagementId, { silent: true });
  }

  async function probeAsset(assetId: string) {
    if (!currentEngagementId) throw new Error("Create or select an engagement first.");
    const payload = (await api.probeWebSurface(currentEngagementId, {
      actor_id: "web_asset_agent",
      asset_ids: [assetId],
      profile: {
        dry_run: false,
        max_assets: 1,
        include_tlsx: true,
        include_wafw00f: true,
        include_cdncheck: true,
        include_katana: false,
        include_nuclei_safe: false,
        include_naabu: false,
        include_nmap: false,
      },
    })) as WebSurfaceProbeResponse;
    setLastWebProbe(payload);
    await afterMutation(L("generated.webSurfaceProbeCompletedAndTheSurfaceSummaryWasRefreshed"));
    await refreshEngagement(currentEngagementId, { silent: true });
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
      L("generated.passiveDiscoveryCompletedCandidateSRelationSIngestedAssetS", { value1: payload.run?.discoveries?.length || 0, value2: payload.run?.relations?.length || 0, value3: payload.ingestion?.assets?.length || 0 }),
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
    const commandCount = payload.run.command_results.length;
    const failureCount = payload.run.command_failures.length;
    const failedTools = Array.from(
      new Set(payload.run.command_failures.map((failure) => failure.tool_name).filter(Boolean)),
    );
    if (commandCount > 0 && failureCount >= commandCount) {
      await refreshEngagement(currentEngagementId, { silent: true });
      throw new Error(
        L("generated.webSurfaceProbeAllCommandsFailed", {
          value1: failureCount,
          value2: commandCount,
          value3: failedTools.join(", ") || "-",
        }),
      );
    }
    await afterMutation(
      failureCount
        ? L("generated.webSurfaceProbeDegraded", {
            value1: commandCount - failureCount,
            value2: failureCount,
            value3: failedTools.join(", ") || "-",
          })
        : L("generated.webSurfaceProbeCompletedAndTheSurfaceSummaryWasRefreshed"),
    );
  }

  async function previewHandoff(assetIds: string[] = selectedAssetIds) {
    if (!currentEngagementId || !assetIds.length) throw new Error("Select handoff-ready assets first.");
    const payload = (await api.previewHandoff(currentEngagementId, {
      asset_ids: assetIds,
      actor_id: "operator",
      reason: "Operator requested Host handoff preview from Web UI.",
      skill_refs: selectedSkillRefs,
      max_steps: null,
    })) as HandoffPreviewResponse;
    setHandoffPreview(summarizeHandoffPackage(payload, L));
    await afterMutation(L("generated.handoffPreviewPrepared"));
    notifySuccess(L("generated.handoffPreviewPrepared"));
  }

  async function prepareHostRuns(assetIds: string[] = selectedAssetIds) {
    if (!currentEngagementId || !assetIds.length) throw new Error("Select handoff-ready assets first.");
    const actionRequest = pendingActionRequest("target_selection");
    if (actionRequest) {
      setHandoffPreview(L("generated.openedTheExistingHostTargetReviewCardApprovalWillCreateIsolatedHost"));
      setActiveWorkspace("cockpit");
      await afterMutation(L("generated.useTheCockpitHumanReviewPanelToConfirmHostTargets"));
      return;
    }
    const proposal = (await api.proposeActionRequest(currentEngagementId, {
      gate_type: "target_selection",
      asset_ids: assetIds,
      actor_id: "operator",
      reason: "Operator requested Host handoff from Web UI.",
      skill_refs: selectedSkillRefs,
      prepare_host_runs: true,
      max_steps: null,
    })) as ActionRequestProposalResponse;
    setHandoffPreview(
      proposal.existing
        ? L("generated.openedTheExistingHostTargetReviewCardApprovalWillCreateIsolatedHost")
        : L("generated.createdAHostTargetReviewCardApprovalWillCreateIsolatedHostMissions"),
    );
    setActiveWorkspace("cockpit");
    await afterMutation(
      proposal.existing
        ? L("generated.useTheCockpitHumanReviewPanelToConfirmHostTargets")
        : L("generated.createdHostTargetReviewApproveOrRejectItInTheCockpitHuman"),
    );
    return;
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
        L("generated.cancelledHostRunRefreshRecoveryOnceEvidenceSyncSettles", { value1: payload.host_run.run_id }),
      );
    }
    await afterMutation(L("generated.cancelledHostRun", { value1: runId }));
  }

  return {
    ingestCandidateAsset,
    approveSelectedAssets,
    rejectSelectedAssets,
    approveAsset,
    rejectAsset,
    probeAsset,
    runPassiveDiscovery,
    runWebSurfaceProbe,
    previewHandoff,
    prepareHostRuns,
    cancelHostRun,
  };
}
